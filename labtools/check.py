"""Checks the exported lab: addressing, cabling and BGP sessions, then
simulates BGP route exchange and traces a packet between every pair of PCs.

    python -m labtools.check [configs]

Exits with status 1 and lists the problems if anything is wrong.
"""

import csv
import re
import sys
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from pathlib import Path

MAX_HOPS = 16


@dataclass
class Interface:
    name: str
    address: IPv4Interface | None = None
    shutdown: bool = False


@dataclass
class Router:
    name: str
    asn: int | None = None
    interfaces: dict[str, Interface] = field(default_factory=dict)
    neighbors: dict[IPv4Address, int] = field(default_factory=dict)
    networks: list[IPv4Network] = field(default_factory=list)

    def up_interfaces(self):
        return [i for i in self.interfaces.values() if i.address and not i.shutdown]

    def connected(self) -> list[IPv4Network]:
        return [i.address.network for i in self.up_interfaces()]

    def interface_on(self, network: IPv4Network) -> Interface | None:
        return next((i for i in self.up_interfaces() if i.address.network == network), None)

    def owns(self, ip: IPv4Address) -> bool:
        return any(i.address.ip == ip for i in self.interfaces.values() if i.address)


@dataclass
class Host:
    name: str
    address: IPv4Interface
    gateway: IPv4Address


@dataclass
class Route:
    as_path: tuple[int, ...]
    next_hop: IPv4Address | None  # None for a network this router originates


def classful_network(ip: IPv4Address) -> IPv4Network:
    first = int(ip) >> 24
    prefix = 8 if first < 128 else 16 if first < 192 else 24
    return IPv4Network(f"{ip}/{prefix}", strict=False)


def parse_config(name: str, text: str) -> Router:
    router = Router(name)
    current: Interface | None = None
    in_bgp = False
    for raw in text.splitlines():
        line = raw.strip()
        if not raw.startswith(" "):
            current, in_bgp = None, False
        if m := re.fullmatch(r"interface (\S+)", line):
            current = router.interfaces.setdefault(m[1], Interface(m[1]))
        elif m := re.fullmatch(r"router bgp (\d+)", line):
            router.asn, in_bgp = int(m[1]), True
        elif current and (m := re.fullmatch(r"ip address (\S+) (\S+)", line)):
            current.address = IPv4Interface(f"{m[1]}/{m[2]}")
        elif current and line == "shutdown":
            current.shutdown = True
        elif in_bgp and (m := re.fullmatch(r"neighbor (\S+) remote-as (\d+)", line)):
            router.neighbors[IPv4Address(m[1])] = int(m[2])
        elif in_bgp and (m := re.fullmatch(r"network (\S+)(?: mask (\S+))?", line)):
            ip = IPv4Address(m[1])
            network = IPv4Network(f"{ip}/{m[2]}") if m[2] else classful_network(ip)
            router.networks.append(network)
    return router


@dataclass
class Lab:
    routers: dict[str, Router]
    hosts: list[Host]
    links: list[tuple[str, str, str, str, str]]

    @classmethod
    def load(cls, folder: Path) -> "Lab":
        routers = {}
        for path in sorted(folder.glob("*.cfg")):
            name = path.stem.capitalize()
            routers[name] = parse_config(name, path.read_text(encoding="utf-8"))
        with (folder / "hosts.csv").open(encoding="utf-8", newline="") as f:
            hosts = [
                Host(r["pc"], IPv4Interface(f"{r['ip']}/{r['mask']}"), IPv4Address(r["gateway"]))
                for r in csv.DictReader(f)
            ]
        with (folder / "links.csv").open(encoding="utf-8", newline="") as f:
            links = [tuple(r.values()) for r in csv.DictReader(f)]
        return cls(routers, hosts, links)

    def cabled_ports(self, device: str) -> dict[str, tuple[str, str]]:
        """Maps each cabled port of a device to the (device, port) at the other end."""
        ports = {}
        for a, pa, b, pb, _ in self.links:
            if a == device:
                ports[pa] = (b, pb)
            if b == device:
                ports[pb] = (a, pa)
        return ports

    def segment(self, device: str, port: str) -> set[tuple[str, str]]:
        """Router interfaces and PCs reachable at layer 2 from a port, through switches."""
        found, seen = set(), set()
        todo = [self.cabled_ports(device).get(port)]
        while todo:
            end = todo.pop()
            if end is None or end in seen:
                continue
            seen.add(end)
            other, other_port = end
            if other.startswith("Switch"):
                todo.extend(peer for p, peer in self.cabled_ports(other).items() if p != other_port)
            else:
                found.add(end)
        return found

    def router_owning(self, ip: IPv4Address) -> Router | None:
        return next((r for r in self.routers.values() if r.owns(ip)), None)


def check_addressing(lab: Lab) -> list[str]:
    problems = []
    for router in lab.routers.values():
        for port in lab.cabled_ports(router.name):
            interface = router.interfaces.get(port)
            if interface is None or interface.address is None:
                problems.append(f"{router.name} {port} is cabled but has no IP address")
            elif interface.shutdown:
                problems.append(f"{router.name} {port} is cabled but shut down")
        for network in router.networks:
            if network not in router.connected():
                problems.append(f"{router.name} advertises {network}, which isn't one of its connected networks")

    for a, pa, b, pb, _ in lab.links:
        if a in lab.routers and b in lab.routers:
            ia, ib = lab.routers[a].interfaces.get(pa), lab.routers[b].interfaces.get(pb)
            if ia and ib and ia.address and ib.address and ia.address.network != ib.address.network:
                problems.append(f"{a} {pa} ({ia.address}) and {b} {pb} ({ib.address}) are on different subnets")

    for host in lab.hosts:
        if host.gateway not in host.address.network:
            problems.append(f"{host.name}'s gateway {host.gateway} is outside its subnet {host.address.network}")
            continue
        segment = lab.segment(host.name, "FastEthernet0")
        gateways = [
            (dev, port)
            for dev, port in segment
            if dev in lab.routers
            and (i := lab.routers[dev].interfaces.get(port))
            and i.address
            and i.address.ip == host.gateway
        ]
        if not gateways:
            problems.append(f"no router on {host.name}'s switch has its gateway address {host.gateway}")
    return problems


def bgp_sessions(lab: Lab) -> tuple[list[tuple[Router, Router, IPv4Address]], list[str]]:
    """Returns the sessions that come up, as (router, peer, peer address), and why others don't."""
    sessions, problems = [], []
    for router in lab.routers.values():
        for neighbor_ip, remote_as in router.neighbors.items():
            peer = lab.router_owning(neighbor_ip)
            subnet = next((n for n in router.connected() if neighbor_ip in n), None)
            if peer is None:
                problems.append(f"{router.name}: no router has neighbor address {neighbor_ip}")
                continue
            if subnet is None or peer.interface_on(subnet) is None:
                problems.append(f"{router.name}: neighbor {neighbor_ip} ({peer.name}) isn't directly connected")
                continue
            if peer.asn != remote_as:
                problems.append(
                    f"{router.name}: neighbor {neighbor_ip} is set to remote-as {remote_as},"
                    f" but {peer.name} is in AS {peer.asn}"
                )
                continue
            own_ip = router.interface_on(subnet).address.ip
            if peer.neighbors.get(own_ip) != router.asn:
                problems.append(
                    f"{router.name}: {peer.name} has no matching 'neighbor {own_ip} remote-as {router.asn}'"
                )
                continue
            sessions.append((router, peer, neighbor_ip))
    return sessions, problems


def run_bgp(lab: Lab, sessions) -> dict[str, dict[IPv4Network, Route]]:
    """Exchanges routes over the sessions until nothing changes; shortest AS path wins."""
    tables = {
        name: {n: Route((), None) for n in router.networks if n in router.connected()}
        for name, router in lab.routers.items()
    }
    changed = True
    while changed:
        changed = False
        for receiver, sender, sender_ip in sessions:
            mine = tables[receiver.name]
            for network, route in list(tables[sender.name].items()):
                path = (sender.asn, *route.as_path)
                if receiver.asn in path or network in receiver.connected():
                    continue
                best = mine.get(network)
                if best is None or len(path) < len(best.as_path):
                    mine[network] = Route(path, sender_ip)
                    changed = True
    return tables


def trace(lab: Lab, tables, source: Host, target: Host) -> tuple[list[str], str | None]:
    """Follows a packet from source's gateway to target. Returns the routers visited and any failure."""
    router = lab.router_owning(source.gateway)
    hops = []
    for _ in range(MAX_HOPS):
        hops.append(router.name)
        if any(target.address.ip in n for n in router.connected()):
            return hops, None
        candidates = [(n, r) for n, r in tables[router.name].items() if target.address.ip in n and r.next_hop]
        if not candidates:
            return hops, f"{router.name} has no route to {target.address.ip}"
        _, route = max(candidates, key=lambda c: c[0].prefixlen)
        router = lab.router_owning(route.next_hop)
    return hops, "routing loop"


def check(lab: Lab):
    problems = check_addressing(lab)
    sessions, session_problems = bgp_sessions(lab)
    problems += session_problems
    tables = run_bgp(lab, sessions)
    paths = {}
    for source in lab.hosts:
        for target in lab.hosts:
            if source is target or lab.router_owning(source.gateway) is None:
                continue
            hops, failure = trace(lab, tables, source, target)
            if failure:
                problems.append(f"{source.name} -> {target.name}: {failure}")
            paths[(source.name, target.name)] = hops
    return problems, sessions, tables, paths


def main(argv: list[str]) -> int:
    lab = Lab.load(Path(argv[0] if argv else "configs"))
    problems, sessions, tables, paths = check(lab)

    print("BGP sessions:")
    for router, peer, ip in sessions:
        print(f"  {router.name} (AS {router.asn}) -> {peer.name} (AS {peer.asn}) at {ip}")
    print("\nBGP tables:")
    for name, table in tables.items():
        for network, route in sorted(table.items(), key=lambda item: item[0]):
            via = f"via {route.next_hop}, AS path {' '.join(map(str, route.as_path))}" if route.next_hop else "local"
            print(f"  {name}: {network} {via}")
    print(f"\nTraced {len(paths)} PC-to-PC paths.")
    if problems:
        print(f"\n{len(problems)} problem(s):")
        for problem in problems:
            print(f"  {problem}")
        return 1
    print("Every PC can reach every other PC.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
