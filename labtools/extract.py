"""Exports the routers' running configs, the PCs' addresses and the cabling
from bgp-lab.pkt into configs/, so they can be read and diffed as text.

    python -m labtools.extract [bgp-lab.pkt] [configs]
"""

import csv
import sys
from pathlib import Path

from labtools import pkt


def _engine_name(device):
    return device.find("ENGINE").findtext("NAME")


def running_config(engine) -> str:
    lines = [line.text or "" for line in engine.find("RUNNINGCONFIG")]
    out = []
    for line in lines:
        # Collapse runs of "!" separators and blank lines into a single "!".
        if line.strip() in ("", "!"):
            if out and out[-1] != "!":
                out.append("!")
            continue
        out.append(line.rstrip())
    while out and out[0] == "!":
        out.pop(0)
    return "\n".join(out) + "\n"


def export(pkt_path: Path, out_dir: Path) -> list[Path]:
    root = pkt.read(pkt_path)
    devices = list(root.find("NETWORK/DEVICES"))
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []

    hosts = []
    for device in devices:
        engine = device.find("ENGINE")
        kind = engine.findtext("TYPE")
        name = engine.findtext("NAME")
        if kind == "Router":
            path = out_dir / f"{name.lower()}.cfg"
            path.write_text(running_config(engine), encoding="utf-8", newline="\n")
            written.append(path)
        elif kind == "Pc":
            port = next(p for p in engine.iter("PORT") if p.findtext("IP"))
            hosts.append((name, port.findtext("IP"), port.findtext("SUBNET"), engine.findtext("GATEWAY")))

    ref_to_name = {d.find("ENGINE").findtext("SAVE_REF_ID"): _engine_name(d) for d in devices}
    links = []
    for link in root.find("NETWORK/LINKS"):
        cable = link.find("CABLE")
        ports = [p.text for p in cable.findall("PORT")]
        a = ref_to_name[cable.findtext("FROM")]
        b = ref_to_name[cable.findtext("TO")]
        kind = "serial" if link.findtext("TYPE") == "eSerial" else "ethernet"
        links.append((a, ports[0], b, ports[1], kind))

    for filename, header, rows in (
        ("hosts.csv", ("pc", "ip", "mask", "gateway"), hosts),
        ("links.csv", ("device_a", "port_a", "device_b", "port_b", "kind"), links),
    ):
        path = out_dir / filename
        with path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(rows)
        written.append(path)
    return written


def main(argv: list[str]) -> int:
    pkt_path = Path(argv[0] if argv else "bgp-lab.pkt")
    out_dir = Path(argv[1] if len(argv) > 1 else "configs")
    for path in export(pkt_path, out_dir):
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
