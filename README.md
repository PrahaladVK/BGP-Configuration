# BGP Configuration

A Cisco Packet Tracer lab that connects three autonomous systems with eBGP. It was my Computer Networks lab assessment.

![Topology](docs/topology.png)

Each AS has one router, one switch and three PCs. The routers are chained by serial links, so traffic between AS 1 and AS 3 passes through AS 2.

## Files

- `bgp-lab.pkt`: the lab. Open it in Packet Tracer 8.2 or newer.
- `configs/`: the routers' running configs, the PCs' addresses and the cabling, exported from `bgp-lab.pkt` as text.
- `report.pdf`: the lab report.
- `labtools/`: the exporter and the checker described below.

## Addressing

| Device  | Interface | Address      | Network    | Gateway    |
| ------- | --------- | ------------ | ---------- | ---------- |
| Router0 | Fa0/0     | 10.10.10.1   | 10.0.0.0/8 |            |
| Router0 | Se2/0     | 40.40.40.1   | 40.0.0.0/8 |            |
| Router1 | Fa0/0     | 20.20.20.1   | 20.0.0.0/8 |            |
| Router1 | Se2/0     | 40.40.40.2   | 40.0.0.0/8 |            |
| Router1 | Se3/0     | 50.50.50.1   | 50.0.0.0/8 |            |
| Router2 | Fa0/0     | 30.30.30.1   | 30.0.0.0/8 |            |
| Router2 | Se2/0     | 50.50.50.2   | 50.0.0.0/8 |            |
| PC0-PC2 | Fa0       | 10.10.10.2-4 | 10.0.0.0/8 | 10.10.10.1 |
| PC3-PC5 | Fa0       | 20.20.20.2-4 | 20.0.0.0/8 | 20.20.20.1 |
| PC6-PC8 | Fa0       | 30.30.30.2-4 | 30.0.0.0/8 | 30.30.30.1 |

## BGP

Router0, in AS 1:

```
router bgp 1
 neighbor 40.40.40.2 remote-as 2
 network 10.0.0.0
 network 40.0.0.0
```

Router1, in AS 2:

```
router bgp 2
 neighbor 40.40.40.1 remote-as 1
 neighbor 50.50.50.2 remote-as 3
 network 20.0.0.0
 network 40.0.0.0
 network 50.0.0.0
```

Router2, in AS 3:

```
router bgp 3
 neighbor 50.50.50.1 remote-as 2
 network 30.0.0.0
 network 50.0.0.0
```

The `network` statements have no mask, so they use the classful /8. To see the sessions and routes on a router, use `show ip bgp summary`, `show ip bgp` and `show ip route` in its CLI. A packet from PC0 to PC8 goes through Router0, Router1 and Router2.

The three routers all keep the default hostname `Router`; the names Router0-2 are their Packet Tracer device names.

The report's CLI screenshots use AS numbers 1000, 2000 and 3000, and its network table lists interfaces (G0/0, S0/1/0) that differ from the saved lab. The configs above are what `bgp-lab.pkt` contains.

## Checks

The checker reads `configs/` and confirms that the addressing and cabling line up, that every BGP session would come up (directly connected, matching `remote-as` on both sides), and that every `network` statement matches a connected network. It then simulates the route exchange and traces a packet between every pair of PCs.

```
python -m labtools.check
```

To export `configs/` again after changing the lab in Packet Tracer:

```
python -m labtools.extract
```

Both need Python 3.10 or newer and nothing else. Packet Tracer encrypts `.pkt` files with Twofish, so `labtools/twofish.py` contains a small implementation of it.

The tests break the configs on purpose (wrong `remote-as`, a missing `neighbor`, an unadvertised LAN, a shut-down link, a wrong gateway) and check that each problem is caught. CI runs ruff, the tests, the checker, and a check that `configs/` still matches `bgp-lab.pkt`.

```
pip install -r requirements-dev.txt
ruff check .
pytest
```
