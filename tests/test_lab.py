import shutil
from pathlib import Path

import pytest

from labtools import extract, pkt
from labtools.check import Lab, check, main

ROOT = Path(__file__).resolve().parent.parent
CONFIGS = ROOT / "configs"


@pytest.fixture
def lab_copy(tmp_path):
    """A writable copy of configs/ for tests that break something."""
    folder = tmp_path / "configs"
    shutil.copytree(CONFIGS, folder)
    return folder


def edit(path: Path, old: str, new: str):
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


def problems_in(folder: Path) -> list[str]:
    return check(Lab.load(folder))[0]


def test_exported_configs_match_the_pkt(tmp_path):
    written = extract.export(ROOT / "bgp-lab.pkt", tmp_path)
    assert {p.name for p in written} == {p.name for p in CONFIGS.iterdir()}
    for path in written:
        assert path.read_text(encoding="utf-8") == (CONFIGS / path.name).read_text(encoding="utf-8"), path.name


def test_pkt_rejects_other_files():
    with pytest.raises(pkt.PktError):
        pkt.decode(b"not a packet tracer file at all")


def test_lab_as_saved_has_no_problems():
    problems, sessions, tables, paths = check(Lab.load(CONFIGS))
    assert problems == []
    assert len(sessions) == 4
    assert len(paths) == 9 * 8
    assert {r.asn for r in Lab.load(CONFIGS).routers.values()} == {1, 2, 3}
    # AS 1 reaches AS 3 through AS 2.
    assert paths[("PC0", "PC8")] == ["Router0", "Router1", "Router2"]
    assert tables["Router0"][next(n for n in tables["Router0"] if str(n) == "30.0.0.0/8")].as_path == (2, 3)


def test_main_reports_success(capsys):
    assert main([str(CONFIGS)]) == 0
    assert "Every PC can reach every other PC." in capsys.readouterr().out


def test_wrong_remote_as_drops_the_session(lab_copy):
    # The report's screenshots use AS 1000/2000/3000; mixing them with the lab's numbers breaks peering.
    edit(lab_copy / "router0.cfg", "neighbor 40.40.40.2 remote-as 2", "neighbor 40.40.40.2 remote-as 2000")
    problems = problems_in(lab_copy)
    assert any("remote-as 2000, but Router1 is in AS 2" in p for p in problems)
    assert any(p.startswith("PC0 -> PC8") for p in problems)
    assert not any(p.startswith("PC6 -> PC3") for p in problems)


def test_missing_neighbor_on_one_side(lab_copy):
    edit(lab_copy / "router2.cfg", " neighbor 50.50.50.1 remote-as 2\n", "")
    problems = problems_in(lab_copy)
    assert any("Router1: Router2 has no matching 'neighbor 50.50.50.1 remote-as 2'" in p for p in problems)
    assert any(p.startswith("PC3 -> PC6") for p in problems)


def test_unadvertised_lan_is_unreachable(lab_copy):
    edit(lab_copy / "router2.cfg", " network 30.0.0.0\n", "")
    problems = problems_in(lab_copy)
    assert "PC0 -> PC6: Router0 has no route to 30.30.30.2" in problems
    assert not any(p.startswith("PC6 -> PC7") for p in problems)


def test_network_statement_must_match_a_connected_network(lab_copy):
    edit(lab_copy / "router0.cfg", "network 10.0.0.0", "network 10.0.0.0 mask 255.255.0.0")
    assert "Router0 advertises 10.0.0.0/16, which isn't one of its connected networks" in problems_in(lab_copy)


def test_shut_down_serial_link(lab_copy):
    edit(
        lab_copy / "router1.cfg", " ip address 50.50.50.1 255.0.0.0\n", " ip address 50.50.50.1 255.0.0.0\n shutdown\n"
    )
    problems = problems_in(lab_copy)
    assert "Router1 Serial3/0 is cabled but shut down" in problems
    assert any("neighbor 50.50.50.2 (Router2) isn't directly connected" in p for p in problems)


def test_serial_ends_on_different_subnets(lab_copy):
    edit(lab_copy / "router2.cfg", "ip address 50.50.50.2 255.0.0.0", "ip address 60.60.60.2 255.0.0.0")
    assert any("are on different subnets" in p for p in problems_in(lab_copy))


def test_pc_with_wrong_gateway(lab_copy):
    edit(lab_copy / "hosts.csv", "PC4,20.20.20.3,255.0.0.0,20.20.20.1", "PC4,20.20.20.3,255.0.0.0,20.20.20.9")
    assert "no router on PC4's switch has its gateway address 20.20.20.9" in problems_in(lab_copy)


def test_main_reports_problems(lab_copy, capsys):
    edit(lab_copy / "router2.cfg", " network 30.0.0.0\n", "")
    assert main([str(lab_copy)]) == 1
    assert "problem(s):" in capsys.readouterr().out


def test_twofish_matches_the_published_test_vector():
    from labtools.twofish import Twofish

    # Twofish paper, 128-bit key, first entry of the ECB table: all-zero key and plaintext.
    assert Twofish(bytes(16)).encrypt(bytes(16)).hex().upper() == "9F589F5CF6122C32B6BFEC2F2AE8C35A"
    # The next entry encrypts the previous ciphertext under the zero key.
    first = Twofish(bytes(16)).encrypt(bytes(16))
    assert Twofish(bytes(16)).encrypt(first).hex().upper() == "D491DB16E7B1C39E86CB086B789F5419"
