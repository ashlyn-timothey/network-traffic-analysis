"""Detection behaviour: what must be caught, and what must stay quiet."""

import json
import random

import pytest

from airwire.demo import AP, DEVICES, SSID, TWIN, Studio, scene
from airwire.engine import Engine
from airwire.pcapio import Frame
from tools.pcap_fixtures import (
    MAC_A, MAC_B, arp_reply, eth, icmp_frame, ipv4, tcp, tcp_frame,
)

LAPTOP, NAS = DEVICES["laptop"][0], DEVICES["nas"][0]


def analyse(frames, **options):
    engine = Engine(**options)
    engine.feed_many(frames)
    assert engine.errors == 0, engine.warnings
    return engine.snapshot()


def timed(raws, gap=0.05):
    return [Frame(1000 + i * gap, 1, raw, len(raw)) for i, raw in enumerate(raws)]


def kinds(state):
    return {alert["type"] for alert in state["alerts"]}


@pytest.fixture(scope="module")
def demo():
    return analyse(scene(), simulated=True)


def test_demo_tells_one_connected_break_in_story(demo):
    worst = demo["incidents"][0]
    found = {a["type"] for a in demo["alerts"] if a["id"] in worst["alerts"]}
    assert worst["severity"] == "critical"
    assert found == {"host_sweep", "port_scan", "brute_force", "beaconing",
                     "dns_tunnel", "exfiltration"}
    assert "doorbell-cam" in worst["headline"] and "family-nas" in worst["headline"]
    assert len(demo["incidents"]) == 4


def test_demo_wifi_attacks_are_joined_by_network_name(demo):
    incident = next(i for i in demo["incidents"] if "Hearth" in i["headline"])
    found = {a["type"] for a in demo["alerts"] if a["id"] in incident["alerts"]}
    assert found == {"wifi_deauth", "evil_twin"}


def test_silent_addresses_are_not_counted_as_devices(demo):
    assert demo["meta"]["devices"] == len(DEVICES)
    assert {n["label"] for n in demo["nodes"] if n["local"]} >= {
        name for _, _, name in DEVICES.values() if name != "home-router"}


def test_ordinary_home_traffic_raises_only_the_real_exposure():
    assert kinds(analyse(scene(attacks=False))) == {"cleartext_login"}


@pytest.mark.parametrize("sites,port", [(40, 443), (40, 80)])
def test_browsing_many_answering_sites_is_quiet(sites, port):
    studio = Studio(0)
    for i in range(sites):
        studio.session(i * 0.5, LAPTOP, f"198.51.100.{i + 1}", port, 900, 9000)
    assert not kinds(analyse(studio.frames))


def test_many_irregular_connections_to_one_site_are_quiet():
    studio, rnd = Studio(0), random.Random(5)
    for i in range(150):
        studio.session(i * 2 + rnd.random() * 1.9, LAPTOP, "198.51.100.9", 443)
    assert not kinds(analyse(studio.frames))


@pytest.mark.parametrize("flags,flavor", [
    (0x01, "FIN"), (0x00, "NULL"), (0x29, "Xmas"), (0x03, "SYN+FIN")])
def test_stealth_scans(flags, flavor):
    state = analyse(timed(
        tcp_frame("10.0.0.5", "10.0.0.9", port, flags) for port in range(1, 31)))
    assert kinds(state) == {"stealth_scan"}
    assert flavor in state["alerts"][0]["why"]


def test_ipv6_scan():
    def address(last):
        return b"\xfd" + bytes(14) + bytes([last])

    raws = [eth(MAC_B, MAC_A, 0x86DD, b"\x60\0\0\0\0\x14\x06\x40" + address(1)
                + address(2) + tcp(40000, port, 2)) for port in range(1, 31)]
    assert kinds(analyse(timed(raws))) == {"port_scan"}


def test_port_scan_threshold_and_exact_count():
    def scan(count):
        return analyse(timed(
            tcp_frame("10.0.0.5", "10.0.0.9", port, 2) for port in range(1, count + 1)))

    assert not kinds(scan(14))
    assert "tried 100 different ports" in scan(100)["alerts"][0]["why"]


def test_slow_scan_is_caught_but_only_with_enough_ports():
    frames = [Frame(i * 20.0, 1, tcp_frame("10.0.0.5", "10.0.0.9", port, 2), 54)
              for i, port in enumerate(range(1, 45))]
    assert kinds(analyse(frames)) == {"port_scan"}
    assert not kinds(analyse(frames[:20]))


def test_syn_scan_of_ssh_is_not_called_password_guessing():
    studio = Studio(0)
    for i in range(40):
        port = studio.next_port()
        studio.tcp(i * 0.2, LAPTOP, port, NAS, 22, 2, seq=i + 1)
        studio.tcp(i * 0.2 + 0.01, NAS, 22, LAPTOP, port, 18)
    assert "brute_force" not in kinds(analyse(studio.frames))


def test_spoofed_syn_flood_has_no_named_culprit():
    raws = [tcp_frame(f"198.51.{i % 200}.{i % 250}", "10.0.0.9", 80, 2)
            for i in range(400)]
    state = analyse(timed(raws, 0.005))
    assert kinds(state) == {"syn_flood"}
    assert state["alerts"][0]["actor"] is None


def test_arp_handover_is_quiet_but_a_live_conflict_is_not():
    other = b"\x02\0\0\0\0\x0c"
    handover = timed([arp_reply("10.0.0.1", MAC_A)]) + [
        Frame(2000 + i * 30, 1, arp_reply("10.0.0.1", other), 42) for i in range(20)]
    assert not kinds(analyse(handover))
    fight = timed([arp_reply("10.0.0.1", MAC_A if i % 2 else other)
                   for i in range(12)], 1)
    assert kinds(analyse(fight)) == {"arp_spoof"}


def test_ping_sweep_and_tunnel():
    sweep = timed(icmp_frame("10.0.0.5", f"10.0.0.{i}") for i in range(20, 40))
    assert kinds(analyse(sweep)) == {"host_discovery"}

    def ping(body):
        return eth(MAC_B, MAC_A, 0x0800, ipv4(
            "10.0.0.5", "203.0.113.5", 1, b"\x08\0\0\0\0\x01\0\x01" + body))

    rnd = random.Random(1)
    assert kinds(analyse(timed(ping(rnd.randbytes(600)) for _ in range(40)))) == {
        "icmp_tunnel"}
    assert not kinds(analyse(timed(ping(b"a" * 600) for _ in range(40))))


def test_named_periodic_destination_is_only_low_severity():
    studio = Studio(0)
    studio.dns(0, LAPTOP, "updates.example.com", "198.51.100.77")
    for i in range(15):
        studio.session(5 + i * 60, LAPTOP, "198.51.100.77", 443, 700, 700)
    state = analyse(studio.frames)
    assert [(a["type"], a["severity"]) for a in state["alerts"]] == [
        ("beaconing", "low")]


def test_second_dhcp_server_name_poisoning_and_mining():
    studio = Studio(0)
    studio.dhcp(1, "laptop")
    real = DEVICES["router"]
    try:
        DEVICES["router"] = ("192.168.1.99", "02:00:00:00:00:99", "fake")
        studio.dhcp(5, "phone")
    finally:
        DEVICES["router"] = real
    for i, name in enumerate(("fileserv", "printsrv", "wpad", "intranet")):
        question = bytes([len(name)]) + name.encode() + b"\0\0\x01\0\x01"
        studio.udp(10 + i, "192.168.1.77", 5355, LAPTOP, 50000 + i,
                   b"\0\x01\x80\0\0\x01\0\x01\0\0\0\0" + question
                   + b"\xc0\x0c\0\x01\0\x01\0\0\0\x1e\0\x04\xc0\xa8\x01\x4d")
    studio.session(20, NAS, "203.0.113.9", 3333,
                   first=b'{"id":1,"method":"mining.subscribe","params":[]}\n')
    assert kinds(analyse(studio.frames)) == {
        "rogue_dhcp", "name_poisoning", "cryptomining"}


def test_blocklist_matches_parent_domains_and_trust_silences():
    studio = Studio(0)
    studio.dns(0, LAPTOP, "a.b.bad.example", "198.51.100.5")
    studio.dns(1, LAPTOP, "notbad.example", "198.51.100.6")
    state = analyse(studio.frames, blocklist=["bad.example"])
    assert [a["type"] for a in state["alerts"]] == ["blocklist"]
    assert not kinds(analyse(studio.frames, blocklist=["bad.example"],
                             trusted=[LAPTOP]))


def test_host_with_public_ipv6_is_a_device_not_a_router():
    def v6(source, destination, mac_from, mac_to):
        return eth(mac_to, mac_from, 0x86DD, b"\x60\0\0\0\0\x14\x06\x40"
                   + bytes.fromhex(source) + bytes.fromhex(destination)
                   + tcp(40000, 443, 0x10))

    me, site = "2a00" + "11" * 14, "2606" + "22" * 14
    raws = [eth(MAC_B, MAC_A, 0x0800, ipv4("10.0.0.5", "198.51.100.1", 6,
                                          tcp(40000, 443, 16))),
            eth(MAC_A, MAC_B, 0x0800, ipv4("198.51.100.1", "10.0.0.5", 6,
                                          tcp(443, 40000, 16)))]
    raws += [v6(me, site, MAC_A, MAC_B), v6(site, me, MAC_B, MAC_A)] * 4
    state = analyse(timed(raws))
    local = [n for n in state["nodes"] if n["local"]]
    assert len(local) == 1 and len(local[0]["ips"]) == 2
    assert local[0]["kind"] != "router"


# -- Wi-Fi --------------------------------------------------------------------

def test_evil_twin_needs_a_security_mismatch():
    studio = Studio(0)
    for i in range(5):
        studio.beacon(i, AP, SSID, True)
        studio.beacon(i + 0.5, "24:a4:3c:10:20:31", SSID, True, 11)  # a mesh node
    assert not kinds(analyse(studio.frames))
    studio.beacon(6, TWIN, SSID, False)
    assert kinds(analyse(studio.frames)) == {"evil_twin"}


def test_short_deauth_burst_is_quiet_and_karma_is_caught():
    studio = Studio(0)
    for i in range(8):
        studio.air(i * 0.1, 12, "ff:ff:ff:ff:ff:ff", AP, AP, b"\x03\0")
    assert not kinds(analyse(studio.frames))
    for i, name in enumerate((b"Home", b"Hotel", b"Airport", b"Cafe", b"Office")):
        studio.air(5 + i, 5, "02:00:00:00:00:01", TWIN, TWIN,
                   bytes(8) + b"\x64\0\x01\0" + bytes([0, len(name)]) + name)
    assert "wifi_karma" in kinds(analyse(studio.frames))


# -- privacy and resilience ---------------------------------------------------

def test_passwords_never_reach_state_or_evidence():
    studio = Studio(0)
    secret = b"hunter2-secret"
    studio.session(0, LAPTOP, NAS, 21, first=b"PASS " + secret + b"\r\n")
    studio.session(5, LAPTOP, NAS, 80, first=b"GET / HTTP/1.1\r\nHost: nas\r\n"
                   b"Authorization: Basic aHVudGVyMi1zZWNyZXQ=\r\n\r\n")
    engine = Engine()
    engine.feed_many(studio.frames)
    state = engine.snapshot()
    assert kinds(state) == {"cleartext_login"}
    text = json.dumps(state)
    assert "hunter2" not in text and "aHVudGVy" not in text
    for alert in state["alerts"]:
        raw = b"".join(f.raw for f in engine.alert_frames(alert["id"]))
        assert raw and secret not in raw and b"Basic" not in raw


def test_random_damage_never_breaks_the_engine():
    rnd, base = random.Random(11), scene()[::40]
    links = [0, 1, 101, 105, 113, 127, 276]
    for _ in range(6):
        engine = Engine()
        for frame in base:
            raw = bytearray(frame.raw)
            for _ in range(rnd.randint(1, 6)):
                raw[rnd.randrange(len(raw))] = rnd.randrange(256)
            link = rnd.choice([frame.linktype] * 3 + links)
            engine.feed(Frame(frame.ts, link, bytes(raw[: rnd.randrange(len(raw)) + 1]),
                              frame.wire_len))
        assert engine.errors == 0, engine.warnings
        json.dumps(engine.snapshot())


def test_memory_stays_bounded_with_hostile_addresses():
    engine = Engine()
    engine.feed_many(timed(
        [tcp_frame(f"198.{18 + i % 2}.{i // 250 % 250}.{i % 250}", "10.0.0.9",
                   i % 60000 + 1, 2) for i in range(25000)], 0.001))
    assert len(engine.nodes) <= 20001 and engine.errors == 0
    assert len(engine.snapshot()["nodes"]) <= 240


def test_timeline_folds_and_keeps_every_byte():
    raw = tcp_frame("10.0.0.5", "10.0.0.9", 80, 16)
    state = analyse([Frame(i * 50.0, 1, raw, 54) for i in range(500)])
    buckets = state["timeline"]["buckets"]
    assert len(buckets) <= 300
    assert sum(size for size, _ in buckets) == 500 * 54
    assert sum(size for _, size in state["edges"][0]["buckets"]) == 500 * 54


def test_system_neighbours_identify_the_router():
    engine = Engine()
    engine.add_neighbours([("10.0.0.1", "02:00:00:00:00:0b"),
                           ("10.0.0.7", "b8:27:eb:00:00:07")], 1000)
    raw = eth(MAC_A, MAC_B, 0x0800, ipv4("198.51.100.1", "10.0.0.5", 6,
                                        tcp(443, 40000, 16)))
    engine.feed_many(timed([raw] * 4))
    kinds_by_ip = {n["ips"][0]: n["kind"] for n in engine.snapshot()["nodes"]}
    assert kinds_by_ip["10.0.0.1"] == "router"
    assert kinds_by_ip["10.0.0.7"] == "computer"


def test_udp_scan_is_blamed_on_the_scanner():
    def refused(port):
        inner = ipv4("10.0.0.5", "10.0.0.9", 17,
                     b"\x9c\x40" + port.to_bytes(2, "big") + b"\0\x08\0\0")
        return eth(MAC_A, MAC_B, 0x0800, ipv4(
            "10.0.0.9", "10.0.0.5", 1, b"\x03\x03\0\0\0\0\0\0" + inner))

    state = analyse(timed((refused(port) for port in range(100, 120)), 1))
    assert kinds(state) == {"udp_scan"}
    assert state["alerts"][0]["actor_label"] == "10.0.0.5"


def test_generated_domains_need_many_failures():
    def lookups(count):
        studio = Studio(0)
        for i in range(count):
            studio.dns(i, LAPTOP, f"qx{i}zkw.example{i}", rcode=3)
        return kinds(analyse(studio.frames))

    assert lookups(25) == {"dga"}
    assert not lookups(10)


def test_lateral_movement_counts_completed_admin_sessions():
    studio = Studio(0)
    for i in range(6):
        studio.session(i * 30, LAPTOP, f"192.168.1.{100 + i}", 3389)
    assert kinds(analyse(studio.frames)) == {"lateral_movement"}


def test_outdated_tls_is_reported_from_the_server_reply():
    studio, port = Studio(0), 50000
    hello = b"\x02\0\0\x26\x03\x01" + bytes(32) + b"\0\0\x2f\0"
    studio.tcp(0, LAPTOP, port, NAS, 443, 2)
    studio.tcp(0.1, NAS, 443, LAPTOP, port, 18)
    studio.tcp(0.2, LAPTOP, port, NAS, 443, 16)
    studio.tcp(0.3, NAS, 443, LAPTOP, port, 24,
               b"\x16\x03\x01" + len(hello).to_bytes(2, "big") + hello)
    state = analyse(studio.frames)
    assert kinds(state) == {"legacy_tls"} and "TLS 1.0" in state["alerts"][0]["why"]


def test_fake_network_flood_ignores_networks_seen_at_startup():
    def networks(start):
        studio = Studio(0)
        studio.beacon(0, AP, SSID, True)
        for i in range(120):
            studio.beacon(start + i * 0.1, f"02:00:00:00:01:{i:02x}", f"net{i}", True)
        return kinds(analyse(studio.frames))

    assert not networks(1)
    assert networks(60) == {"wifi_beacon_flood"}


def test_every_rule_is_exercised_by_a_test():
    from pathlib import Path

    from airwire.rules import RULES

    text = Path(__file__).read_text("utf-8")
    assert [name for name in RULES if f'"{name}"' not in text] == []


def test_every_detection_has_a_plain_explanation_it_can_fill_in():
    import string

    from airwire.rules import PLAIN, RULES

    def names(*texts):
        return {field for text in texts for _, field, _, _ in
                string.Formatter().parse(text) if field}

    assert set(PLAIN) - {"brute_force_success"} == set(RULES)
    for key, plain in PLAIN.items():
        rule = RULES["brute_force" if key == "brute_force_success" else key]
        known = names(rule.why, rule.story, *rule.steps) | {"actor", "target"}
        assert names(*plain) <= known, key


def test_demo_break_in_is_explained_simply():
    from airwire.demo import scene
    from airwire.engine import Engine

    engine = Engine()
    engine.feed_many(scene())
    worst = engine.snapshot()["incidents"][0]
    assert worst["title"] == "family-nas was probably broken into"
    assert worst["todo"][0].startswith("Disconnect doorbell-cam and family-nas")
    assert not any("backup" in step for step in worst["todo"])
    assert [(hop["from_label"], hop["to_label"]) for hop in worst["path"]] == [
        ("doorbell-cam", "family-nas"), ("family-nas", "203.0.113.66")]
    assert "?" not in worst["title"] + worst["impact"] + "".join(worst["todo"])


def test_the_machine_running_airwire_is_labelled():
    from airwire.demo import scene
    from airwire.engine import Engine

    engine = Engine()
    engine.add_own(["192.168.1.60", "fe80::1"])
    engine.feed_many(scene())
    labels = {n["label"]: n["ips"] for n in engine.snapshot()["nodes"]}
    assert "192.168.1.60" in labels["this computer"]
    assert "doorbell-cam" not in labels


def test_an_unidentified_own_machine_counts_as_a_computer():
    from airwire.engine import Engine, Node

    engine = Engine()
    engine.add_own(["192.168.1.30"])
    node = Node("192.168.1.30", True, 1.0)
    node.ips, node.up = ["192.168.1.30"], 500
    engine.nodes[node.id] = node
    shown = engine.snapshot()["nodes"][0]
    assert (shown["label"], shown["kind"]) == ("this computer", "computer")


def test_new_devices_are_pointed_out_after_the_first_day(tmp_path):
    from airwire.known import Known

    path = tmp_path / "devices.json"

    def home(*devices):
        engine = Engine()
        engine.known = Known(path)
        engine.gateways.add("192.168.1.1")
        engine.add_own(["192.168.1.30"])
        engine.add_neighbours([("192.168.1.1", "00:04:20:00:00:01"),
                               ("192.168.1.30", "00:04:20:00:00:30"), *devices], 1000.0)
        return engine

    phone, stranger = ("192.168.1.7", "00:04:20:00:00:07"), ("192.168.1.8", "b6:00:00:00:00:08")
    first = home(phone)
    first.check_known(1000.0, learned=True)
    assert not first.detect.alerts

    later = home(phone, stranger)
    later.check_known(9000.0)
    assert {(a.type, a.actor) for a in later.detect.alerts} == {("new_device", "192.168.1.8")}
    assert later.snapshot()["incidents"][0]["title"] == "192.168.1.8 is new on your network"
    assert later.recognise(stranger[1], name="Mum's\nphone", mine=True)
    state = later.snapshot()
    assert not state["incidents"]
    assert "Mum's phone" in {n["label"] for n in state["nodes"]}

    again = home(phone, stranger)
    again.check_known(20000.0)
    assert not again.detect.alerts
    assert "Mum's phone" in {n["label"] for n in again.snapshot()["nodes"]}
    assert not again.recognise("00:00:00:00:00:99", mine=True)


@pytest.mark.parametrize("text", ["", "[]", "{", '{"networks": {"a": 1}}',
                                  '{"networks": {"a": {"learned": 1, "devices": {"m": 3}}}}'])
def test_a_damaged_memory_file_is_kept_and_reported(tmp_path, text):
    from airwire.known import Known

    path = tmp_path / "devices.json"
    path.write_text(text)
    known = Known(path)
    assert known.problem and not known.networks
    assert (tmp_path / "devices.damaged.json").read_text() == text
