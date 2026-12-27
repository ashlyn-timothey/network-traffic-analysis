import csv
import http.client
import io
import struct
import threading

import pytest

from airwire import finder, nearby
from airwire.engine import Engine
from airwire.finder import Found
from airwire.names import short_maker
from airwire.pcapio import Frame
from airwire.server import Server, devices_csv


def _dns_name(text):
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"


def _reply(*records):
    body = b"".join(_dns_name(owner) + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
                    for owner, kind, data in records)
    return struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + body


def test_mdns_reply_gives_name_model_and_features():
    found = Found("192.168.1.7")
    instance = b"\x0bLiving Room" + _dns_name("_googlecast._tcp.local")
    finder.read_mdns(_reply(
        ("_googlecast._tcp.local", 12, instance),
        ("tv.local", 1, bytes([192, 168, 1, 7])),
        ("x._googlecast._tcp.local", 16, b"\x0dmd=Chromecast\x0efn=Living Room"[:29]),
    ), found)
    assert found.names["given"] == "Living Room"
    assert found.names["mdns"] == "tv"
    assert found.model == "Chromecast" and found.features == {"Google Cast"}


@pytest.mark.parametrize("data", [b"", b"\0" * 12, b"\xff" * 300, _reply(
    ("a.local", 16, b"\xff"))])
def test_hostile_replies_are_survivable(data):
    finder.read_mdns(data, Found("192.168.1.7"))
    finder.read_netbios(data)


def test_netbios_name():
    entry = b"DESKTOP-7      \0\x04\x00"
    assert finder.read_netbios(b"AW\x84\0" + b"\0" * 52 + b"\x01" + entry) == "DESKTOP-7"


def test_names_are_cleaned():
    assert finder.device_name("none") is None
    assert finder.device_name("Freebox\\032Server") == "Freebox Server"
    assert finder.device_name("a\x1b[31m\nb") == "a [31m b"
    assert short_maker("Amazon Technologies Inc.") == "Amazon"


def test_description_is_only_fetched_from_the_device_itself(monkeypatch):
    def refuse(*_args, **_kwargs):
        raise AssertionError("must not connect")

    monkeypatch.setattr(finder.http.client, "HTTPConnection", refuse)
    for place in ("http://192.168.1.99/d.xml", "http://example.com/", "file:///etc/x",
                  "https://192.168.1.7/d.xml"):
        finder._describe(place, Found("192.168.1.7"))


def test_public_ranges_are_refused():
    with pytest.raises(nearby.NearbyError):
        finder.find("8.8.8.8")


def _syn(src, dst, port, ts):
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0,
                     bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    tcp = struct.pack("!HHIIBBHHH", 40000 + port % 20000, port, 1, 0, 0x50, 2, 1000, 0, 0)
    raw = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + ip + tcp
    return Frame(ts, 1, raw, len(raw))


@pytest.mark.parametrize("searching", [True, False])
def test_own_search_is_not_an_attack_but_other_scans_are(searching):
    engine = Engine()
    engine.add_own(["192.168.1.30"])
    if searching:
        engine.finding_until = 2000.0
    engine.feed_many(_syn("192.168.1.30", "192.168.1.9", p, 1000 + p / 100)
                     for p in range(1, 60))
    assert bool(engine.detect.alerts) is not searching
    engine.feed_many(_syn("192.168.1.66", "192.168.1.9", p, 1001 + p / 100)
                     for p in range(1, 60))
    assert any(a.actor == "192.168.1.66" for a in engine.detect.alerts)


def test_found_devices_reach_the_list_and_the_spreadsheet():
    engine = Engine()
    engine.add_found([
        Found("192.168.1.7", "02:00:00:00:00:07", {"router": "=HYPERLINK(1)"},
              ports={80: "HTTP"}, model="M1"),
        Found("192.168.1.8", "00:0e:58:00:00:08")], 1000.0)
    nodes = {n["ips"][0]: n for n in engine.snapshot()["nodes"]}
    assert nodes["192.168.1.7"]["about"]["ports"] == [[80, "HTTP"]]
    assert nodes["192.168.1.8"]["label"] == "Sonos speaker"
    rows = list(csv.DictReader(io.StringIO(devices_csv(nodes.values()))))
    assert rows[0]["Name"] == "'=HYPERLINK(1)" and rows[0]["Maker"] == "Hidden by device"


def test_only_the_page_itself_can_start_a_search():
    engine, calls = Engine(), []
    engine.finder = lambda: calls.append(1) or len(calls) == 1
    server = Server(engine, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = server.url[7:-1]

    def post(path="/api/search", **headers):
        link = http.client.HTTPConnection(host)
        link.request("POST", path, headers=headers)
        return link.getresponse().status

    try:
        assert post() == 403
        assert post(Origin="http://evil.example") == 403
        assert post(Origin="null") == 403
        assert not calls
        assert post("/api/other", Origin=f"http://{host}") == 404
        assert post(Origin=f"http://{host}") == 202
        assert post(Origin=f"http://{host}") == 409
        engine.finder = None
        assert post(Origin=f"http://{host}") == 404
    finally:
        server.shutdown()


def test_placeholder_names_in_traffic_are_ignored():
    engine = Engine()
    engine.add_neighbours([("192.168.1.8", "00:0e:58:00:00:08")], 1.0)
    engine._name("192.168.1.8", "mdns", "none")
    assert engine.snapshot()["nodes"][0]["label"] == "Sonos speaker"


def test_extra_router_addresses_join_the_router_but_devices_do_not():
    engine = Engine()
    engine.add_neighbours([("192.168.1.1", "00:04:20:00:00:01")], 1.0)
    engine.gateways.add("192.168.1.1")
    engine.nodes["192.168.1.1"].names["ssdp"] = "Home Router"
    for ip, name in (("fd00:1::1", None), ("fd00:1::53", "Home-Router"),
                     ("fd00:1::abcd", None)):
        node = engine.nodes[engine.node_for(ip, None, 1.0)]
        node.up = 100
        if name:
            node.names["mdns"] = name
    shown = {n["label"]: n["ips"] for n in engine.snapshot()["nodes"]}
    assert set(shown["Home Router"]) == {"192.168.1.1", "fd00:1::1", "fd00:1::53"}
    assert shown["fd00:1::abcd"] == ["fd00:1::abcd"]


def test_a_product_name_gives_way_to_a_real_one():
    engine = Engine()
    engine.add_found([Found("192.168.1.9", "b6:00:00:00:00:09",
                            {"mdns": "Mac", "router": "studio"})], 1.0)
    node = engine.snapshot()["nodes"][0]
    assert (node["label"], node["aka"], node["kind"]) == ("studio", ["Mac"], "computer")


def test_read_banner_is_short_and_printable():
    assert finder.read_banner(80, b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n") == "nginx/1.25"
    assert finder.read_banner(22, b"SSH-2.0-OpenSSH_9.6\r\nextra") == "SSH-2.0-OpenSSH_9.6"
    assert finder.read_banner(23, b"login: ") == "login:"
    assert finder.read_banner(443, b"") == ""
    assert len(finder.read_banner(22, b"A" * 200)) == 60


def test_security_notes_flag_risky_ports_in_order():
    found = finder.Found("192.168.1.5")
    found.ports = {22: "SSH", 23: "Telnet", 80: "HTTP", 8080: "HTTP", 6379: "Redis"}
    notes = finder.security_notes(found)
    severities = [n[0] for n in notes]
    assert severities == sorted(severities, key=["high", "medium", "low"].index)
    titles = [n[1] for n in notes]
    assert "Telnet is open" in titles and "A database (Redis) is open" in titles
    assert "Web page without encryption" in titles
    found.ports[443] = "HTTPS"
    assert "Web page without encryption" not in [n[1] for n in finder.security_notes(found)]


def test_many_open_ports_is_noted():
    found = finder.Found("192.168.1.5")
    found.ports = {p: "x" for p in range(6000, 6012)}
    assert any(n[1].startswith("Many open ports") for n in finder.security_notes(found))


def test_scan_port_reads_a_greeting_and_sees_a_closed_port():
    import socket
    import threading

    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def serve():
        link, _ = server.accept()
        with link:
            link.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")

    threading.Thread(target=serve, daemon=True).start()
    assert finder._scan_port("127.0.0.1", port) == "SSH-2.0-OpenSSH_9.6"
    server.close()
    assert finder._scan_port("127.0.0.1", port) is None


def test_scan_results_carry_notes_and_banners_into_about():
    engine = Engine()
    found = Found("192.168.1.9", "b6:00:00:00:00:09")
    found.ports = {23: "Telnet", 80: "HTTP"}
    found.banners = {80: "nginx", 23: ""}
    found.notes = finder.security_notes(found)
    engine.add_found([found], 1000.0)
    node = next(n for n in engine.snapshot()["nodes"] if "192.168.1.9" in n["ips"])
    assert node["about"]["banners"] == {"80": "nginx"}
    assert any(note[1] == "Telnet is open" for note in node["about"]["notes"])
