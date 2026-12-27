"""Files, decoders, operating-system output, web server and command line."""

import gzip
import http.client
import json
import struct
import threading

import pytest

from airwire import apps, cli, live, nearby
from airwire.decode import decode
from airwire.demo import C2, Studio, client_hello, scene
from airwire.engine import Engine
from airwire.names import base_domain, vendor
from airwire.pcapio import (
    CaptureError, CaptureReader, Frame, pcap_bytes, write_pcapng,
)
from airwire.server import Server, page
from tools.pcap_fixtures import build_pcap, build_pcapng, tcp_frame

JA4 = "t13d0705h2_04ca88ad2b9b_beb9f91c6f80"
SCAN = [tcp_frame("10.0.0.5", "10.0.0.9", port, 2) for port in range(1, 41)]


def read(tmp_path, data, name="x.pcap"):
    path = tmp_path / name
    path.write_bytes(data)
    reader = CaptureReader(path)
    return list(reader), reader.warnings


def test_truncated_capture_keeps_what_was_recorded(tmp_path):
    for build in (build_pcap, build_pcapng):
        frames, warnings = read(tmp_path, build(SCAN)[:-5])
        assert len(frames) == 39 and len(warnings) == 1


def test_gzip_and_simple_packet_blocks(tmp_path):
    frames, _ = read(tmp_path, gzip.compress(build_pcap(SCAN)))
    assert len(frames) == 40
    data = build_pcapng(SCAN)[:48]
    raw = SCAN[0] + b"\0" * (-len(SCAN[0]) % 4)
    size = 16 + len(raw)
    data += struct.pack("<III", 3, size, len(SCAN[0])) + raw + struct.pack("<I", size)
    frames, _ = read(tmp_path, data)
    assert [f.raw for f in frames] == [SCAN[0]]


def test_non_capture_is_rejected(tmp_path):
    with pytest.raises(CaptureError):
        read(tmp_path, b"not a capture at all")


def test_mixed_link_types_survive_a_round_trip(tmp_path):
    frames = scene()[:3000]
    write_pcapng(tmp_path / "a.pcapng", frames)
    again = list(CaptureReader(tmp_path / "a.pcapng"))
    assert [(f.linktype, f.raw, f.wire_len) for f in again] == [
        (f.linktype, f.raw, f.wire_len) for f in frames]
    assert abs(again[-1].ts - frames[-1].ts) < 1e-5


@pytest.mark.parametrize("link,header", [
    (113, b"\0\0\0\x01\0\x06" + bytes(8) + b"\x08\0"), (101, b""),
    (276, b"\x08\0" + bytes(9) + b"\x06" + bytes(8)), (0, b"\x02\0\0\0")])
def test_link_types_other_than_ethernet(link, header):
    raw = header + SCAN[0][14:]
    packet = decode(Frame(0, link, raw, len(raw)))
    assert (packet.src, packet.dst, packet.dport, packet.flags) == (
        "10.0.0.5", "10.0.0.9", 1, 2)


def test_client_hello_split_across_segments_is_named():
    hello, studio = client_hello("shop.example.com"), Studio(0)
    port, args = 50000, ("192.168.1.21", 50000, "198.51.100.8", 443)
    studio.tcp(0, *args, 2)
    studio.tcp(0.1, args[2], 443, args[0], port, 18)
    studio.tcp(0.2, *args, 16)
    studio.tcp(0.3, *args, 24, hello[:60])
    studio.tcp(0.4, *args, 24, hello[60:])
    engine = Engine()
    engine.feed_many(studio.frames)
    remote = next(n for n in engine.snapshot()["nodes"] if not n["local"])
    assert remote["label"] == "example.com"


def test_ja4_matches_wireshark():
    # Value produced by TShark 4.6.9 for this exact hello.
    assert apps.parse_client_hello(client_hello("github.com", 6)).ja4 == JA4


def test_dns_compression_loop_is_refused():
    assert apps.parse_dns(b"\0\x01\x81\x80\0\x01\0\0\0\0\0\0\xc0\x0c\0\x01\0\x01") is None


def test_names():
    assert base_domain("a.b.example.co.uk") == "example.co.uk"
    assert base_domain("a.b.example.com") == "example.com"
    assert vendor("b8:27:eb:00:00:01") == "Raspberry Pi"
    assert vendor("d2:44:10:22:22:22") == "Private address"


NETSH = """
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : Home: upstairs
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 80%
         Radio type         : 802.11ac
         Channel            : 36
         Bss Load:
             Channel Utilization:        9 (3 %)
    BSSID 2                 : aa:bb:cc:dd:ee:02
         Signal             : 40%
         Channel            : 6

SSID 2 :
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : aa:bb:cc:dd:ee:03
         Signal             : 20%
         Channel            : 1
"""


def test_operating_system_output():
    seen = nearby.parse_netsh(NETSH)
    assert [(a.ssid, a.channel, a.signal, a.security) for a in seen] == [
        ("Home: upstairs", 36, -60, "WPA2"), ("Home: upstairs", 6, -80, "WPA2"),
        ("", 1, -90, "Open")]
    row = r"AA\:BB\:CC\:DD\:EE\:01:My\:Net:11:70:WPA2 WPA3"
    assert nearby.parse_nmcli(row)[0] == (
        "aa:bb:cc:dd:ee:01", "My:Net", 11, -65, "WPA2/WPA3")
    windows = "  192.168.1.1     24-a4-3c-10-20-01   dynamic\n" \
              "  224.0.0.22      01-00-5e-00-00-16   static\n"
    mac = "? (192.168.1.5) at 0:11:32:a:b:c on en0 ifscope [ethernet]\n"
    linux = "192.168.1.9 dev eth0 lladdr 00:11:32:aa:bb:cc REACHABLE\n"
    assert nearby.parse_neighbours(windows + mac + linux) == [
        ("192.168.1.1", "24:a4:3c:10:20:01"), ("192.168.1.5", "00:11:32:0a:0b:0c"),
        ("192.168.1.9", "00:11:32:aa:bb:cc")]


def test_probe_refuses_public_ranges():
    with pytest.raises(nearby.NearbyError):
        nearby.probe_lan("8.8.8.8")


# -- server ---------------------------------------------------------------------

@pytest.fixture(scope="module")
def server():
    engine = Engine()
    engine.feed_many([Frame(1000 + i * 0.05, 1, raw, len(raw))
                      for i, raw in enumerate(SCAN)])
    instance = Server(engine, 0)
    threading.Thread(target=instance.serve_forever, daemon=True).start()
    yield instance
    instance.shutdown()
    instance.server_close()


def get(server, path, **headers):
    port = server.server_address[1]
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request("GET", path, headers={
        "Host": f"127.0.0.1:{port}", **{k.replace("_", "-"): v
                                        for k, v in headers.items()}})
    response = connection.getresponse()
    body = response.read()
    connection.close()
    return response, body


def test_server_serves_state_page_and_evidence(server, tmp_path):
    assert server.server_address[0] == "127.0.0.1"
    response, body = get(server, "/")
    assert response.status == 200 and b"<title>Airwire" in body
    assert "script-src 'sha256-" in response.getheader("Content-Security-Policy")
    state = json.loads(get(server, "/api/state")[1])
    assert state["alerts"][0]["type"] == "port_scan"
    assert json.loads(get(server, f"/api/state?since={state['stamp']}")[1]) == {
        "same": True}
    frames, _ = read(tmp_path, get(server, "/api/evidence/a1.pcap")[1])
    assert decode(frames[0]).src == "10.0.0.5"
    for path in ("/api/evidence/a99.pcap", "/../pyproject.toml", "/etc/passwd"):
        assert get(server, path)[0].status == 404


def test_server_refuses_rebinding_and_cross_site_reads(server):
    assert get(server, "/api/state", Host="evil.example")[0].status == 403
    assert get(server, "/api/state", Sec_Fetch_Site="cross-site",
               Sec_Fetch_Mode="cors")[0].status == 403


def test_report_cannot_be_broken_out_of():
    studio = Studio(0)
    studio.beacon(0, "24:a4:3c:10:20:30", "</script><script>alert(1)//", False)
    engine = Engine()
    engine.feed_many(studio.frames)
    html = page(engine.snapshot())[0]
    assert "alert(1)" in html and "</script><script>alert(1)" not in html
    assert html.count("<script") == 2 and "Content-Security-Policy" in html


# -- command line -----------------------------------------------------------------

def test_scan_json_report_and_exit_status(tmp_path, capsys):
    capture, report = tmp_path / "scan.pcap", tmp_path / "out.html"
    capture.write_bytes(build_pcap(SCAN))
    assert cli.main(["scan", str(capture), "--json", "--report", str(report)]) == 0
    assert json.loads(capsys.readouterr().out)["alerts"][0]["type"] == "port_scan"
    assert "port_scan" in report.read_text("utf-8")
    assert cli.main(["scan", str(capture), "--fail-on", "medium"]) == 3
    assert cli.main(["scan", str(capture), "--fail-on", "critical"]) == 0
    assert cli.main(["scan", str(tmp_path / "missing.pcap")]) == 2


def test_demo_export_and_rules(tmp_path, capsys):
    path = tmp_path / "demo.pcapng"
    assert cli.main(["demo", "--export", str(path)]) == 0
    assert cli.main(["scan", str(path), "--fail-on", "critical"]) == 3
    assert C2 in capsys.readouterr().out
    assert cli.main(["rules"]) == 0
    assert "Look-alike Wi-Fi network" in capsys.readouterr().out


def test_live_loopback_capture():
    import socket
    import time

    try:
        loopback = next(i for i in live.interfaces() if i.loopback)
        capture = live.LiveCapture(loopback.name, bpf="udp port 47998")
    except (live.LiveError, StopIteration) as exc:
        pytest.skip(f"no capture access here: {exc}")
    frames, deadline = [], time.monotonic() + 3
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            while not frames and time.monotonic() < deadline:
                sock.sendto(b"airwire", ("127.0.0.1", 47998))
                frames = capture.batch()
    finally:
        capture.close()
    packet = decode(frames[0])
    assert (packet.dst, packet.dport, packet.payload) == ("127.0.0.1", 47998, b"airwire")
    assert abs(packet.ts - time.time()) < 10


def test_pcap_bytes_keeps_one_link_type():
    frames = [Frame(1.5, 1, SCAN[0], 54), Frame(2, 127, b"x", 1)]
    assert len(pcap_bytes(frames)) == 24 + 16 + len(SCAN[0])
