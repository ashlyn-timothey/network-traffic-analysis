import struct

from airwire import adblock
from airwire.adblock import Blocklist
from airwire.engine import Engine
from airwire.finder import Found
from airwire.resolver import Resolver, _sinkhole


def query(name, kind=1, ident=b"\x12\x34"):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return ident + b"\1\0\0\1\0\0\0\0\0\0" + labels + b"\0" + struct.pack("!HH", kind, 1)


def resolver(block_ads=True, blocklist=None):
    return Resolver(["127.0.0.1"], "192.168.1.1", lambda ip: True, lambda *a: None,
                    blocklist=blocklist or Blocklist(), block_ads=block_ads)


# -- the blocklist -----------------------------------------------------------

def test_blocklist_matches_a_domain_and_its_subdomains():
    block = Blocklist({"doubleclick.net", "google-analytics.com"})
    assert block.blocks("doubleclick.net")
    assert block.blocks("ads.g.doubleclick.net")
    assert block.blocks("WWW.Google-Analytics.COM")
    assert not block.blocks("github.com")
    assert not block.blocks("notdoubleclick.net")
    assert not block.blocks("")


def test_builtin_list_covers_common_ads_but_not_sign_in_domains():
    block = Blocklist()
    assert len(block) > 50
    for ad in ("doubleclick.net", "googlesyndication.com", "scorecardresearch.com",
               "taboola.com", "criteo.com"):
        assert block.blocks(ad)
    # Login and content domains are deliberately left out, so sign-in still works.
    for safe in ("connect.facebook.net", "accounts.google.com", "github.com",
                 "apple.com", "youtube.com"):
        assert not block.blocks(safe)


def test_load_file_reads_hosts_and_plain_lines(tmp_path):
    path = tmp_path / "hosts.txt"
    path.write_text("0.0.0.0 tracker.test\n# a comment\nbare.test\n"
                    "127.0.0.1 localhost\n\n::1 ip6-localhost\n", encoding="utf-8")
    assert adblock.load_file(path) == {"tracker.test", "bare.test"}
    block = Blocklist()
    block.add(adblock.load_file(path))
    assert block.blocks("sub.tracker.test") and block.blocks("bare.test")


# -- the sinkhole reply ------------------------------------------------------

def test_sinkhole_points_a_records_at_zero():
    reply = _sinkhole(query("ads.example.com", 1))
    _, qd, an, ns, ar = struct.unpack("!5H", reply[2:12])
    assert reply[:2] == b"\x12\x34" and reply[2] & 0x80 and an == 1
    assert reply[-4:] == b"\x00\x00\x00\x00"


def test_sinkhole_points_aaaa_records_at_colon_colon():
    reply = _sinkhole(query("ads.example.com", 28))
    assert struct.unpack("!H", reply[6:8])[0] == 1 and reply[-16:] == bytes(16)


def test_sinkhole_gives_other_types_an_empty_answer():
    reply = _sinkhole(query("ads.example.com", 15))  # MX
    assert struct.unpack("!H", reply[6:8])[0] == 0  # no answer records


# -- the resolver acting on it ----------------------------------------------

def test_a_blocked_name_is_answered_with_nowhere_and_not_forwarded():
    res = resolver(block_ads=True)
    forwarded = []
    res.forward = lambda *a, **k: forwarded.append(a) or b"\x12\x34reply"
    reply = res.answer("192.168.1.50", query("ads.doubleclick.net"))
    assert reply[-4:] == b"\x00\x00\x00\x00"
    assert res.filtered == 1 and res.filtered_by["192.168.1.50"] == 1
    assert not forwarded  # the question never reached the router


def test_an_ordinary_name_is_forwarded_and_not_counted():
    res = resolver(block_ads=True)
    seen = []
    res.forward = lambda data, stream=False: seen.append(data) or (b"\x12\x34ok")
    res.answer("192.168.1.50", query("github.com"))
    assert res.filtered == 0 and seen


def test_with_blocking_off_even_ad_domains_are_forwarded():
    res = resolver(block_ads=False)
    seen = []
    res.forward = lambda data, stream=False: seen.append(data) or (b"\x12\x34ok")
    res.answer("192.168.1.50", query("ads.doubleclick.net"))
    assert res.filtered == 0 and seen


# -- engine wiring -----------------------------------------------------------

def test_engine_toggle_flips_the_live_resolver():
    engine = Engine()
    engine.start_dns = lambda: True
    assert engine.set_adblock(True) is True and engine.block_ads is True
    res = resolver(block_ads=False)
    engine.resolver = res
    engine.set_adblock(True)
    assert res.block_ads is True
    engine.set_adblock(False)
    assert res.block_ads is False and engine.block_ads is False


def test_report_counts_blocks_per_device():
    engine = Engine()
    engine.start_dns = lambda: True
    engine.add_found([Found("192.168.1.50", "b6:00:00:00:00:50")], 1000.0)
    res = resolver(block_ads=True)
    res.addresses = ["192.168.1.21"]
    res.filtered, res.filtered_by = 5, {"192.168.1.50": 5}
    engine.resolver = res
    dns = engine.snapshot()["meta"]["dns"]
    assert dns["adblock"] is True and dns["ads_blocked"] == 5
    assert dns["list_size"] == len(Blocklist())
    assert sum(dns["by_device"].values()) == 5
