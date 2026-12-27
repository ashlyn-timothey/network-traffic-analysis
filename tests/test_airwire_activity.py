import http.client
import json
import threading

from airwire import apps
from airwire.activity import Activity, website
from airwire.engine import Engine
from airwire.known import Known
from airwire.server import Server


def _report(activity):
    return activity.report(lambda n: n, {})


def test_lookup_and_connection_are_one_visit():
    activity = Activity()
    activity.saw("pc", "www.example.com", 100, "lookup")
    activity.saw("pc", "www.example.com", 100.1, "secure")
    activity.saw("pc", "www.example.com", 500, "secure")
    report = _report(activity)
    assert [(v["host"], v["way"]) for v in report["visits"]] == [
        ("www.example.com", "secure")] * 2
    assert report["sites"][0]["site"] == "example.com" and report["sites"][0]["count"] == 2


def test_links_lose_everything_that_could_be_secret():
    assert apps.http_path(b"GET /reset?token=hunter2#x HTTP/1.1\r\n") == "/reset"
    assert apps.http_path(b"GET /a;jsessionid=9 HTTP/1.1\r\n") == "/a"
    assert apps.http_path(b"GET http://u:p@h/ HTTP/1.1\r\n") is None
    assert apps.http_path(b"GET") is None


def test_local_names_and_addresses_are_not_websites():
    for host in ("printer.local", "192.168.1.1", "1.1.168.192.in-addr.arpa", "nas",
                 "a b.com", "", "<b>.com"):
        assert website(host) is None
    assert website("WWW.Example.com.") == "www.example.com"


def test_memory_stays_bounded():
    activity = Activity()
    for i in range(12000):
        activity.saw("pc", f"site{i}.com", i, "lookup")
    assert len(activity.visits) == 5000 and len(activity.sites["pc"]) == 400


def test_demo_activity_is_per_device_and_left_out_of_reports():
    from airwire.demo import scene

    engine = Engine()
    engine.feed_many(scene())
    sites = {(s["node"], s["site"]): s for s in engine.activity_report()["sites"]}
    assert sites["192.168.1.21", "wikipedia.org"]["bytes"] > 1_000_000
    state = engine.snapshot()
    assert "activity" not in state and "visits" not in json.dumps(state)


def test_naming_over_http_needs_the_page_and_valid_input(tmp_path):
    engine = Engine()
    engine.known = Known(tmp_path / "d.json")
    engine.gateways.add("192.168.1.1")
    engine.add_neighbours([("192.168.1.1", "00:04:20:00:00:01"),
                           ("192.168.1.7", "00:04:20:00:00:07")], 1.0)
    engine.check_known(1.0)
    server = Server(engine, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host = server.url[7:-1]

    def post(body, origin=f"http://{host}"):
        link = http.client.HTTPConnection(host)
        link.request("POST", "/api/device", body, {"Origin": origin})
        return link.getresponse().status

    mac = "00:04:20:00:00:07"
    try:
        good = json.dumps({"mac": mac, "name": "Tablet"})
        assert post(good, "http://evil.example") == 403
        for bad in ("", "x", "[]", "{}", json.dumps({"mac": 1}),
                    json.dumps({"mac": mac, "name": 5}), " " * 3000):
            assert post(bad) == 400
        assert post(json.dumps({"mac": "00:00:00:00:00:00"})) == 404
        assert post(good) == 200
        assert "Tablet" in {n["label"] for n in engine.snapshot()["nodes"]}
    finally:
        server.shutdown()
