"""Promises the README makes about where data goes."""

import ast
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from airwire.demo import scene
from airwire.engine import Engine
from airwire.known import Known
from airwire.server import Server, page

ROOT = Path(__file__).resolve().parents[1]


def test_the_page_can_only_talk_to_this_computer():
    html, policy = page()
    assert "default-src 'none'" in policy and "connect-src 'self'" in policy
    addresses = set(re.findall(r"https?://[^\s\"'`<>)]+", html))
    assert {a for a in addresses if "w3.org" not in a and "${" not in a} == set()
    assert not re.search(r"localStorage|sessionStorage|indexedDB|document\.cookie", html)


def test_the_interface_is_not_reachable_from_the_network():
    server = Server(Engine(), 0)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()


def test_only_known_modules_use_the_network():
    """A new module that can send data has to be added here on purpose."""
    # decode.py and demo.py only turn addresses into text and back.
    allowed = {"demo.py", "finder.py", "live.py", "nearby.py", "resolver.py",
               "server.py", "decode.py"}
    risky = {"socket", "http", "urllib", "ssl", "ftplib", "smtplib", "requests"}
    found = set()
    for path in (ROOT / "airwire").glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text("utf-8"))):
            names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                     else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
            if any(name.split(".")[0] in risky for name in names):
                found.add(path.name)
    assert found <= allowed


def test_watching_writes_only_the_device_list(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    engine = Engine()
    engine.known = Known(tmp_path / "home" / "devices.json")
    engine.gateways.add("192.168.1.1")
    engine.feed_many(scene())
    engine.check_known(engine.now, learned=True)
    engine.snapshot()
    sites = {s["site"] for s in engine.activity_report()["sites"]}
    assert sites
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    assert [p.name for p in files] == ["devices.json"]
    text = files[0].read_text("utf-8")
    assert not [site for site in sites if site in text]
    for network in json.loads(text)["networks"].values():
        for entry in network["devices"].values():
            assert set(entry) == {"name", "mine", "first", "last"}
    if os.name != "nt":
        assert files[0].stat().st_mode & 0o077 == 0


def test_saved_reports_leave_out_browsing():
    from airwire.demo import Studio
    from tests.test_airwire_resolver import question

    engine, studio = Engine(), Studio(0)
    studio.udp(1.0, "192.168.1.22", 5000, "192.168.1.1", 53,
               question("private-visit.example.org"))
    engine.feed_many(studio.frames)
    assert engine.activity_report()["visits"]
    assert "private-visit" not in page(engine.snapshot())[0]


@pytest.mark.skipif(not shutil.which("git") or not (ROOT / ".git").exists(),
                    reason="needs a git checkout")
def test_git_ignores_what_airwire_saves():
    names = [".airwire/devices.json", "devices.json", "devices.csv",
             "airwire-devices.csv", "airwire-report.html", "airwire-a1.pcap",
             "capture.pcapng", "data/investigations.sqlite3"]
    ignored = subprocess.run(["git", "check-ignore", "--no-index", *names], cwd=ROOT,
                             capture_output=True, text=True).stdout.split()
    assert ignored == names
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True,
                             text=True).stdout.splitlines()
    assert not [f for f in tracked if re.search(
        r"\.(pcap|pcapng|sqlite3?|db)$|devices\.json$", f)]
