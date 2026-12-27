import os
import socket
import struct
import threading
import time

import pytest

from airwire import apps
from airwire.engine import Engine
from airwire.resolver import Resolver, ResolverError, on_link


def question(name="www.example.com", kind=1, ident=b"\x12\x34"):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return ident + b"\1\0\0\1\0\0\0\0\0\0" + labels + b"\0" + struct.pack("!HH", kind, 1)


class Router:
    """A stand-in DNS server on this machine."""

    def __init__(self, change=None):
        self.asked, self.change = [], change
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.create_server(("127.0.0.1", self.port))
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    def reply(self, data):
        self.asked.append(data)
        return (data[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + data[12:]
                + b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\x5d\xb8\xd8\x22")

    def _udp(self):
        while True:
            try:
                data, client = self.udp.recvfrom(4096)
            except ConnectionResetError:
                continue
            except OSError:
                return
            for reply in (self.change or (lambda r: [r]))(self.reply(data)):
                self.udp.sendto(reply, client)

    def _tcp(self):
        while True:
            try:
                link, _ = self.tcp.accept()
            except OSError:
                return
            with link:
                size = int.from_bytes(link.recv(2), "big")
                reply = self.reply(link.recv(size))
                link.sendall(len(reply).to_bytes(2, "big") + reply)

    def close(self):
        self.udp.close()
        self.tcp.close()


@pytest.fixture
def setup():
    made = []

    def make(change=None, is_local=lambda ip: True, upstream="127.0.0.1"):
        router, heard = Router(change), []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        resolver = Resolver(["127.0.0.1"], upstream, is_local,
                            lambda *seen: heard.append(seen), port, router.port)
        made.extend((router, resolver))
        return router, resolver, heard
    yield make
    for item in made:
        item.close()


def ask(resolver, data, wait=3.0):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
        link.settimeout(wait)
        link.sendto(data, ("127.0.0.1", resolver.port))
        try:
            return link.recv(4096)
        except (TimeoutError, ConnectionResetError):
            return None


def _wait(done):
    limit = time.monotonic() + 3
    while not done() and time.monotonic() < limit:
        time.sleep(0.01)
    assert done()


def test_questions_are_passed_on_and_recorded(setup, monkeypatch):
    router, resolver, heard = setup()
    # The stand-in router shares our address, which would count as a loop.
    monkeypatch.setattr(resolver, "answer", lambda c, d, stream=False:
                        Resolver.answer(resolver, "10.0.0.7", d, stream))
    resolver.check()
    resolver.start()
    data = question("WWW.Example.com")
    reply = ask(resolver, data)
    assert reply[:2] == data[:2] and apps.parse_dns(reply).answers[0][2] == "93.184.216.34"
    assert router.asked[-1][12:] == data[12:]  # unchanged, including upper case
    _wait(lambda: heard)
    assert heard[0][1:3] == ("WWW.Example.com", 1)

    with socket.create_connection(("127.0.0.1", resolver.port), 3) as link:
        for _ in range(2):
            link.sendall(len(data).to_bytes(2, "big") + data)
            size = int.from_bytes(link.recv(2), "big")
            assert apps.parse_dns(link.recv(size)).answers


def test_a_question_from_the_router_itself_is_refused(setup):
    router, resolver, _ = setup()
    resolver.start()
    assert ask(resolver, question())[3] & 15 == 5
    assert not router.asked


def test_strangers_and_junk_get_no_answer(setup):
    router, resolver, heard = setup(is_local=lambda ip: False)
    resolver.start()
    assert ask(resolver, question(), 0.4) is None
    resolver.is_local = lambda ip: True
    pointer = question()[:12] + b"\xc0\x0c\0\1\0\1"
    for junk in (b"", b"\0" * 12, os.urandom(60), b"\1\2\x81" + question()[3:],
                 pointer, question()[:-3], b"\1\2\x28" + question()[3:]):
        assert ask(resolver, junk, 0.15) is None
    assert not router.asked and not heard


def test_forged_answers_are_ignored(setup):
    def forge(reply):
        wrong = reply[:12] + reply[12:].replace(b"example", b"examp1e")
        return [bytes([reply[0] ^ 1]) + reply[1:], wrong, b"x", reply]

    _, resolver, _ = setup(forge)
    assert apps.parse_dns(resolver.forward(question())).name == "www.example.com"


def test_a_silent_router_is_noticed(setup):
    router, resolver, _ = setup(lambda reply: [])
    router.tcp.close()
    with pytest.raises(ResolverError, match="doesn't answer"):
        resolver.check()
    reply = resolver.answer("10.0.0.7", question())
    assert reply[3] & 15 == 2 and resolver.trouble


def test_only_the_local_network_is_answered():
    own = {"192.168.1.30", "2a01:e0a:1:2::30"}
    for ip in ("192.168.1.7", "10.1.1.1", "127.0.0.1", "fe80::1", "fd00::9",
               "2a01:e0a:1:2::99", "::ffff:192.168.1.7"):
        assert on_link(ip, own), ip
    for ip in ("8.8.8.8", "2a01:e0a:1:3::1", "::ffff:8.8.8.8", "nonsense"):
        assert not on_link(ip, own), ip


def test_each_device_keeps_its_own_websites_and_a_firewall_is_noticed():
    from airwire.demo import Studio

    engine = Engine()
    engine.start_dns = lambda: True
    engine.add_own(["192.168.1.21"])
    resolver = Resolver(["192.168.1.21"], "192.168.1.1", lambda ip: True,
                        engine.heard_question)
    resolver.addresses = ["192.168.1.21"]
    engine.resolver = resolver
    now = time.time() - 60
    studio = Studio(0)
    # A phone asks this machine, which asks the router from its own port.
    studio.udp(now, "192.168.1.22", 5000, "192.168.1.21", 53, question("phone.example.org"))
    resolver._ports[6000] = now
    studio.udp(now, "192.168.1.21", 6000, "192.168.1.1", 53, question("phone.example.org"))
    studio.udp(now, "192.168.1.21", 7000, "192.168.1.1", 53, question("mine.example.net"))
    engine.feed_many(studio.frames)
    sites = {(v["node"], v["host"]) for v in engine.activity_report()["visits"]}
    assert sites == {("192.168.1.22", "phone.example.org"),
                     ("192.168.1.21", "mine.example.net")}
    assert engine.snapshot()["meta"]["dns"]["blocked"] == ["192.168.1.22"]
    resolver.served["192.168.1.22"] = now
    dns = engine.snapshot()["meta"]["dns"]
    assert (dns["blocked"], dns["clients"]) == ([], ["192.168.1.22"])
