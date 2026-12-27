"""DNS mode: devices ask Airwire for addresses, and it passes the question on.

A switch or Wi-Fi router hides other devices' traffic, but a device that uses this
machine as its DNS server tells it every site name it's about to contact. Questions go
to your router unchanged and its answers come back unchanged. Nothing is cached, and
nobody outside your network gets an answer. Nothing is blocked either, unless you turn
on ad and tracker blocking, which answers those domains with nowhere instead of asking
the router.
"""

import errno
import ipaddress
import os
import socket
import struct
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from . import apps

MAX_WAITING = 400
MAX_TCP = 40


class ResolverError(RuntimeError):
    pass


def _socket(address, kind):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return socket.socket(family, kind)


def _question_end(data: bytes) -> int:
    """Where the question stops, or 0 if it isn't written plainly."""
    end = 12
    while end < len(data) and data[end]:
        if data[end] > 63:
            return 0
        end += data[end] + 1
    return end + 5 if end + 5 <= len(data) else 0


def _is_question(data: bytes) -> bool:
    """One ordinary question: not a reply, not an update."""
    return (len(data) >= 17 and not data[2] & 0xF8 and data[4:6] == b"\0\1"
            and _question_end(data) > 0 and apps.parse_dns(data) is not None)


def _failure(question: bytes, code: int) -> bytes:
    flags = 0x8080 | (question[2] & 1) << 8 | code
    return (question[:2] + struct.pack("!5H", flags, 1, 0, 0, 0)
            + question[12:_question_end(question)])


def _sinkhole(question: bytes) -> bytes:
    """A reply that sends a blocked name nowhere: 0.0.0.0, :: or an empty answer."""
    end = _question_end(question)
    qtype = question[end - 4:end - 2]
    flags = 0x8080 | (question[2] & 1) << 8
    body = question[12:end]
    if qtype == b"\0\1":          # A: point it at 0.0.0.0
        rdata = bytes(4)
    elif qtype == b"\0\x1c":      # AAAA: point it at ::
        rdata = bytes(16)
    else:                         # anything else: a valid "no such record" reply
        return question[:2] + struct.pack("!5H", flags, 1, 0, 0, 0) + body
    record = b"\xc0\x0c" + qtype + b"\0\1" + struct.pack("!IH", 60, len(rdata)) + rdata
    return question[:2] + struct.pack("!5H", flags, 1, 1, 0, 0) + body + record


def _read(link, size) -> bytes:
    data = b""
    while len(data) < size:
        part = link.recv(size - len(data))
        if not part:
            raise OSError("connection closed")
        data += part
    return data


class Resolver:
    def __init__(self, addresses, upstream: str, is_local: Callable[[str], bool],
                 heard: Callable[[str, str, int, float], None], port=53,
                 upstream_port=53, blocklist=None, block_ads=False):
        self.upstream, self.port, self.upstream_port = upstream, port, upstream_port
        self.wanted, self.addresses = list(addresses), []
        self.is_local, self.heard = is_local, heard
        self.blocklist = blocklist      # a adblock.Blocklist, or None
        self.block_ads = block_ads      # whether to act on it (toggled at runtime)
        self.filtered = 0               # ad/tracker questions answered with nowhere
        self.filtered_by: dict[str, int] = {}  # per client address
        self.asked = self.failed = self.errors = 0
        self.trouble = False  # the router didn't answer the latest question
        self.served: dict[str, float] = {}
        self.on_wire: dict[str, float] = {}
        self._ports: OrderedDict[int, float] = OrderedDict()
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self._pool = ThreadPoolExecutor(64, "dns")
        self._waiting = threading.BoundedSemaphore(MAX_WAITING)
        self._links = threading.BoundedSemaphore(MAX_TCP)
        self._closed = False

    # -- starting and stopping ---------------------------------------------

    def check(self) -> None:
        """Make sure the router answers before any device depends on us."""
        question = (os.urandom(2) + b"\1\0\0\1\0\0\0\0\0\0"
                    + b"\7example\3com\0\0\1\0\1")
        answer = self.forward(question)
        if answer is None or answer[3] & 15 or answer[6:8] == b"\0\0":
            raise ResolverError(
                f"{self.upstream} doesn't answer DNS questions. Choose another server "
                "with --dns-upstream.")

    def start(self) -> None:
        for address in self.wanted:
            opened = []
            try:
                for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                    opened.append(_socket(address, kind))
                    if os.name != "nt" and kind == socket.SOCK_STREAM:
                        opened[-1].setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    opened[-1].bind((address, self.port))
                opened[1].listen(32)
            except OSError as exc:
                for item in opened:
                    item.close()
                if ":" in address:
                    continue  # IPv4 alone still works
                self.close()
                if isinstance(exc, PermissionError) and os.name != "nt":
                    reason = "it needs administrator rights (try sudo)"
                elif exc.errno in (errno.EADDRINUSE, errno.EACCES, 10048, 10013):
                    reason = "another program already uses it"
                else:
                    reason = exc.strerror or str(exc)
                raise ResolverError(
                    f"Port {self.port} on {address} can't be used: {reason}.") from exc
            self._sockets += opened
            self.addresses.append(address)
            for target, item in zip((self._datagrams, self._streams), opened,
                                    strict=True):
                threading.Thread(target=target, args=(item,), daemon=True).start()

    def close(self) -> None:
        self._closed = True
        for item in self._sockets:
            item.close()
        self._pool.shutdown(wait=False, cancel_futures=True)

    # -- answering ---------------------------------------------------------

    def _note_error(self) -> None:
        """A query reached a bug, not just a closed socket. Count it and carry on:
        one malformed packet must never stop a listener and take DNS down for the
        whole network. decode() and the parsers already return instead of raising,
        so this is a backstop for anything they miss now or after a change."""
        with self._lock:
            self.errors += 1

    def _datagrams(self, server) -> None:
        while not self._closed:
            try:
                data, client = server.recvfrom(4096)
            except ConnectionResetError:
                continue  # Windows reports a client that stopped listening this way
            except OSError:
                if self._closed:
                    return
                time.sleep(0.05)
                continue
            try:
                if not self._accept(client[0], data):
                    continue
                if not self._waiting.acquire(blocking=False):
                    continue  # overloaded: the device asks again by itself
                self._pool.submit(self._reply, server, client, data)
            except RuntimeError:
                return  # the pool is shutting down
            except Exception:
                self._note_error()  # a bad query must not stop the listener

    def _reply(self, server, client, data) -> None:
        try:
            server.sendto(self.answer(client[0], data), client)
            self._tell(client[0], data)
        except OSError:
            pass
        except Exception:
            self._note_error()
        finally:
            self._waiting.release()

    def _streams(self, server) -> None:
        while not self._closed:
            try:
                link, client = server.accept()
            except OSError:
                if self._closed:
                    return
                time.sleep(0.05)
                continue
            if not self._links.acquire(blocking=False):
                link.close()
                continue
            threading.Thread(target=self._stream, args=(link, client[0]),
                             daemon=True).start()

    def _stream(self, link, client) -> None:
        try:
            with link:
                link.settimeout(5)
                for _ in range(100):
                    data = _read(link, int.from_bytes(_read(link, 2), "big"))
                    if not self._accept(client, data):
                        return
                    reply = self.answer(client, data, stream=True)
                    link.sendall(len(reply).to_bytes(2, "big") + reply)
                    self._tell(client, data)
        except OSError:
            pass
        except Exception:
            self._note_error()
        finally:
            self._links.release()

    def _accept(self, client, data) -> bool:
        # Answering strangers would make this machine useful for attacks on others.
        return self.is_local(client.split("%")[0]) and _is_question(data)

    def answer(self, client, data, stream=False) -> bytes:
        client = client.split("%")[0]
        with self._lock:
            self.asked += 1
            if client in self.served or len(self.served) < 2000:
                self.served[client] = time.time()
        if client == self.upstream:
            return _failure(data, 5)  # the router asks us what we'd ask it: a loop
        if self.block_ads and self.blocklist is not None:
            message = apps.parse_dns(data)
            if message is not None and self.blocklist.blocks(message.name):
                with self._lock:
                    self.filtered += 1
                    self.filtered_by[client] = self.filtered_by.get(client, 0) + 1
                return _sinkhole(data)
        reply = self.forward(data, stream)
        with self._lock:
            self.trouble = reply is None
            self.failed += reply is None
        return _failure(data, 2) if reply is None else reply

    def _tell(self, client, data) -> None:
        """Record the question after answering it, so recording never slows a device."""
        message = apps.parse_dns(data)
        self.heard(client.split("%")[0], message.name, message.qtype, time.time())

    def forward(self, data, stream=False) -> bytes | None:
        """Ask the router, from a fresh port and with a fresh number each time."""
        asked = data[12:_question_end(data)].lower()
        for attempt in range(2):
            ident = os.urandom(2)
            try:
                with _socket(self.upstream, socket.SOCK_STREAM if stream
                             else socket.SOCK_DGRAM) as link:
                    link.settimeout(4 if stream else 2)
                    link.connect((self.upstream, self.upstream_port))
                    self._remember(link.getsockname()[1])
                    if stream:
                        link.sendall(len(data).to_bytes(2, "big") + ident + data[2:])
                        reply = _read(link, int.from_bytes(_read(link, 2), "big"))
                        if self._matches(reply, ident, asked):
                            return data[:2] + reply[2:]
                        continue
                    link.send(ident + data[2:])
                    limit = time.monotonic() + 2
                    while (left := limit - time.monotonic()) > 0:
                        link.settimeout(left)
                        reply = link.recv(65535)
                        if self._matches(reply, ident, asked):
                            return data[:2] + reply[2:]
            except OSError:
                if attempt == 0:
                    time.sleep(0.05)
        return None

    @staticmethod
    def _matches(reply, ident, asked) -> bool:
        return (len(reply) >= 12 and reply[:2] == ident and bool(reply[2] & 0x80)
                and (reply[12:12 + len(asked)].lower() == asked
                     or reply[4:6] == b"\0\0"))

    # -- telling our own questions apart from the devices' -----------------

    def _remember(self, port) -> None:
        with self._lock:
            self._ports[port] = time.time()
            self._ports.move_to_end(port)
            if len(self._ports) > 20000:
                self._ports.popitem(last=False)

    def is_forwarding(self, p) -> bool:
        """True for a captured packet between this resolver and the router."""
        port = (p.sport if p.dst == self.upstream else
                p.dport if p.src == self.upstream else None)
        sent = self._ports.get(port)
        return sent is not None and abs(p.ts - sent) < 15

    def saw_on_wire(self, client, ts) -> None:
        if client in self.on_wire or len(self.on_wire) < 2000:
            self.on_wire[client] = ts

    def blocked(self) -> list[str]:
        """Devices whose questions reached the network card but never reached us."""
        now = time.time()
        return [client for client, ts in list(self.on_wire.items())
                if 2 < now - ts < 600 and ts - self.served.get(client, 0) > 5]


def on_link(address: str, own) -> bool:
    """Whether an address is on a private network or shares our IPv6 network."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_loopback or ip.is_link_local or address in own:
        return True
    if ip.version == 6:
        return ip in ipaddress.ip_network("fc00::/7") or any(
            ipaddress.ip_address(o).packed[:8] == ip.packed[:8] for o in own if ":" in o)
    return any(ip in ipaddress.ip_network(net) for net in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"))
