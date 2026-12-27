"""Turns frames into devices, connections, alerts and incidents.

The engine is driven purely by packet timestamps, so a live interface, a capture from
last year and the simulated demo all take exactly the same path.
"""

import ipaddress
import threading
from collections import Counter, OrderedDict
from functools import lru_cache

from . import __version__, apps
from .air import Air
from .decode import ACK, FIN, RST, SUPPORTED_LINKS, SYN, decode
from .detectors import Detectors, evidence
from .names import base_domain, guess_kind, service_name, vendor
from .pcapio import Frame
from .story import build_incidents, render_alert

_LOCAL = [ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "100.64.0.0/10", "127.0.0.0/8", "fe80::/10", "fc00::/7", "::1/128")]
MAX_NODES = 20000
MAX_FLOWS = 60000
MAX_BUCKETS = 300


@lru_cache(maxsize=65536)
def _scope(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    if address.is_unspecified:
        return "none"
    if address.is_multicast or ip == "255.255.255.255":
        return "group"
    if any(address.version == net.version and address in net for net in _LOCAL):
        return "local"
    return "global"


class Node:
    __slots__ = ("id", "local", "ips", "mac", "names", "kind", "first", "last", "up",
                 "down", "serves", "ja4", "hints")

    def __init__(self, id_, local, ts):
        self.id, self.local = id_, local
        self.ips: list[str] = []
        self.mac = None
        self.names: dict[str, str] = {}
        self.kind = None
        self.first = self.last = ts
        self.up = self.down = 0
        self.serves: set[str] = set()
        self.ja4: set[str] = set()
        self.hints: set[str] = set()

    @property
    def name(self) -> str | None:
        for source in ("dhcp", "mdns", "netbios", "tls", "http", "dns"):
            if source in self.names:
                return self.names[source]
        return None


class Flow:
    __slots__ = ("client", "server", "cport", "sport", "proto", "cnode", "snode",
                 "first", "last", "up", "down", "state", "syn_seq", "buffer",
                 "inspected", "edge", "long")

    def __init__(self, client, cport, server, sport, proto, cnode, snode, ts, state):
        self.client, self.cport = client, cport
        self.server, self.sport = server, sport
        self.proto, self.cnode, self.snode = proto, cnode, snode
        self.first = self.last = ts
        self.up = self.down = 0
        self.state = state
        self.syn_seq = None
        self.buffer = None
        self.inspected = 0
        self.edge = None
        self.long = False


class Edge:
    __slots__ = ("bytes", "packets", "first", "last", "services", "buckets")

    def __init__(self, ts):
        self.bytes = self.packets = 0
        self.first = self.last = ts
        self.services: Counter = Counter()
        self.buckets: dict[int, int] = {}


class Engine:
    def __init__(self, source="", mode="file", simulated=False, home=(), trusted=(),
                 blocklist=(), sensitivity="normal"):
        self.lock = threading.RLock()
        self.source, self.mode, self.simulated = source, mode, simulated
        self.home = [ipaddress.ip_network(net, strict=False) for net in home]
        self.trusted = set(trusted)
        self.blocklist = {entry.lower().rstrip(".") for entry in blocklist}
        self.nodes: dict[str, Node] = {}
        self.ip_node: dict[str, str] = {}
        self.mac_node: dict[str, str] = {}
        self.router_macs: Counter = Counter()
        self.gateways: set[str] = set()
        self.spoofers: set[str] = set()
        self.prefixes: set[bytes] = set()
        self.flows: dict = {}
        self.edges: dict[tuple[str, str], Edge] = {}
        self.dns: OrderedDict[str, str] = OrderedDict()
        self.events: list[tuple[float, str, str]] = []
        self.protocols: Counter = Counter()
        self.packets = self.bytes = self.malformed = self.unsupported = 0
        self.dropped = self.errors = 0
        self.warnings: list[str] = []
        self.t0 = self.now = None
        self.bucket = 1.0
        self.timeline: dict[int, list[int]] = {}
        self.finished = False
        self.revision = 0
        self._next_tick = 0.0
        self.detect = Detectors(self, sensitivity)
        self.air = Air(self.detect)

    # -- identity ----------------------------------------------------------

    def scope(self, ip: str) -> str:
        scope = _scope(ip)
        if scope != "global":
            return scope
        if self.home and any(ipaddress.ip_address(ip) in net for net in self.home
                             if net.version == (6 if ":" in ip else 4)):
            return "local"
        if ":" in ip and self.prefixes and (
                ipaddress.ip_address(ip).packed[:8] in self.prefixes):
            return "local"
        return "global"

    def _new(self, id_, local, ts) -> Node:
        node = self.nodes[id_] = Node(id_, local, ts)
        if local:
            self._event(ts, "joined", id_)
        return node

    def _event(self, ts, kind, node):
        if len(self.events) < 1000:
            self.events.append((ts, kind, node))

    def node_for(self, ip, mac, ts) -> str | None:
        """Node for an address. ``mac`` is given only when it is the true sender."""
        scope = self.scope(ip)
        if scope in ("none", "group"):
            return None
        local = scope == "local"
        if (local and mac in self.router_macs and ip not in self.gateways
                and not ip.startswith("fe80:")):
            mac = None
        node_id = self.ip_node.get(ip)
        if node_id is None:
            known = self.mac_node.get(mac) if local and mac else None
            if known and (":" in ip or all(":" in x for x in self.nodes[known].ips)):
                node_id = known  # one device, another address family
                if ":" not in ip:
                    self.nodes[known].ips.insert(0, ip)
                elif len(self.nodes[known].ips) < 16:
                    self.nodes[known].ips.append(ip)
            else:
                if len(self.nodes) >= MAX_NODES:
                    if "overflow" not in self.nodes:
                        self._new("overflow", False, ts).names["dns"] = "(many others)"
                    return "overflow"
                node_id = ip
                node = self._new(ip, local, ts)
                node.ips.append(ip)
                if not local and ip in self.dns:
                    node.names["dns"] = self.dns[ip]
            self.ip_node[ip] = node_id
        node = self.nodes[node_id]
        if ts > node.last:
            node.last = ts
        if mac and local and node.mac is None:
            known = self.mac_node.get(mac)
            if known is not None and not self.nodes[known].ips:
                self._absorb(known, node)  # seen earlier, before it had an address
            if known is None or known not in self.nodes:
                node.mac = mac
                self.mac_node[mac] = node_id
        return node_id

    def _absorb(self, old_id, node) -> None:
        old = self.nodes.pop(old_id)
        node.names = {**old.names, **node.names}
        node.hints |= old.hints
        node.first = min(node.first, old.first)
        self.events = [(ts, kind, node.id if n == old_id else n)
                       for ts, kind, n in self.events
                       if not (kind == "joined" and n == node.id)]
        for alert in self.detect.alerts:
            if alert.actor == old_id:
                alert.actor = node.id
            if alert.target == old_id:
                alert.target = node.id

    def node_for_mac(self, mac, ts, avoid=None) -> str:
        known = self.mac_node.get(mac)
        if known and known != self.ip_node.get(avoid):
            return known
        if mac not in self.nodes:
            node = self._new(mac, True, ts)
            node.mac = mac
            self.mac_node.setdefault(mac, mac)
        return mac

    def is_gateway(self, ip) -> bool:
        if ip in self.gateways:
            return True
        node = self.nodes.get(self.ip_node.get(ip, ""))
        return bool(node and node.mac and self.router_macs[node.mac] >= 3)

    def is_trusted(self, node_id) -> bool:
        node = self.nodes.get(node_id)
        return bool(self.trusted and node and (
            node.mac in self.trusted or self.trusted.intersection(node.ips)))

    def label(self, node_id) -> str:
        if node_id is None:
            return "Unknown"
        if node_id.startswith("ap:"):
            ap = self.air.aps.get(node_id[3:])
            return f"{ap.ssid} ({ap.bssid})" if ap and ap.ssid else node_id[3:]
        node = self.nodes.get(node_id)
        if node is None:
            return node_id
        return node.name or (node.ips[0] if node.ips else node.mac)

    def service(self, port, proto):
        return service_name(port, proto)

    # -- packets -----------------------------------------------------------

    def feed(self, frame: Frame) -> None:
        with self.lock:
            self._guarded(frame)

    def feed_many(self, frames) -> None:
        with self.lock:
            for frame in frames:
                self._guarded(frame)

    def _guarded(self, frame: Frame) -> None:
        """One hostile packet must never stop the watch. Failures are reported."""
        try:
            self._feed(frame)
        except Exception as exc:
            self.errors += 1
            if self.errors == 1:
                self.warnings.append(
                    f"A packet couldn't be analysed ({type(exc).__name__}: {exc}). "
                    "Please report this as a bug.")

    def _feed(self, frame: Frame) -> None:
        self.packets += 1
        self.bytes += frame.wire_len
        self.revision += 1
        ts = frame.ts
        if self.t0 is None:
            self.t0 = self.now = ts
        elif ts > self.now:
            self.now = ts
        index = self._index(ts)
        entry = self.timeline.get(index)
        if entry is None:
            self.timeline[index] = [frame.wire_len, 1]
        else:
            entry[0] += frame.wire_len
            entry[1] += 1
        if frame.linktype not in SUPPORTED_LINKS:
            self.unsupported += 1
            return
        p = decode(frame)
        if p.malformed:
            self.malformed += 1
            return
        self.protocols[p.proto] += 1
        if p.wifi is not None:
            self.air.frame(p)
        if p.arp is not None:
            self._arp(p)
        elif p.src is not None:
            self._ip(p, index)
        if self.now >= self._next_tick:
            self._tick()

    def _index(self, ts) -> int:
        index = max(0, int((ts - self.t0) / self.bucket))
        while index >= MAX_BUCKETS:
            self.bucket *= 2
            index //= 2
            folded: dict[int, list[int]] = {}
            for key, (size, count) in self.timeline.items():
                entry = folded.setdefault(key // 2, [0, 0])
                entry[0] += size
                entry[1] += count
            self.timeline = folded
            for edge in self.edges.values():
                buckets: dict[int, int] = {}
                for key, size in edge.buckets.items():
                    buckets[key // 2] = buckets.get(key // 2, 0) + size
                edge.buckets = buckets
        return index

    def _tick(self) -> None:
        self._next_tick = self.now + 5
        stale = [key for key, flow in self.flows.items() if flow.last < self.now - 300]
        for key in stale:
            del self.flows[key]
        self.detect.tick(self.now)

    def _arp(self, p) -> None:
        arp = p.arp
        self.detect.arp(p)
        owner = self.ip_node.get(arp.sender_ip)
        if owner is None or self.nodes[owner].mac in (None, arp.sender_mac):
            node_id = self.node_for(arp.sender_ip, None, p.ts)
            if node_id:
                node = self.nodes[node_id]
                if node.mac is None:
                    node.mac = arp.sender_mac
                    self.mac_node.setdefault(arp.sender_mac, node_id)

    def _ip(self, p, index) -> None:
        scope = self.scope(p.src)
        if scope == "global" and p.smac and p.smac not in self.spoofers:
            if ":" not in p.src or p.smac in self.router_macs:
                self.router_macs[p.smac] += 1
            elif self.router_macs and p.smac in self.mac_node:
                # A host with its own public IPv6 address, not a router.
                self._prefix(ipaddress.ip_address(p.src).packed[:8])
        if p.icmp and p.proto == "ICMPv6":
            self._neighbour(p)
        src = self.node_for(p.src, p.smac, p.ts)
        dst = self.node_for(p.dst, None, p.ts)
        if p.dmac == "ff:ff:ff:ff:ff:ff":
            dst = None  # subnet broadcast, not a device
        if src is None:
            if p.proto == "UDP" and p.dport == 67:
                self._udp(p, None, None)
            return
        self.nodes[src].up += p.wire_len
        if dst is not None:
            self.nodes[dst].down += p.wire_len
        flow = None
        if p.proto == "TCP" and p.sport is not None:
            flow = self._tcp(p, src, dst)
        elif p.proto == "UDP" and p.sport is not None:
            flow = self._flow(p, src, dst)
            self._udp(p, src, dst)
        elif p.icmp:
            self.detect.icmp(src, dst, p)
        if flow is not None:
            sent = p.src == flow.client
            if sent:
                flow.up += p.wire_len
            else:
                flow.down += p.wire_len
            flow.last = p.ts
            self.detect.transfer(flow, p, sent)
            if (not flow.long and flow.state == "established"
                    and flow.up + flow.down > 40_000):
                flow.long = True
                self.detect.long_session(flow, p)
        if dst is not None and src != dst:
            self._edge(p, src, dst, flow, index)

    def _edge(self, p, src, dst, flow, index) -> None:
        edge = flow.edge if flow is not None else None
        if edge is None:
            key = (src, dst) if src < dst else (dst, src)
            edge = self.edges.get(key)
            if edge is None:
                edge = self.edges[key] = Edge(p.ts)
            if flow is not None:
                flow.edge = edge
                edge.services[self.service(flow.sport, flow.proto)] += 1
            else:
                edge.services[p.proto] += 1
        edge.bytes += p.wire_len
        edge.packets += 1
        edge.last = p.ts
        edge.buckets[index] = edge.buckets.get(index, 0) + p.wire_len

    def _neighbour(self, p) -> None:
        """Learn which IPv6 prefixes live on this link."""
        kind, body = p.icmp[0], p.payload
        if kind == 134:
            position = 8
            while position + 2 <= len(body) and body[position + 1]:
                if body[position] == 3 and position + 32 <= len(body):
                    self._prefix(body[position + 16 : position + 24])
                position += body[position + 1] * 8
            if p.smac:
                self.router_macs[p.smac] += 3
        elif kind in (135, 136) and p.ttl == 255 and len(body) >= 16:
            self._prefix(body[:8])

    def add_own(self, addresses) -> None:
        """Learn the public IPv6 network this machine sits on."""
        for text in addresses:
            address = ipaddress.ip_address(text)
            if address.version == 6:
                self._prefix(address.packed[:8])

    def add_neighbours(self, pairs, ts) -> None:
        """Devices the operating system already knows by address and MAC."""
        for ip, mac in pairs:
            node_id = self.node_for(ip, None, ts)
            if node_id is None:
                continue
            node = self.nodes[node_id]
            if node.local and node.mac is None and mac not in self.mac_node:
                node.mac = mac
                self.mac_node[mac] = node_id

    def _prefix(self, prefix: bytes) -> None:
        if prefix[0] & 0xE0 == 0x20 and prefix not in self.prefixes:
            self.prefixes.add(prefix)

    # -- TCP and UDP -------------------------------------------------------

    def _find(self, p):
        flow = self.flows.get((p.src, p.sport, p.dst, p.dport, p.proto))
        return flow or self.flows.get((p.dst, p.dport, p.src, p.sport, p.proto))

    def _open_flow(self, p, client, cport, server, sport, cnode, snode, state) -> Flow:
        if len(self.flows) >= MAX_FLOWS:
            for key in list(self.flows)[: MAX_FLOWS // 4]:
                del self.flows[key]
        flow = Flow(client, cport, server, sport, p.proto, cnode, snode, p.ts, state)
        self.flows[(client, cport, server, sport, p.proto)] = flow
        self._check_blocklist(server, cnode, snode, p)
        return flow

    def _flow(self, p, src, dst) -> Flow:
        """Find or create a flow when no handshake says who the client is."""
        flow = self._find(p)
        if flow is None or p.ts - flow.last > 300:
            forward = p.dport <= p.sport
            if min(p.sport, p.dport) >= 1024 and p.proto == "UDP":
                forward = True
            if dst is None:
                forward = True
            ends = ((p.src, p.sport, p.dst, p.dport, src, dst) if forward
                    else (p.dst, p.dport, p.src, p.sport, dst, src))
            flow = self._open_flow(p, *ends, "established")
            if p.proto == "UDP" and forward:
                self.detect.flow_start(flow, p)
        return flow

    def _tcp(self, p, src, dst) -> Flow | None:
        if dst is None:
            return None  # TCP has no broadcast, so this is a forged packet
        flags = p.flags
        if flags & (SYN | ACK | FIN | RST) == SYN:
            key = (p.src, p.sport, p.dst, p.dport, "TCP")
            flow = self.flows.get(key)
            if flow is None or flow.syn_seq != p.seq:
                flow = self._open_flow(p, p.src, p.sport, p.dst, p.dport, src, dst,
                                       "syn")
                flow.syn_seq = p.seq
                self.detect.attempt(flow, p)
                self.detect.flow_start(flow, p)
            return flow
        flow = self._find(p)
        if flags & (SYN | ACK) == SYN | ACK and not flags & (FIN | RST):
            if flow is None:
                flow = self._open_flow(p, p.dst, p.dport, p.src, p.sport, dst, src,
                                       "open")
            if flow.state == "syn":
                flow.state = "open"
            if flow.snode:
                self.nodes[flow.snode].serves.add(self.service(flow.sport, "TCP"))
            return flow
        if flags & RST:
            if flow is not None and flow.state == "syn":
                flow.state = "refused"
            return flow
        if flags & (SYN | ACK) != ACK and (flow is None or flags & SYN):
            if dst is not None:
                self.detect.odd_flags(src, dst, p)
            return flow
        if flow is None:
            flow = self._flow(p, src, dst)
        elif flow.state == "open" and p.src == flow.client:
            flow.state = "established"
            self.detect.opened(flow, p)
        if p.payload and flow.inspected < 24:
            flow.inspected += 1
            self._inspect(flow, p)
        return flow

    def _name(self, node_id, source, name) -> None:
        if node_id and name and len(name) <= 253:
            self.nodes[node_id].names[source] = name

    def _inspect(self, flow, p) -> None:
        data, sent = p.payload, p.src == flow.client
        port = flow.sport
        if flow.buffer is not None and sent:
            self._hello(flow, flow.buffer + data, p)
            return
        if data[0] == 22 and (need := apps.hello_size(data)):
            if sent and data[5] == 1:
                self._hello(flow, data, p, need)
            elif not sent and data[5] == 2:
                version = apps.server_hello_version(data)
                if version is not None and version < 0x0303 and flow.snode:
                    names = {0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}
                    self.detect.fire("legacy_tls", flow.cnode, flow.snode, p.ts,
                                     [evidence(p)], "low", "high",
                                     version=names.get(version, "an old TLS version"))
            return
        if port == 53:
            self._dns(p, data[2:], flow.cnode if sent else flow.snode,
                      flow.snode if sent else flow.cnode)
            return
        if not sent:
            return
        login = None
        http = apps.parse_http(data)
        if http:
            host, basic = http
            if host and flow.snode and not self.nodes[flow.snode].local:
                self._name(flow.snode, "http", host)
                self._check_name(host, flow.cnode, p)
            login = "HTTP" if basic else None
        elif port in (21, 110) and data[:5].upper() == b"PASS ":
            login = "FTP" if port == 21 else "POP3"
        elif port == 143 and b" LOGIN " in data[:32].upper():
            login = "IMAP"
        elif port == 23 and flow.inspected > 8:
            login = "Telnet"
        if login and flow.snode:
            self.detect.fire("cleartext_login", flow.cnode, flow.snode, p.ts,
                             [evidence(p)], "medium", "high", service=login)
        if b'"mining.' in data[:400] and flow.snode:
            self.detect.fire("cryptomining", flow.cnode, flow.snode, p.ts,
                             [evidence(p)], "high", "high")

    def _hello(self, flow, data, p, need=None) -> None:
        need = need or apps.hello_size(data) or 0
        if len(data) < need and len(data) < 16384:
            flow.buffer = data  # modern hellos often span two segments
            return
        flow.buffer = None
        hello = apps.parse_client_hello(data)
        if hello is None:
            return
        if flow.cnode and len(self.nodes[flow.cnode].ja4) < 40:
            self.nodes[flow.cnode].ja4.add(hello.ja4)
        if hello.sni and flow.snode:
            self._name(flow.snode, "tls", hello.sni)
            self._check_name(hello.sni, flow.cnode, p)

    def _udp(self, p, src, dst) -> None:
        ports = {p.sport, p.dport}
        if 53 in ports:
            self._dns(p, p.payload, src, dst)
        elif 5353 in ports:
            self._mdns(p, src)
        elif 5355 in ports or 137 in ports:
            message = apps.parse_dns(p.payload)
            if message and message.response and message.answers and src:
                name = message.answers[0][0]
                if 137 in ports:
                    name = apps.netbios_name(name)
                else:
                    self._name(src, "netbios", name)
                self.detect.local_answer(src, name, p)
        elif ports & {67, 68}:
            info = apps.parse_dhcp(p.payload)
            if info:
                self._dhcp(info, src, p)

    def _dhcp(self, info, src, p) -> None:
        if info.kind in (2, 5) and info.server:
            if info.router:
                self.gateways.add(info.router)
            self.detect.dhcp_offer(
                info.server, src or self.node_for(info.server, None, p.ts), p)
            if info.kind == 5 and info.assigned:
                self.node_for(info.assigned, info.mac, p.ts)
        elif info.kind in (1, 3, 8) and (info.hostname or info.vendor):
            node_id = self.mac_node.get(info.mac) or self.node_for_mac(info.mac, p.ts)
            if info.hostname:
                self._name(node_id, "dhcp", info.hostname)
            if info.vendor:
                self.nodes[node_id].hints.add(info.vendor[:60].lower())

    def _mdns(self, p, src) -> None:
        message = apps.parse_dns(p.payload)
        if not message or not message.response or src is None:
            return
        node = self.nodes[src]
        for owner, kind, value in message.answers:
            if kind in (1, 28) and value in node.ips and owner.endswith(".local"):
                self._name(src, "mdns", owner[:-6])
            elif kind == 12 and owner.startswith("_") and len(node.hints) < 30:
                node.hints.add(owner.lower())

    def _dns(self, p, payload, src, dst) -> None:
        message = apps.parse_dns(payload)
        if message is None or not message.name:
            return
        name = message.name.lower().rstrip(".")
        base = base_domain(name)
        if not message.response:
            if src:
                self.detect.dns_query(src, name, base, p)
                self._check_name(name, src, p)
            return
        if src:
            self.nodes[src].serves.add("DNS")
        if message.rcode == 3 and dst and "." in name and not base.endswith("arpa"):
            self.detect.dns_missing(dst, base, p)
        for _, kind, value in message.answers:
            if kind in (1, 28) and self.scope(value) == "global":
                self.dns[value] = name
                self.dns.move_to_end(value)
                if len(self.dns) > 50000:
                    self.dns.popitem(last=False)
                if value in self.ip_node:
                    self._name(self.ip_node[value], "dns", name)

    # -- blocklist ---------------------------------------------------------

    def _check_blocklist(self, server, cnode, snode, p) -> None:
        if server in self.blocklist and cnode:
            self.detect.fire("blocklist", cnode, snode, p.ts, [evidence(p)], "high",
                             "high", indicator=server)

    def _check_name(self, name, client, p) -> None:
        if not self.blocklist or not client:
            return
        parts = name.split(".")
        for start in range(len(parts) - 1):
            suffix = ".".join(parts[start:])
            if suffix in self.blocklist:
                self.detect.fire("blocklist", client, suffix, p.ts, [evidence(p)],
                                 "high", "high", indicator=suffix)
                return

    # -- output ------------------------------------------------------------

    def _group(self) -> dict[str, str]:
        """Fold external addresses that share a site name into one map entry."""
        groups, result = {}, {}
        for node in self.nodes.values():
            if node.local or not node.name:
                result[node.id] = node.id
            else:
                result[node.id] = groups.setdefault(base_domain(node.name), node.id)
        return result

    def alert_frames(self, alert_id) -> list[Frame] | None:
        with self.lock:
            for alert in self.detect.alerts:
                if alert.id == alert_id:
                    return list(alert.frames)
        return None

    def snapshot(self, max_local=150, max_remote=90) -> dict:
        with self.lock:
            return self._snapshot(max_local, max_remote)

    def _snapshot(self, max_local, max_remote) -> dict:
        group = self._group()
        labels = {}
        for node in self.nodes.values():
            label = self.label(node.id)
            if not node.local and node.name:
                label = base_domain(node.name)
            labels[node.id] = label

        def label_of(node_id):
            return labels.get(node_id) or self.label(node_id)

        def grouped(node_id):
            return group.get(node_id, node_id)

        alerts = [render_alert(a, label_of, grouped) for a in self.detect.alerts]
        incidents = build_incidents(alerts, label_of)
        risk: dict[str, int] = {}
        weight = {"low": 5, "medium": 25, "high": 50, "critical": 80}
        for alert in alerts:
            if alert["actor"]:
                risk[alert["actor"]] = min(
                    100, risk.get(alert["actor"], 0) + weight[alert["severity"]])

        merged: dict[str, dict] = {}
        involved = {a[k] for a in alerts for k in ("actor", "target")}
        for node in self.nodes.values():
            if (node.local and not node.up and not node.mac and node.down < 2000
                    and node.id not in involved):
                continue  # an address somebody tried, not a device that exists
            entry = merged.get(group[node.id])
            if entry is None:
                router = node.local and (
                    bool(self.gateways.intersection(node.ips))
                    or (node.mac not in self.spoofers and node.mac is not None
                        and self.router_macs[node.mac] >= 3))
                node.kind = guess_kind(node, router)
                entry = merged[group[node.id]] = {
                    "id": group[node.id], "label": labels[node.id], "local": node.local,
                    "ips": [], "mac": node.mac, "vendor": vendor(node.mac),
                    "kind": node.kind, "first": node.first, "last": node.last,
                    "up": 0, "down": 0, "serves": set(), "ja4": set(),
                    "risk": risk.get(group[node.id], 0)}
            entry["ips"] += node.ips[: max(0, 12 - len(entry["ips"]))]
            entry["first"] = min(entry["first"], node.first)
            entry["last"] = max(entry["last"], node.last)
            entry["up"] += node.up
            entry["down"] += node.down
            entry["serves"] |= node.serves
            entry["ja4"] |= node.ja4

        ranked = sorted(merged.values(), key=lambda n: (
            n["id"] not in involved, n["kind"] != "router", -(n["up"] + n["down"])))
        shown, room = [], {True: max_local, False: max_remote}
        for entry in ranked:
            if room[entry["local"]] > 0:
                room[entry["local"]] -= 1
                entry["serves"] = sorted(entry["serves"])[:20]
                entry["ja4"] = sorted(entry["ja4"])[:10]
                shown.append(entry)
        visible = {entry["id"] for entry in shown}

        pairs = {}
        for (a, b), edge in self.edges.items():
            a, b = group[a], group[b]
            if a == b or a not in visible or b not in visible:
                continue
            key = (a, b) if a < b else (b, a)
            entry = pairs.get(key)
            if entry is None:
                entry = pairs[key] = {
                    "a": key[0], "b": key[1], "bytes": 0, "packets": 0,
                    "first": edge.first, "last": edge.last, "services": Counter(),
                    "buckets": Counter()}
            entry["bytes"] += edge.bytes
            entry["packets"] += edge.packets
            entry["first"] = min(entry["first"], edge.first)
            entry["last"] = max(entry["last"], edge.last)
            entry["services"].update(edge.services)
            entry["buckets"].update(edge.buckets)
        edges = sorted(pairs.values(), key=lambda e: -e["bytes"])[:600]
        for entry in edges:
            entry["services"] = [s for s, _ in entry["services"].most_common(5)]
            entry["buckets"] = sorted(entry["buckets"].items())

        aps = sorted(self.air.aps.values(), key=lambda ap: (
            ap.signal is None, -(ap.signal or 0)))[:300]
        last = max(self.timeline, default=-1)
        return {
            "version": __version__,
            "meta": {
                "source": self.source, "mode": self.mode, "simulated": self.simulated,
                "start": self.t0, "now": self.now, "packets": self.packets,
                "bytes": self.bytes, "malformed": self.malformed,
                "unsupported": self.unsupported, "dropped": self.dropped,
                "errors": self.errors,
                "warnings": self.warnings[:10], "finished": self.finished,
                "protocols": self.protocols.most_common(8),
                "devices": sum(n["local"] for n in merged.values()),
                "remotes": sum(not n["local"] for n in merged.values()),
                "wifi_frames": self.air.frames,
            },
            "nodes": shown, "edges": edges,
            "timeline": {"t0": self.t0, "size": self.bucket, "buckets": [
                self.timeline.get(i, [0, 0]) for i in range(last + 1)]},
            "alerts": alerts, "incidents": incidents,
            "aps": [{
                "bssid": ap.bssid, "ssid": ap.ssid, "channel": ap.channel,
                "signal": ap.signal, "security": ap.security, "pmf": ap.pmf,
                "vendor": vendor(ap.bssid), "clients": len(ap.clients),
                "first": ap.first, "last": ap.last} for ap in aps],
            "events": [
                {"ts": ts, "kind": kind, "node": group.get(node, node)}
                for ts, kind, node in self.events[-200:]],
        }
