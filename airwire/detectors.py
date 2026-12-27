"""Behavioural detectors over sliding time windows.

Two ideas keep noise down. Everything is measured over a short window rather than the
whole capture, and connection detectors look at whether the other side *answered*. A
browser talking to 40 sites gets 40 answers. A scanner mostly doesn't.
"""

import math
import statistics
from collections import Counter, deque

from .decode import FIN, PSH, SYN, URG
from .pcapio import Frame

LOGIN_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server",
               3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL",
               5900: "VNC", 5985: "WinRM"}
ADMIN_PORTS = {22, 135, 445, 3389, 5900, 5985, 5986}
TIMER_PORTS = {53, 67, 68, 123, 137, 853, 1900, 5353, 5355}
VIRTUAL_MACS = ("00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:",
                "00:00:0c:9f:f")
MAX_EVIDENCE = 40
MB = 1_000_000
_FAILING = frozenset(("syn", "refused"))


class Window:
    """Recent events with a distinct-value count. Bounded in time and size."""

    __slots__ = ("span", "items", "counts", "ever", "since", "count")

    def __init__(self, span: float):
        self.span = span
        self.items: deque = deque()
        self.counts: Counter = Counter()
        self.ever: set = set()
        self.since = 0.0
        self.count = 0

    def add(self, ts, value, frame, extra=None):
        self.expire(ts)
        if not self.items:
            self.ever.clear()
            self.since = ts
            self.count = 0
        self.count += 1
        self.items.append((ts, value, frame, extra))
        self.counts[value] += 1
        if len(self.ever) < 65536:
            self.ever.add(value)
        if len(self.items) > 512:
            self._drop()

    def _drop(self):
        value = self.items.popleft()[1]
        self.counts[value] -= 1
        if not self.counts[value]:
            del self.counts[value]

    def expire(self, ts):
        while self.items and self.items[0][0] < ts - self.span:
            self._drop()

    @property
    def distinct(self):
        return len(self.counts)

    @property
    def total(self):
        return len(self.items)

    def frames(self):
        return [item[2] for item in self.items if item[2] is not None]

    def unanswered(self) -> int:
        """Percentage of tracked connection attempts nobody accepted.

        The flows' states are live and keep changing, so this is recomputed
        rather than cached, but in a single pass over the window's items.
        """
        items = self.items
        if not items:
            return 0
        failed = sum(item[3].state in _FAILING for item in items)
        return round(100 * failed / len(items))


class Windows(dict):
    """A bounded dictionary of windows that forgets idle keys."""

    def __init__(self, span: float, limit: int = 20000):
        super().__init__()
        self.span, self.limit = span, limit

    def add(self, key, ts, value, frame, extra=None) -> Window:
        window = self.get(key)
        if window is None:
            if len(self) >= self.limit:
                self.prune(ts)
            window = self[key] = Window(self.span)
        window.add(ts, value, frame, extra)
        return window

    def prune(self, now):
        for key in [k for k, w in self.items()
                    if not w.items or w.items[-1][0] < now - self.span]:
            del self[key]
        if len(self) >= self.limit:
            for key in list(self)[: self.limit // 4]:
                del self[key]


class Alert:
    __slots__ = ("id", "type", "actor", "target", "severity", "confidence", "first",
                 "last", "facts", "frames", "tags")

    def __init__(self, id_, type_, actor, target, severity, confidence, first, tags):
        self.id, self.type, self.actor, self.target = id_, type_, actor, target
        self.severity, self.confidence = severity, confidence
        self.first = self.last = first
        self.facts, self.frames, self.tags = {}, [], set(tags)


def evidence(packet) -> Frame:
    """Headers only. Payload survives just for DNS-family and 802.11 management."""
    frame = packet.frame
    keep = packet.header_end
    if packet.proto == "UDP" and (
        packet.dport in (53, 5353, 5355, 137) or packet.sport in (53, 5355, 137)
    ):
        keep = len(frame.raw)
    return Frame(frame.ts, frame.linktype, frame.raw[:keep], frame.wire_len)


def span_text(seconds: float) -> str:
    seconds = max(1, round(seconds))
    if seconds < 100:
        return "1 second" if seconds == 1 else f"{seconds} seconds"
    minutes = round(seconds / 60)
    if minutes < 100:
        return f"{minutes} minutes"
    return f"{round(minutes / 60)} hours"


def size_text(count: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if count < 1000 or unit == "GB":
            return f"{count:.0f} {unit}" if count >= 10 or unit == "B" \
                else f"{count:.1f} {unit}"
        count /= 1000
    return ""


def entropy(text: str) -> float:
    total = len(text)
    return -sum(n / total * math.log2(n / total) for n in Counter(text).values())


class Detectors:
    def __init__(self, engine, sensitivity: str = "normal"):
        self.engine = engine
        self.scale = {"low": 1.6, "normal": 1.0, "high": 0.6}[sensitivity]
        self.alerts: list[Alert] = []
        self._open: dict = {}
        self.ports = Windows(60)
        self.slow_ports = Windows(900)
        self.hosts = Windows(60)
        self.stealth = Windows(60)
        self.unreachable = Windows(60)
        self.pings = Windows(60)
        self.arps = Windows(30)
        self.logins = Windows(60)
        self.admin = Windows(600)
        self.floods = Windows(10)
        self.starts: dict = {}
        self.tunnels = Windows(60)
        self.missing = Windows(120)
        self.ping_data = Windows(60)
        self.uploads: dict = {}
        self.answers = Windows(300)
        self.claims: dict = {}
        self.conflicts = Windows(120)
        self.dhcp: dict = {}

    def need(self, count: int) -> int:
        return max(3, round(count * self.scale))

    # -- alert bookkeeping -------------------------------------------------

    def fire(self, type_, actor, target, ts, frames, severity, confidence="medium",
             tags=(), first=None, **facts) -> Alert | None:
        if actor is not None and self.engine.is_trusted(actor):
            return None
        key = (type_, actor, target)
        alert = self._open.get(key)
        if alert is None or ts - alert.last > 900:
            if len(self.alerts) >= 2000:
                return None
            alert = Alert(f"a{len(self.alerts) + 1}", type_, actor, target, severity,
                          confidence, ts if first is None else first, tags)
            self.alerts.append(alert)
            self._open[key] = alert
            alert.frames = list(frames)[-MAX_EVIDENCE:]
        elif len(alert.frames) < MAX_EVIDENCE:
            alert.frames.extend(f for f in list(frames)[-1:] if f is not None)
        alert.last = max(alert.last, ts)
        alert.severity = severity
        alert.facts.update(facts)
        return alert

    def _ongoing(self, key, ts, window, **facts) -> bool:
        """Cheaply extend an open alert. Every 16th event gets a full re-check."""
        alert = self._open.get(key)
        if alert is None or ts - alert.last > 900 or window.count % 16 == 0:
            return False
        alert.last = max(alert.last, ts)
        alert.facts.update(facts, window=span_text(ts - window.since))
        return True

    # -- connections -------------------------------------------------------

    def attempt(self, flow, p):
        ts, src, dst, port = p.ts, flow.cnode, flow.snode, flow.sport
        if dst is None or self.engine.is_finding(src, ts):
            return
        ev = evidence(p)
        window = self.ports.add((src, dst), ts, port, ev, flow)
        slow = self.slow_ports.add((src, dst), ts, port, ev, flow)
        busiest = window if window.distinct >= self.need(15) else slow
        checks = ((window, 15, 50), (slow, 30, 80))
        if self._ongoing(("port_scan", src, dst), ts, busiest, ports=len(busiest.ever)):
            checks = ()
        for w, need, ratio in checks:
            if w.distinct >= self.need(need) and (miss := w.unanswered()) >= ratio:
                self.fire("port_scan", src, dst, ts, w.frames(), "medium",
                          "high" if miss >= 80 else "medium", first=w.since,
                          ports=len(w.ever), unanswered=miss,
                          window=span_text(ts - w.since))
                break
        local = self.engine.nodes[dst].local
        window = self.hosts.add((src, port, local), ts, dst, ev, flow)
        need = 12 if local else 150 if port in (80, 443) else 60
        if window.distinct >= self.need(need) and not self._ongoing(
                ("host_sweep", src, f"port {port}"), ts, window,
                hosts=len(window.ever)):
            miss = window.unanswered()
            if miss >= (30 if local else 80):
                self.fire("host_sweep", src, f"port {port}", ts, window.frames(),
                          "medium", first=window.since, hosts=len(window.ever),
                          port=port, service=self.engine.service(port, "TCP"),
                          unanswered=miss, window=span_text(ts - window.since))
        window = self.floods.add((dst, port), ts, src, ev, flow)
        if window.total >= self.need(150) and window.total % 25 == 0:
            half = sum(item[3].state != "established" for item in window.items)
            share = round(100 * half / window.total)
            if share >= 80:
                actor = src if window.distinct == 1 else None
                self.fire("syn_flood", actor, dst, ts, window.frames(), "high",
                          first=window.since, attempts=window.count, port=port,
                          sources=window.distinct, unanswered=share,
                          window=span_text(ts - window.since))

    def opened(self, flow, p):
        port, ts = flow.sport, p.ts
        if flow.snode is None:
            return
        if port in LOGIN_PORTS:
            key = (flow.cnode, flow.snode, port)
            window = self.logins.add(key, ts, flow.cport, evidence(p), flow)
            target = self.engine.nodes[flow.snode]
            if window.total >= self.need(12):
                alert = self.fire(
                    "brute_force", flow.cnode, flow.snode, ts, window.frames(), "high",
                    "high" if window.total >= 30 else "medium", first=window.since,
                    attempts=len(window.ever), service=LOGIN_PORTS[port],
                    window=span_text(ts - window.since), port=port)
                if alert:
                    alert.facts.setdefault("success", "")
                    alert.facts.setdefault("outcome", "")
            if target.local and port in ADMIN_PORTS and not self.engine.is_finding(
                    flow.cnode, ts):
                window = self.admin.add(flow.cnode, ts, flow.snode, evidence(p), flow)
                if window.distinct >= self.need(5):
                    self.fire("lateral_movement", flow.cnode, "admin", ts,
                              window.frames(), "medium", "low", first=window.since,
                              hosts=window.distinct,
                              window=span_text(ts - window.items[0][0]))

    def long_session(self, flow, p):
        """A guessing target finally let someone stay: likely a successful login."""
        alert = self._open.get(("brute_force", flow.cnode, flow.snode))
        if (alert and alert.facts.get("port") == flow.sport
                and p.ts - alert.last < 600 and not alert.facts["success"]):
            moved = "40 KB"
            alert.facts["success"] = (
                f" One session then stayed open and moved over {moved}, which looks like "
                "a successful login."
            )
            alert.facts["outcome"] = ", and one login looks successful"
            alert.severity = "critical"

    def flow_start(self, flow, p):
        """Look for connections that start on a timer."""
        dst = flow.snode
        if (dst is None or flow.sport in TIMER_PORTS or self.engine.nodes[dst].local
                or not self.engine.nodes[flow.cnode].local):
            return
        key = (flow.cnode, dst, flow.sport)
        starts = self.starts.get(key)
        if starts is None:
            if len(self.starts) > 20000:
                for old in list(self.starts)[:5000]:
                    del self.starts[old]
            starts = self.starts[key] = deque(maxlen=24)
        starts.append((p.ts, evidence(p)))
        if len(starts) < self.need(8):
            return
        times = [item[0] for item in starts]
        gaps = [b - a for a, b in zip(times, times[1:])]
        middle = statistics.median(gaps)
        if middle < 5:
            return
        spread = statistics.median(abs(gap - middle) for gap in gaps) / middle
        steady = sum(abs(gap - middle) <= 0.25 * middle for gap in gaps) / len(gaps)
        if spread > 0.12 or steady < 0.8:
            return
        named = bool(self.engine.nodes[dst].name)
        self.fire("beaconing", flow.cnode, dst, p.ts, [i[1] for i in starts],
                  "low" if named else "medium", "low" if named else "medium",
                  first=times[0], port=flow.sport, count=len(starts),
                  interval=span_text(middle), jitter=round(spread * 100),
                  unnamed="" if named else
                  " No DNS lookup for that address was seen.")

    def transfer(self, flow, p, sent: bool):
        dst = flow.snode
        if (dst is None or self.engine.nodes[dst].local
                or not self.engine.nodes[flow.cnode].local):
            return
        key = (flow.cnode, dst)
        entry = self.uploads.get(key)
        if entry is None or p.ts - entry[0] > 600:
            if len(self.uploads) > 20000:
                self.uploads.clear()
            entry = self.uploads[key] = [p.ts, 0, 0, deque(maxlen=8)]
        entry[1 if sent else 2] += p.wire_len
        if sent and entry[1] >= 25 * MB * self.scale and entry[1] >= 10 * entry[2]:
            entry[3].append(evidence(p))
            named = bool(self.engine.nodes[dst].name)
            prior = any(a.actor == flow.cnode and a.type in
                        ("beaconing", "dns_tunnel", "brute_force", "dga")
                        for a in self.alerts)
            self.fire("exfiltration", flow.cnode, dst, p.ts, entry[3],
                      "high" if prior or not named else "low",
                      "medium" if prior or not named else "low",
                      sent=size_text(entry[1]), received=size_text(entry[2]),
                      window=span_text(p.ts - entry[0]),
                      unnamed="" if named else
                      " No DNS lookup for that address was seen.")

    def odd_flags(self, src, dst, p):
        if p.flags & (SYN | FIN) == SYN | FIN:
            flavor = "SYN+FIN"
        elif p.flags == 0:
            flavor = "empty (NULL)"
        elif p.flags == FIN:
            flavor = "FIN"
        elif p.flags == FIN | PSH | URG:
            flavor = "Xmas"
        else:
            return
        window = self.stealth.add((src, dst), p.ts, p.dport, evidence(p))
        if window.distinct >= self.need(5):
            self.fire("stealth_scan", src, dst, p.ts, window.frames(), "high", "high",
                      first=window.since, ports=len(window.ever), flavor=flavor)

    # -- ICMP, ARP, DHCP ---------------------------------------------------

    def icmp(self, src, dst, p):
        kind = p.icmp[0]
        if self.engine.is_finding(src, p.ts) or self.engine.is_finding(dst, p.ts):
            return
        v4 = p.proto == "ICMP"
        if p.icmp == ((3, 3) if v4 else (1, 4)):
            inner = p.payload
            offset = (inner[0] & 15) * 4 if v4 and inner else 40
            number = 9 if v4 else 6
            # A device that stopped waiting for our DNS answer isn't being scanned.
            late = (self.engine.resolver and p.dst in self.engine.resolver.addresses
                    and inner[offset : offset + 2] == b"\0\x35")
            if dst and not late and len(inner) >= offset + 4 and inner[number] == 17:
                port = int.from_bytes(inner[offset + 2 : offset + 4], "big")
                window = self.unreachable.add((dst, src), p.ts, port, evidence(p))
                if window.distinct >= self.need(12):
                    self.fire("udp_scan", dst, src, p.ts, window.frames(), "medium",
                              first=window.since, ports=len(window.ever),
                              window=span_text(p.ts - window.since))
            return
        if dst is None or kind not in ((8, 0) if v4 else (128, 129)):
            return
        request = kind in (8, 128)
        if request and self.engine.nodes[dst].local:
            window = self.pings.add(src, p.ts, dst, evidence(p))
            if window.distinct >= self.need(12):
                self.fire("host_discovery", src, None, p.ts, window.frames(), "low",
                          first=window.since, hosts=len(window.ever), method="ping",
                          window=span_text(p.ts - window.since))
        if p.payload_len >= 128 and len(p.payload) > 32:
            inside, outside = (src, dst) if request else (dst, src)
            if (self.engine.nodes[outside].local
                    or not self.engine.nodes[inside].local):
                return
            window = self.ping_data.add((inside, outside), p.ts,
                                        hash(p.payload[16:]), evidence(p))
            if window.total >= self.need(25) and window.distinct >= self.need(15):
                self.fire("icmp_tunnel", inside, outside, p.ts, window.frames(),
                          "high", first=window.since, count=window.count,
                          window=span_text(p.ts - window.since))

    def arp(self, p):
        engine, arp, ts = self.engine, p.arp, p.ts
        ip, mac = arp.sender_ip, arp.sender_mac
        if arp.op == 1 and arp.target_ip != ip and ip != "0.0.0.0":
            src = engine.node_for(ip, mac, ts)
            if src and engine.nodes[src].kind != "router" and not engine.is_finding(
                    src, ts):
                window = self.arps.add(src, ts, arp.target_ip, evidence(p))
                if window.distinct >= self.need(40):
                    self.fire("host_discovery", src, None, ts, window.frames(), "low",
                              first=window.since, hosts=len(window.ever), method="ARP",
                              window=span_text(ts - window.since))
        if ip == "0.0.0.0" or mac.startswith(VIRTUAL_MACS):
            return
        owners = self.claims.setdefault(ip, {})
        if len(self.claims) > 20000:
            self.claims.clear()
            return
        original = next(iter(owners), mac)
        owners[mac] = ts
        if original == mac:
            return
        # Someone new claims the address. It's a handover unless the owner is alive.
        gateway = engine.is_gateway(ip)
        window = self.conflicts.add((ip, mac), ts, original, evidence(p))
        if ts - owners[original] > 120:
            if window.total >= 3:
                del owners[original]
            return
        if window.total >= (2 if gateway else 4):
            actor = engine.node_for_mac(mac, ts, avoid=ip)
            engine.spoofers.add(mac)
            self.fire("arp_spoof", actor, engine.node_for(ip, None, ts), ts,
                      window.frames(), "high" if gateway else "medium",
                      "high" if gateway else "medium", first=window.since, ip=ip,
                      mac=mac, original=original,
                      gateway=", the address of your router" if gateway else "")

    def dhcp_offer(self, server_ip, node, p):
        known = {ip for ip, ts in self.dhcp.items() if p.ts - ts < 3600}
        self.dhcp[server_ip] = p.ts
        if known and server_ip not in known:
            other = next(iter(self.dhcp))
            self.fire("rogue_dhcp", node, None, p.ts, [evidence(p)], "high",
                      other=self.engine.label(self.engine.node_for(other, None, p.ts)))

    # -- names -------------------------------------------------------------

    def dns_query(self, src, name, base, p):
        prefix = name[: -len(base) - 1] if name != base else ""
        if base.endswith("arpa") or len(prefix) < 20:
            return
        window = self.tunnels.add((src, base), p.ts, prefix, evidence(p))
        alert = self._open.get(("dns_tunnel", src, base))
        if alert and p.ts - alert.last <= 900:
            alert.last = p.ts
            alert.facts["names"] = len(window.ever)
            alert.facts["window"] = span_text(p.ts - window.since)
            return
        if window.distinct < self.need(30) or window.total % 5:
            return
        joined = "".join(window.counts).replace(".", "")
        length = sum(map(len, window.counts)) / window.distinct
        if length >= 28 and entropy(joined.lower()) >= 3.5:
            self.fire("dns_tunnel", src, base, p.ts, window.frames(), "high",
                      "high" if len(window.ever) >= 100 else "medium",
                      first=window.since, names=len(window.ever), domain=base,
                      length=round(length), window=span_text(p.ts - window.since))

    def dns_missing(self, client, base, p):
        window = self.missing.add(client, p.ts, base, evidence(p))
        if window.distinct >= self.need(20):
            self.fire("dga", client, None, p.ts, window.frames(), "medium",
                      first=window.since, names=len(window.ever),
                      window=span_text(p.ts - window.since))

    def local_answer(self, src, name, p):
        window = self.answers.add(src, p.ts, name.lower(), evidence(p))
        if window.distinct >= 3:
            self.fire("name_poisoning", src, None, p.ts, window.frames(), "high",
                      first=window.since, names=len(window.ever))

    def tick(self, now):
        for value in vars(self).values():
            if isinstance(value, Windows):
                value.prune(now)
