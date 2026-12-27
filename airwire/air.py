"""Wi-Fi state and detections, fed by monitor-mode frames or operating-system scans."""

from .detectors import Windows, evidence, span_text
from .wifi import BROADCAST

WEAK = {"Open": 0, "WEP": 1}


class AccessPoint:
    __slots__ = ("bssid", "ssid", "channel", "signal", "security", "pmf", "first",
                 "last", "clients", "hidden")

    def __init__(self, bssid, ts):
        self.bssid, self.first, self.last = bssid, ts, ts
        self.ssid = self.channel = self.signal = self.security = self.pmf = None
        self.clients: set[str] = set()
        self.hidden = False


class Air:
    def __init__(self, detectors):
        self.detectors = detectors
        self.aps: dict[str, AccessPoint] = {}
        self.probes: dict[str, set[str]] = {}
        self.frames = 0
        self.started = None
        self.deauths = Windows(10)
        self.replies = Windows(300)
        self.newcomers = Windows(30)

    def frame(self, p):
        w, ts = p.wifi, p.ts
        self.frames += 1
        if self.started is None:
            self.started = ts
        if w.kind in ("beacon", "probe-resp"):
            self.observe(w.bssid, w.ssid, w.channel, w.signal, w.security, w.pmf, ts, p)
            if w.kind == "probe-resp" and w.ssid:
                window = self.replies.add(w.bssid, ts, w.ssid, evidence(p))
                if window.distinct >= self.detectors.need(5):
                    self.detectors.fire(
                        "wifi_karma", f"ap:{w.bssid}", None, ts, window.frames(),
                        "high", "high", first=window.since, bssid=w.bssid,
                        names=len(window.ever))
        elif w.kind == "probe-req" and w.ssid:
            if len(self.probes) < 5000:
                self.probes.setdefault(w.source, set()).add(w.ssid)
        elif w.kind in ("deauth", "disassoc"):
            window = self.deauths.add(w.bssid, ts, w.receiver, evidence(p))
            if window.total >= self.detectors.need(20):
                ap = self.aps.get(w.bssid)
                self.detectors.fire(
                    "wifi_deauth", None, f"ap:{w.bssid}", ts, window.frames(), "high",
                    first=window.since, count=window.count,
                    window=span_text(ts - window.since),
                    tags={f"ssid:{ap.ssid}"} if ap and ap.ssid else ())
        elif w.kind == "data" and w.bssid in self.aps:
            clients = self.aps[w.bssid].clients
            for mac in (w.source, w.destination):
                if (mac and mac not in (w.bssid, BROADCAST) and len(clients) < 500
                        and not int(mac[:2], 16) & 1
                        and mac == (w.transmitter if mac == w.source else w.receiver)):
                    clients.add(mac)

    def observe(self, bssid, ssid, channel, signal, security, pmf, ts, p=None):
        ap = self.aps.get(bssid)
        if ap is None:
            if len(self.aps) >= 3000:
                return
            ap = self.aps[bssid] = AccessPoint(bssid, ts)
            if p is not None and ts - self.started > 30:
                window = self.newcomers.add("all", ts, bssid, evidence(p))
                if window.distinct >= self.detectors.need(100):
                    self.detectors.fire(
                        "wifi_beacon_flood", None, None, ts, window.frames(), "medium",
                        first=window.since, count=len(window.ever),
                        window=span_text(ts - window.since))
        changed = ap.security != security or (ssid and ap.ssid != ssid)
        ap.last = ts
        ap.channel = channel or ap.channel
        ap.signal = signal if signal is not None else ap.signal
        ap.security, ap.pmf = security, pmf
        if ssid:
            ap.ssid = ssid
        elif ap.ssid is None:
            ap.hidden = True
        if changed and ap.ssid:
            self._twins(ap, ts, p)

    def _twins(self, ap, ts, p):
        for other in list(self.aps.values()):
            if (other is ap or other.ssid != ap.ssid or ts - other.last > 600
                    or other.security is None or ap.security is None):
                continue
            weak, strong = ap, other
            if strong.security in WEAK:
                weak, strong = strong, weak
            if weak.security not in WEAK or strong.security in WEAK:
                continue
            if "OWE" in (weak.security, strong.security):
                continue  # enhanced-open networks legitimately pair with an open one
            open_ = weak.security == "Open"
            self.detectors.fire(
                "evil_twin", f"ap:{weak.bssid}", None, ts,
                [evidence(p)] if p else [], "high", bssid=weak.bssid, ssid=ap.ssid,
                security="no password" if open_ else "broken WEP security",
                other=strong.bssid, expected=strong.security,
                tags={f"ssid:{ap.ssid}"})
