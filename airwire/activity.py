"""Which websites each device contacted, as far as the network reveals it.

HTTPS shows a site's name but never the page. Only unencrypted HTTP shows a full
link, and even then the part after "?" is dropped, because it often holds secrets.
Everything here stays in memory and ends with the program.
"""

from collections import OrderedDict, deque

from .names import base_domain

MAX_VISITS = 5000
MAX_SITES = 400
REPEAT = 60  # seconds within which the same address counts as one visit
WAYS = ("lookup", "secure", "open")  # from least to most that the network could see
_PRIVATE = (".local", ".lan", ".home", ".internal", ".localdomain", ".arpa",
            ".home.arpa")


class Visit:
    __slots__ = ("first", "last", "node", "host", "path", "way", "count")

    def __init__(self, ts, node, host, path, way):
        self.first = self.last = ts
        self.node, self.host, self.path, self.way, self.count = node, host, path, way, 1


class Site:
    __slots__ = ("first", "last", "count", "hosts", "way")

    def __init__(self, ts, way):
        self.first = self.last = ts
        self.count, self.hosts, self.way = 0, {}, way


def website(host: str) -> str | None:
    """A public host name in plain form, or None for addresses and local names."""
    host = host.lower().rstrip(".")
    if (not 4 <= len(host) <= 253 or "." not in host or host.endswith(_PRIVATE)
            or not host.isprintable() or any(c in host for c in " /\\:<>\"'")
            or host.replace(".", "").isdigit()):
        return None
    return host


class Activity:
    def __init__(self):
        self.visits: deque[Visit] = deque(maxlen=MAX_VISITS)
        self.sites: dict[str, OrderedDict[str, Site]] = {}
        self.revision = 0
        self._recent: OrderedDict[tuple, Visit] = OrderedDict()

    def saw(self, node, host, ts, way, path=None) -> None:
        host = website(host or "")
        if node is None or host is None:
            return
        self.revision += 1
        key = (node, host)
        visit = self._recent.get(key)
        same = visit is not None and ts - visit.last < REPEAT and (
            path == visit.path or visit.path is None or path is None)
        sites = self.sites.setdefault(node, OrderedDict())
        name = base_domain(host)
        site = sites.get(name)
        if site is None:
            if len(sites) >= MAX_SITES:
                sites.popitem(last=False)
            site = sites[name] = Site(ts, way)
        sites.move_to_end(name)
        site.last = max(site.last, ts)
        site.way = max(site.way, way, key=WAYS.index)
        if len(site.hosts) < 30:
            site.hosts[host] = None
        if same:
            visit.last = max(visit.last, ts)
            visit.way = max(visit.way, way, key=WAYS.index)
            visit.path = visit.path or path
            # A lookup and the connection that follows it are one visit, not two.
            visit.count += way != "lookup" and visit.way == way
            return
        site.count += 1
        visit = self._recent[key] = Visit(ts, node, host, path, way)
        self._recent.move_to_end(key)
        if len(self._recent) > MAX_VISITS:
            self._recent.popitem(last=False)
        self.visits.append(visit)

    def moved(self, old, new) -> None:
        """Two entries turned out to be one device."""
        for visit in self.visits:
            if visit.node == old:
                visit.node = new
        if old in self.sites:
            merged = self.sites.pop(old)
            merged.update(self.sites.get(new, {}))
            self.sites[new] = merged

    def report(self, group, traffic, limit=1000) -> dict:
        """``traffic`` gives bytes for each (device, site)."""
        return {
            "stamp": self.revision,
            "visits": [{"first": v.first, "last": v.last, "node": group(v.node),
                        "host": v.host, "path": v.path, "way": v.way, "count": v.count}
                       for v in list(self.visits)[-limit:][::-1]],
            "sites": sorted(({
                "node": group(node), "site": name, "hosts": sorted(site.hosts),
                "way": site.way, "count": site.count, "first": site.first,
                "last": site.last, "bytes": traffic.get((group(node), name), 0)}
                for node, sites in self.sites.items() for name, site in sites.items()),
                key=lambda s: -s["last"])[:2000]}
