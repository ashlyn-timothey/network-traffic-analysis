"""Ad and tracker blocking for DNS mode.

When a device asks Airwire for the address of a known ad or tracker domain, the
resolver can answer "nowhere" (0.0.0.0) instead of passing the question to the
router, so the ad never loads. This only affects devices that use this machine as
their DNS server, and it is off until you turn it on.

A built-in list of common ad and tracker domains ships with Airwire so it works
with no downloads. Point ``--block-ads-list`` at a hosts-format file to add a
larger public list; it is read once and kept in memory, never fetched again.
"""

from pathlib import Path

# A curated starter list of common ad and tracker domains. Each entry also covers
# its subdomains (blocking ``doubleclick.net`` blocks ``ads.doubleclick.net``).
# Login and content domains are left out on purpose, so sign-in buttons still work.
BUILTIN = frozenset({
    # ad networks and exchanges
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "googletagservices.com", "adservice.google.com", "2mdn.net", "adnxs.com",
    "adsrvr.org", "3lift.com", "adform.net", "adroll.com", "amazon-adsystem.com",
    "bidswitch.net", "casalemedia.com", "contextweb.com", "criteo.com", "criteo.net",
    "openx.net", "pubmatic.com", "rubiconproject.com", "rfihub.com", "serving-sys.com",
    "smartadserver.com", "spotxchange.com", "teads.tv", "yieldmo.com", "zedo.com",
    "media.net", "sharethrough.com", "gumgum.com", "districtm.io", "lijit.com",
    "sonobi.com", "indexww.com", "33across.com", "bidr.io", "mathtag.com",
    "servedbyadbutler.com", "adcolony.com", "advertising.com", "moatads.com",
    # content recommendation ads
    "taboola.com", "outbrain.com", "revcontent.com", "mgid.com",
    # trackers and analytics
    "google-analytics.com", "googletagmanager.com", "scorecardresearch.com",
    "quantserve.com", "quantcount.com", "hotjar.com", "mixpanel.com", "segment.com",
    "segment.io", "amplitude.com", "fullstory.com", "mouseflow.com", "crazyegg.com",
    "optimizely.com", "chartbeat.com", "chartbeat.net", "parsely.com", "branch.io",
    "adjust.com", "appsflyer.com", "kochava.com",
    # data brokers and audience building
    "bluekai.com", "demdex.net", "omtrdc.net", "everesttech.net", "exelator.com",
    "agkn.com", "rlcdn.com", "crwdcntrl.net", "tapad.com", "adsymptotic.com",
    "eyeota.net", "krxd.net",
    # mobile ad SDKs
    "applovin.com", "chartboost.com", "inmobi.com", "mopub.com", "vungle.com",
    "startappservice.com",
})


def normalise(name: str) -> str:
    return name.strip().lower().rstrip(".")


def load_file(path) -> set[str]:
    """Read a hosts-format or plain-domain blocklist, ignoring comments.

    Accepts ``0.0.0.0 ads.example`` and ``127.0.0.1 ads.example`` hosts lines as
    well as bare ``ads.example`` lines. Skips the placeholder hosts that such
    files use for the loopback entry itself.
    """
    skip = {"localhost", "localhost.localdomain", "local", "broadcasthost",
            "0.0.0.0", "127.0.0.1", "::1", "ip6-localhost", "ip6-loopback"}
    out: set[str] = set()
    for line in Path(path).read_text("utf-8", "ignore").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        host = normalise(parts[1] if len(parts) >= 2 else parts[0])
        if host and host not in skip and "." in host:
            out.add(host)
    return out


class Blocklist:
    """A set of domains, matched against a name and all of its parent domains."""

    def __init__(self, domains=BUILTIN):
        self.domains = {normalise(d) for d in domains if d}

    def __len__(self) -> int:
        return len(self.domains)

    def add(self, domains) -> None:
        self.domains |= {normalise(d) for d in domains if d}

    def blocks(self, name: str) -> bool:
        if not name:
            return False
        parts = normalise(name).split(".")
        return any(".".join(parts[i:]) in self.domains for i in range(len(parts)))
