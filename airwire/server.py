"""Local web interface. It listens on 127.0.0.1 only, and there's no way to change it."""

import base64
import gzip
import hashlib
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from urllib.parse import parse_qs, urlsplit

from .pcapio import pcap_bytes

_SLOT = '<script id="report" type="application/json"></script>'


def page(snapshot: dict | None = None) -> tuple[str, str]:
    """Return (html, content security policy). A snapshot makes it a standalone report."""
    html = files("airwire").joinpath("ui.html").read_text("utf-8")
    script = re.search(r"<script>(.*?)</script>", html, re.S)[1]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    policy = (f"default-src 'none'; script-src 'sha256-{digest}'; "
              "style-src 'unsafe-inline'; img-src data:; connect-src 'self'; "
              "base-uri 'none'; form-action 'none'")
    if snapshot is not None:
        # Names in a capture are attacker-controlled, so no "<" may survive here.
        data = json.dumps(snapshot, separators=(",", ":")).replace("<", "\\u003c")
        html = html.replace(_SLOT, _SLOT.replace("></", f">{data}</", 1), 1)
        html = html.replace(
            '<meta charset="utf-8">', '<meta charset="utf-8">\n<meta '
            f'http-equiv="Content-Security-Policy" content="{policy}">', 1)
    return html, policy


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, engine, port: int):
        self.engine = engine
        super().__init__(("127.0.0.1", port), Handler)
        actual = self.server_address[1]
        self.hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
        self.url = f"http://127.0.0.1:{actual}/"


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version = "airwire"
    sys_version = ""

    def log_message(self, *args):
        pass

    def do_GET(self):
        # Refuse DNS-rebinding and cross-site reads: the data is private.
        if (self.headers.get("Host") not in self.server.hosts
                or self.headers.get("Sec-Fetch-Site") == "cross-site"
                and self.headers.get("Sec-Fetch-Mode") != "navigate"):
            self._send(403, b"forbidden", "text/plain")
            return
        url = urlsplit(self.path)
        engine = self.server.engine
        if url.path == "/":
            html, policy = page()
            self._send(200, html.encode(), "text/html; charset=utf-8", policy=policy)
        elif url.path == "/api/state":
            since = parse_qs(url.query).get("since", [""])[0]
            stamp = f"{engine.revision}-{engine.finished}"
            if since == stamp:
                self._send(200, b'{"same":true}', "application/json")
                return
            state = engine.snapshot()
            state["stamp"] = stamp
            self._send(200, json.dumps(state, separators=(",", ":")).encode(),
                       "application/json")
        elif url.path == "/api/report.html":
            html, _ = page(engine.snapshot())
            self._send(200, html.encode(), "text/html; charset=utf-8",
                       download="airwire-report.html")
        elif match := re.fullmatch(r"/api/evidence/(a\d{1,6})\.pcap", url.path):
            frames = engine.alert_frames(match[1])
            if not frames:
                self._send(404, b"no evidence", "text/plain")
                return
            self._send(200, pcap_bytes(frames), "application/vnd.tcpdump.pcap",
                       download=f"airwire-{match[1]}.pcap")
        else:
            self._send(404, b"not found", "text/plain")

    def _send(self, status, body, kind, policy=None, download=None):
        try:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            if policy:
                self.send_header("Content-Security-Policy", policy)
            if download:
                self.send_header("Content-Disposition",
                                 f'attachment; filename="{download}"')
            if len(body) > 2000 and "gzip" in self.headers.get("Accept-Encoding", ""):
                body = gzip.compress(body, 1)
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionError):
            pass
