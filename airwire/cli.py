"""Command line entry point."""

import argparse
import ipaddress
import json
import sys
import threading
import time
import webbrowser
from datetime import datetime
from pathlib import Path

from . import __version__
from .engine import Engine
from .pcapio import CaptureError, CaptureReader, write_pcapng
from .rules import RULES, SEVERITIES

BATCH = 400


def _network(text):
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="airwire", description="See every device on your network, wired and "
        "wireless, and get attacks explained as a story.")
    parser.add_argument("--version", action="version", version=f"airwire {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    tuning = argparse.ArgumentParser(add_help=False)
    tuning.add_argument("--home", action="append", default=[], type=_network,
                        metavar="CIDR", help="treat this public range as your network")
    tuning.add_argument("--trust", action="append", default=[], metavar="IP|MAC",
                        help="never alert on this device, such as your own scanner")
    tuning.add_argument("--blocklist", type=Path, metavar="FILE",
                        help="alert on these domains and IPs, one per line")
    tuning.add_argument("--sensitivity", choices=("low", "normal", "high"),
                        default="normal")
    window = argparse.ArgumentParser(add_help=False)
    window.add_argument("--port", type=int, default=8477, help="web interface port")
    window.add_argument("--no-browser", action="store_true",
                        help="don't open the browser")

    demo = commands.add_parser("demo", parents=[window],
                               help="watch a simulated break-in, no setup needed")
    demo.add_argument("--speed", type=float, default=10,
                      help="playback speed, 0 for instant (default: 10)")
    demo.add_argument("--export", type=Path, metavar="FILE",
                      help="write the simulated traffic to a PCAPNG file and exit")
    live = commands.add_parser("live", parents=[tuning, window],
                               help="watch this machine's network")
    live.add_argument("-i", "--interface", help="name, number, IP or part of the "
                      "description (default: your internet connection)")
    live.add_argument("--monitor", action="store_true",
                      help="capture raw Wi-Fi frames (needs a capable adapter)")
    live.add_argument("--filter", default="", metavar="BPF", help="tcpdump-style filter")
    live.add_argument("--no-promiscuous", action="store_true")
    live.add_argument("--no-wifi-scan", action="store_true",
                      help="don't ask the system about nearby networks")
    opened = commands.add_parser("open", parents=[tuning, window],
                                 help="explore a PCAP or PCAPNG file")
    opened.add_argument("file", type=Path)
    scan = commands.add_parser("scan", parents=[tuning],
                               help="analyse a file without the interface")
    scan.add_argument("file", type=Path)
    scan.add_argument("--json", action="store_true", help="print the full result")
    scan.add_argument("--report", type=Path, metavar="FILE",
                      help="write a self-contained HTML report")
    scan.add_argument("--fail-on", choices=SEVERITIES,
                      help="exit with status 3 at this severity or above")
    commands.add_parser("wifi", help="list nearby Wi-Fi networks and their security")
    devices = commands.add_parser("devices", help="list devices on your network")
    devices.add_argument("--probe", action="store_true",
                         help="first send one empty packet to each local address, so "
                         "quiet devices show up. Only use it on a network you run.")
    commands.add_parser("interfaces", help="list capture interfaces")
    commands.add_parser("rules", help="list what Airwire detects")
    return parser


def _engine(args, **options) -> Engine:
    blocklist = []
    if args.blocklist:
        for line in args.blocklist.read_text("utf-8").splitlines():
            entry = line.split("#", 1)[0].split()
            if entry:
                blocklist.append(entry[-1])  # also accepts hosts-file format
    return Engine(home=args.home, trusted=[t.lower() for t in args.trust],
                  blocklist=blocklist, sensitivity=args.sensitivity, **options)


def _finish(engine):
    with engine.lock:
        engine.finished = True
        engine.revision += 1


def load(engine: Engine, path: Path) -> None:
    reader = CaptureReader(path)
    batch = []
    try:
        for frame in reader:
            batch.append(frame)
            if len(batch) >= BATCH:
                engine.feed_many(batch)
                batch = []
    except CaptureError as exc:
        if not engine.packets and not batch:
            raise
        reader.warnings.append(f"stopped early: {exc}")
    engine.feed_many(batch)
    engine.warnings += reader.warnings
    _finish(engine)


def _serve(engine, args, work, stop) -> int:
    from .server import Server

    try:
        server = Server(engine, args.port)
    except OSError:
        server = Server(engine, 0)
    failure = []

    def run():
        try:
            work()
        except Exception as exc:  # surfaced below and in the interface
            failure.append(exc)
            engine.warnings.append(str(exc))
            _finish(engine)
            print(f"airwire: {exc}", file=sys.stderr)

    worker = threading.Thread(target=run, daemon=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    worker.start()
    print(f"Airwire is running at {server.url}\nPress Ctrl+C to stop.")
    if not args.no_browser:
        webbrowser.open(server.url)
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        stop.set()
        worker.join(3)
        server.shutdown()
        print()
        _print_summary(engine.snapshot())
    return 1 if failure else 0


def _demo(args) -> int:
    from .demo import DURATION, scene

    if args.export:
        write_pcapng(args.export, scene())
        print(f"Wrote the simulated traffic to {args.export}")
        return 0
    stop = threading.Event()
    behind = DURATION * (1 - 1 / args.speed) if args.speed else DURATION
    engine = Engine(source="Simulated home network", mode="demo", simulated=True)

    def work():
        base = time.time() - behind
        frames = scene(base)
        if not args.speed:
            engine.feed_many(frames)
        else:
            started, position = time.monotonic(), 0
            while position < len(frames) and not stop.is_set():
                until = base + (time.monotonic() - started) * args.speed
                end = position
                while end < len(frames) and frames[end].ts <= until:
                    end += 1
                engine.feed_many(frames[position:end])
                position = end
                time.sleep(0.05)
        _finish(engine)

    return _serve(engine, args, work, stop)


def _live(args) -> int:
    from . import nearby
    from .live import LiveCapture, choose

    interface = choose(args.interface)
    capture = LiveCapture(interface.name, args.monitor, not args.no_promiscuous,
                          args.filter)
    engine = _engine(args, source=interface.description,
                     mode="monitor" if args.monitor else "live")
    engine.add_own(interface.addresses)
    stop = threading.Event()

    networks = [ipaddress.ip_network(f"{a}/24", strict=False)
                for a in interface.addresses if ":" not in a]

    def look_around():
        """Refresh what the system knows. Either source may be missing."""
        while not stop.is_set():
            now, seen, known = time.time(), [], []
            try:
                known = [(ip, mac) for ip, mac in nearby.neighbours()
                         if any(ipaddress.ip_address(ip) in n for n in networks)]
            except (nearby.NearbyError, OSError):
                pass
            try:
                seen = [] if args.no_wifi_scan else nearby.wifi_networks()
            except (nearby.NearbyError, OSError):
                pass
            with engine.lock:
                engine.add_neighbours(known, now)
                for ap in seen:
                    engine.air.observe(ap.bssid, ap.ssid, ap.channel, ap.signal,
                                       ap.security, None, now)
                engine.revision += 1
            stop.wait(30)

    def work():
        checked = 0.0
        try:
            while not stop.is_set():
                frames = capture.batch()
                if frames is None:
                    break
                if frames:
                    engine.feed_many(frames)
                if time.monotonic() - checked > 2:
                    checked = time.monotonic()
                    engine.dropped = capture.dropped()
        finally:
            capture.close()
        _finish(engine)

    if not args.monitor:
        threading.Thread(target=look_around, daemon=True).start()
    print(f"Listening on {interface.description}")
    return _serve(engine, args, work, stop)


def _open(args) -> int:
    with open(args.file, "rb"):
        pass
    engine = _engine(args, source=args.file.name)
    return _serve(engine, args, lambda: load(engine, args.file), threading.Event())


def _clock(ts):
    try:
        return datetime.fromtimestamp(ts).strftime("%H:%M:%S")
    except (OverflowError, OSError, ValueError):
        return "--:--:--"


def _print_summary(state) -> None:
    meta = state["meta"]
    print(f"{meta['packets']:,} packets, {meta['devices']} local devices, "
          f"{meta['remotes']} remote hosts, {len(state['aps'])} access points")
    for warning in meta["warnings"]:
        print(f"Note: {warning}")
    if not state["incidents"]:
        print("Nothing suspicious found.")
        return
    alerts = {alert["id"]: alert for alert in state["alerts"]}
    for incident in state["incidents"]:
        print(f"\n{incident['severity'].upper()}: {incident['headline']}")
        for key in incident["alerts"]:
            print(f"  {_clock(alerts[key]['first'])}  {alerts[key]['story']}")
        print("  What to do:")
        for step in incident["steps"]:
            print(f"    - {step}")


def _scan(args) -> int:
    engine = _engine(args, source=args.file.name)
    load(engine, args.file)
    state = engine.snapshot()
    if args.report:
        from .server import page

        args.report.write_text(page(state)[0], "utf-8")
    if args.json:
        print(json.dumps(state, indent=2))
    else:
        _print_summary(state)
        if args.report:
            print(f"\nReport written to {args.report}")
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(i["severity"]) >= limit for i in state["incidents"]):
            return 3
    return 0


def _wifi(_args) -> int:
    from .names import vendor
    from .nearby import wifi_networks

    seen = sorted(wifi_networks(), key=lambda ap: -(ap.signal or -999))
    for ap in seen:
        flag = "  <- anyone nearby can read or break this" if ap.security in (
            "Open", "WEP") else ""
        print(f"{ap.signal if ap.signal is not None else '?':>4} dBm  "
              f"ch {ap.channel or '?':<4} {ap.security or 'unknown':<15} {ap.bssid}  "
              f"{ap.ssid or '(hidden)'}  {vendor(ap.bssid) or ''}{flag}")
    if not seen:
        print("No networks are visible.")
    return 0


def _devices(args) -> int:
    from .live import primary_address
    from .names import vendor
    from .nearby import neighbours, probe_lan

    if args.probe:
        address = primary_address()
        if address is None:
            print("airwire: this machine isn't connected to a network", file=sys.stderr)
            return 1
        print(f"Sent an empty packet to {probe_lan(address)} local addresses.")
        time.sleep(3)
    for ip, mac in neighbours():
        print(f"{ip:<16} {mac}  {vendor(mac) or ''}")
    return 0


def _interfaces(_args) -> int:
    from .live import interfaces

    for number, item in enumerate(interfaces(), 1):
        print(f"{number:>2}. {item.description}  {', '.join(item.addresses)}")
    return 0


def _rules(_args) -> int:
    for rule in RULES.values():
        print(f"{rule.stage:<20} {rule.title:<28} {rule.technique}")
    return 0


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = _parser().parse_args(argv)
    if getattr(args, "speed", 1) < 0:
        print("airwire: --speed can't be negative", file=sys.stderr)
        return 2
    try:
        return globals()[f"_{args.command}"](args)
    except (CaptureError, OSError, RuntimeError) as exc:
        print(f"airwire: {exc}", file=sys.stderr)
        return 2
