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


def _address(text):
    try:
        return str(ipaddress.ip_address(text))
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
    live.add_argument("--find", action="store_true",
                      help="look for every device on your network at the start")
    live.add_argument("--dns", action="store_true",
                      help="answer DNS questions for your devices, so the websites of "
                      "each one that uses this machine show up")
    live.add_argument("--dns-upstream", type=_address, metavar="IP",
                      help="where to pass DNS questions on (default: your router)")
    live.add_argument("--block-ads", action="store_true",
                      help="in DNS mode, answer ad and tracker domains with nowhere")
    live.add_argument("--block-ads-list", type=Path, metavar="FILE",
                      help="add a hosts-format blocklist to the built-in one")
    live.add_argument("--no-memory", action="store_true",
                      help="don't remember devices or point out new ones")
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
    devices.add_argument("--find", "--probe", action="store_true",
                         help="ask every local address who it is, so quiet devices "
                         "show up with their details. Only use it on a network you run.")
    devices.add_argument("--csv", type=Path, metavar="FILE",
                         help="also write the list to a spreadsheet file")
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
    engine.block_ads = args.block_ads
    stop = threading.Event()

    def ad_blocklist():
        from .adblock import Blocklist

        block = Blocklist()
        if args.block_ads_list:
            from . import adblock
            try:
                block.add(adblock.load_file(args.block_ads_list))
            except OSError as exc:
                print(f"Couldn't read {args.block_ads_list}: {exc}", file=sys.stderr)
        return block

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

    private = next((a for a in interface.addresses if ":" not in a
                    and ipaddress.ip_address(a).is_private
                    and not ipaddress.ip_address(a).is_link_local), None)

    def search():
        from .finder import find

        try:
            devices = find(private)
            error = None
        except Exception as exc:  # shown in the interface
            devices, error = [], str(exc)
        with engine.lock:
            now = time.time()
            engine.add_found(devices, now)
            engine.finding_until = now + 3  # let late replies arrive
            engine.search = {"state": "done", "at": now, "found": len(devices),
                             "error": error}
            engine.revision += 1

    def start_search() -> bool:
        with engine.lock:
            if engine.search["state"] == "running":
                return False
            engine.search = {**engine.search, "state": "running", "error": None}
            engine.finding_until = time.time() + 90
            engine.revision += 1
        threading.Thread(target=search, daemon=True).start()
        return True

    if private and not args.monitor:
        engine.finder = start_search
        if not args.no_memory:
            from .known import Known

            engine.known = Known()

    def open_dns():
        from .resolver import Resolver, ResolverError, on_link

        resolver = None
        try:
            upstream = args.dns_upstream or nearby.default_gateway()
            if upstream is None or upstream in engine.own:
                raise ResolverError("Airwire couldn't find your router. Give a DNS "
                                    "server with --dns-upstream.")
            try:
                extra = nearby.lasting_ipv6(interface.addresses)
            except (nearby.NearbyError, OSError):
                extra = []
            resolver = Resolver([private, *extra], upstream,
                                lambda ip: on_link(ip, engine.own),
                                engine.heard_question,
                                blocklist=ad_blocklist(), block_ads=engine.block_ads)
            resolver.check()
            resolver.start()
            state = {"state": "on", "error": None}
        except (ResolverError, nearby.NearbyError, OSError) as exc:
            if resolver:
                resolver.close()
            resolver, state = None, {"state": "off", "error": str(exc)}
            print(f"DNS mode didn't start: {exc}", file=sys.stderr)
        with engine.lock:
            engine.resolver, engine.dns_state = resolver, state
            engine.revision += 1
        if resolver:
            print(f"Answering DNS on {' and '.join(resolver.addresses)}, "
                  f"asking {resolver.upstream}")

    def start_dns() -> bool:
        with engine.lock:
            if engine.dns_state["state"] != "off":
                return False
            engine.dns_state = {"state": "starting", "error": None}
            engine.revision += 1
        threading.Thread(target=open_dns, daemon=True).start()
        return True

    if private and not args.monitor:
        engine.start_dns = start_dns

    def work():
        checked, began = 0.0, time.monotonic()
        if args.find and engine.finder:
            engine.finder()
        if args.dns and engine.start_dns:
            engine.start_dns()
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
                    engine.check_known(time.time(), learned=engine.search["at"] is not None
                                       or time.monotonic() - began > 600)
        finally:
            capture.close()
        _finish(engine)

    if not args.monitor:
        threading.Thread(target=look_around, daemon=True).start()
    print(f"Listening on {interface.description}")
    result = _serve(engine, args, work, stop)
    if engine.resolver:
        engine.resolver.close()
        if set(engine.resolver.served) - engine.own:
            print("\nDNS mode has stopped. Devices set to use this machine for DNS can't "
                  "open websites\nuntil you start it again or put their setting back to "
                  "automatic.")
    return result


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
    from .nearby import neighbours
    from .server import devices_csv, maker_of

    engine = Engine()
    if args.find:
        from .finder import find

        address = primary_address()
        if address is None:
            print("airwire: this machine isn't connected to a network", file=sys.stderr)
            return 1
        print("Asking every address on your network who it is. This takes about 15 "
              "seconds.\n", file=sys.stderr)
        found = find(address)
        engine.add_own([address])
        engine.add_neighbours([(address, None)], time.time())
        engine.nodes[address].about = {"checked": time.time()}
        engine.add_found(found, time.time())
    else:
        engine.add_neighbours(neighbours(), time.time())
    nodes = sorted((n for n in engine.snapshot()["nodes"] if n["local"]),
                   key=lambda n: ipaddress.ip_address(n["ips"][0]))
    print(f"{'NAME':<26} {'IP ADDRESS':<16} {'TYPE':<13} {'MAKER':<18} "
          "HARDWARE ADDRESS")
    for n in nodes:
        maker = maker_of(n)
        print(f"{n['label'][:25]:<26} {n['ips'][0]:<16} {n['kind'] or '-':<13} "
              f"{maker[:17]:<18} {n['mac'] or '-'}")
        services = ", ".join(name for _, name in n["about"].get("ports", []))
        if services:
            print(f"{'':<26} offers {services}")
    if args.csv:
        args.csv.write_text(devices_csv(nodes), "utf-8-sig", newline="")
        print(f"\nWritten to {args.csv}")
    if not args.find:
        print("\nOnly devices this machine talked to recently. Add --find to look for "
              "all of them.")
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
