"""Argus CLI — entry point for headless and dashboard modes."""

import argparse
import sys
import time

from . import __version__, utils
from .alerts import AlertManager
from .engine import DetectionEngine


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus — a network intrusion detection system with live "
        "packet analysis and a real-time web dashboard.",
    )
    parser.add_argument("--version", action="version", version=f"Argus {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_p = subparsers.add_parser("run", help="Headless mode — print alerts to the terminal")
    run_p.add_argument(
        "--live", action="store_true", help="Capture real traffic (requires Scapy + admin/root)"
    )
    run_p.add_argument("--iface", default=None, help="Network interface for live capture")
    run_p.add_argument(
        "--speed", type=float, default=1.0, help="Demo traffic speed multiplier (default: 1.0)"
    )

    dash_p = subparsers.add_parser("dashboard", help="Launch the live web dashboard")
    dash_p.add_argument(
        "--live", action="store_true", help="Capture real traffic (requires Scapy + admin/root)"
    )
    dash_p.add_argument("--iface", default=None, help="Network interface for live capture")
    dash_p.add_argument(
        "--speed", type=float, default=1.0, help="Demo traffic speed multiplier (default: 1.0)"
    )
    dash_p.add_argument("--host", default="127.0.0.1")
    dash_p.add_argument("--port", type=int, default=5000)

    return parser


def run_headless(live: bool, iface: str, speed: float) -> int:
    alert_manager = AlertManager()
    engine = DetectionEngine(alert_manager)
    alert_manager.subscribe(lambda a: utils.print_alert(a.to_dict()))

    mode = "LIVE CAPTURE" if live else "DEMO SIMULATION"
    utils.banner(f"ARGUS — {mode}")
    utils.info("Press Ctrl+C to stop.\n")

    try:
        if live:
            from . import sniffer

            sniffer.start_capture(engine.feed, iface=iface)
        else:
            from . import simulator

            for event in simulator.generate(speed=speed):
                engine.feed(event)
    except KeyboardInterrupt:
        print()
        utils.success(
            f"Stopped. {engine.packets_processed} packets analyzed, "
            f"{alert_manager.stats()['total_alerts']} alerts raised."
        )
    except ImportError as exc:
        utils.banner("ERROR")
        print(str(exc))
        return 1
    return 0


def run_dashboard(live: bool, iface: str, speed: float, host: str, port: int) -> int:
    from .dashboard import create_app

    mode = "live" if live else "demo"
    utils.banner(f"ARGUS DASHBOARD — {mode.upper()} MODE")
    utils.info(f"Open http://{host}:{port} in your browser")
    utils.info("Press Ctrl+C to stop.\n")

    try:
        app = create_app(mode=mode, speed=speed, iface=iface)
        app.run(host=host, port=port, threaded=True)
    except ImportError as exc:
        utils.banner("ERROR")
        print(str(exc))
        return 1
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "run":
        return run_headless(args.live, args.iface, args.speed)
    if args.command == "dashboard":
        return run_dashboard(args.live, args.iface, args.speed, args.host, args.port)

    return 0


if __name__ == "__main__":
    sys.exit(main())
