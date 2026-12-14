"""Argus CLI — entry point for headless and dashboard modes."""

import argparse
import sys

from . import __version__, utils
from .alerts import AlertManager
from .engine import DetectionEngine


def positive_float(value: str) -> float:
    """Argparse type that rejects zero, negative, NaN and infinity."""
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number greater than zero") from exc
    if not (0 < number < float("inf")):
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return number


def valid_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be an integer from 1 to 65535")
    return port


def add_capture_arguments(command: argparse.ArgumentParser) -> None:
    command.add_argument("--live", action="store_true", help="Capture real traffic (requires Scapy + admin/root)")
    command.add_argument("--iface", default=None, help="Network interface for live capture")
    command.add_argument("--speed", type=positive_float, default=1.0, help="Demo traffic speed multiplier (default: 1.0)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus — a network intrusion detection system with live packet analysis and a real-time web dashboard.",
    )
    parser.add_argument("--version", action="version", version=f"Argus {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_parser = subparsers.add_parser("run", help="Headless mode — print alerts to the terminal")
    add_capture_arguments(run_parser)
    dashboard_parser = subparsers.add_parser("dashboard", help="Launch the live web dashboard")
    add_capture_arguments(dashboard_parser)
    dashboard_parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: localhost only)")
    dashboard_parser.add_argument("--port", type=valid_port, default=5000)
    return parser


def run_headless(live: bool, iface: str, speed: float) -> int:
    alert_manager = AlertManager()
    engine = DetectionEngine(alert_manager)
    alert_manager.subscribe(lambda alert: utils.print_alert(alert.to_dict()))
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
        utils.success(f"Stopped. {engine.packets_processed} packets analyzed, {alert_manager.stats()['total_alerts']} alerts raised.")
    except (ImportError, OSError, PermissionError) as exc:
        utils.banner("ERROR")
        print(str(exc))
        return 1
    return 0


def run_dashboard(live: bool, iface: str, speed: float, host: str, port: int) -> int:
    from .dashboard import create_app
    mode = "live" if live else "demo"
    utils.banner(f"ARGUS DASHBOARD — {mode.upper()} MODE")
    utils.info(f"Open http://{host}:{port} in your browser")
    if host not in {"127.0.0.1", "localhost", "::1"}:
        utils.info("Warning: dashboard is reachable on the bound network; place it behind appropriate access controls.")
    utils.info("Press Ctrl+C to stop.\n")
    try:
        app = create_app(mode=mode, speed=speed, iface=iface)
        app.run(host=host, port=port, threaded=True)
    except (ImportError, OSError, PermissionError) as exc:
        utils.banner("ERROR")
        print(str(exc))
        return 1
    return 0


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.command == "run":
        return run_headless(args.live, args.iface, args.speed)
    if args.command == "dashboard":
        return run_dashboard(args.live, args.iface, args.speed, args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
