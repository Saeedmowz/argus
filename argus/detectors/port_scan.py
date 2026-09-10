"""
Port scan detection.

Flags a source IP that contacts an unusually high number of distinct
destination ports on a single host within a short sliding window --
the classic signature of a TCP SYN scan (e.g. nmap -sS).
"""

from collections import defaultdict, deque

from ..models import Alert, PacketEvent
from .base import Detector


class PortScanDetector(Detector):
    name = "port_scan"

    def __init__(self, port_threshold: int = 15, window_seconds: float = 5.0):
        self.port_threshold = port_threshold
        self.window_seconds = window_seconds
        self._history = defaultdict(deque)

    def process(self, event: PacketEvent):
        if event.protocol != "TCP" or event.flags != "S":
            return None
        if not event.dst_ip or event.dst_port is None:
            return None

        key = (event.src_ip, event.dst_ip)
        history = self._history[key]
        history.append((event.timestamp, event.dst_port))

        cutoff = event.timestamp - self.window_seconds
        while history and history[0][0] < cutoff:
            history.popleft()

        distinct_ports = {port for _, port in history}
        if len(distinct_ports) >= self.port_threshold:
            history.clear()
            return Alert(
                timestamp=event.timestamp,
                category="port_scan",
                severity="high",
                source_ip=event.src_ip,
                message=(
                    f"{event.src_ip} scanned {len(distinct_ports)} distinct ports "
                    f"on {event.dst_ip} within {self.window_seconds:.0f}s"
                ),
                details={
                    "target": event.dst_ip,
                    "distinct_ports": len(distinct_ports),
                    "window_seconds": self.window_seconds,
                },
            )
        return None
