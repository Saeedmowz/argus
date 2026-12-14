"""Bounded TCP SYN port-scan detection."""
import math
from collections import OrderedDict, deque

from ..models import Alert, PacketEvent
from .base import Detector


class PortScanDetector(Detector):
    """Detect many distinct TCP destination ports from one source to one host.

    State is bounded by max_tracked_flows. Events older than the latest event
    for a flow are ignored so an out-of-order capture cannot corrupt its window.
    """

    name = "port_scan"

    def __init__(self, port_threshold: int = 15, window_seconds: float = 5.0,
                 max_tracked_flows: int = 10000):
        if isinstance(port_threshold, bool) or not isinstance(port_threshold, int) or port_threshold < 1:
            raise ValueError("port_threshold must be a positive integer")
        if not isinstance(window_seconds, (int, float)) or not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite positive number")
        if isinstance(max_tracked_flows, bool) or not isinstance(max_tracked_flows, int) or max_tracked_flows < 1:
            raise ValueError("max_tracked_flows must be a positive integer")
        self.port_threshold = port_threshold
        self.window_seconds = float(window_seconds)
        self.max_tracked_flows = max_tracked_flows
        self._history = OrderedDict()

    def process(self, event: PacketEvent):
        if event.protocol != "TCP" or event.flags != "S":
            return None
        if not event.src_ip or not event.dst_ip or event.dst_port is None:
            return None
        if not 0 <= event.dst_port <= 65535:
            return None

        key = (event.src_ip, event.dst_ip)
        history = self._history.get(key)
        if history is None:
            history = {"events": deque(), "last_timestamp": event.timestamp}
            self._history[key] = history
            if len(self._history) > self.max_tracked_flows:
                self._history.popitem(last=False)
        elif event.timestamp < history["last_timestamp"]:
            return None
        else:
            history["last_timestamp"] = event.timestamp
            self._history.move_to_end(key)

        events = history["events"]
        cutoff = event.timestamp - self.window_seconds
        while events and events[0][0] < cutoff:
            events.popleft()
        events.append((event.timestamp, event.dst_port))

        distinct_ports = {port for _, port in events}
        if len(distinct_ports) < self.port_threshold:
            return None

        events.clear()
        return Alert(
            timestamp=event.timestamp,
            category="port_scan",
            severity="high",
            source_ip=event.src_ip,
            message=(f"{event.src_ip} scanned {len(distinct_ports)} distinct ports "
                     f"on {event.dst_ip} within {self.window_seconds:g}s"),
            details={"target": event.dst_ip, "distinct_ports": len(distinct_ports),
                     "window_seconds": self.window_seconds},
        )
