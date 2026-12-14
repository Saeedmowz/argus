"""Bounded TCP SYN host-sweep detection."""
import math
from collections import OrderedDict, deque

from ..models import Alert, PacketEvent
from .base import Detector


class HostScanDetector(Detector):
    """Detect one source probing many destination hosts on the same TCP port."""

    name = "host_scan"

    def __init__(self, host_threshold: int = 10, window_seconds: float = 5.0,
                 max_tracked_flows: int = 10000):
        if isinstance(host_threshold, bool) or not isinstance(host_threshold, int) or host_threshold < 1:
            raise ValueError("host_threshold must be a positive integer")
        if not isinstance(window_seconds, (int, float)) or not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite positive number")
        if isinstance(max_tracked_flows, bool) or not isinstance(max_tracked_flows, int) or max_tracked_flows < 1:
            raise ValueError("max_tracked_flows must be a positive integer")
        self.host_threshold = host_threshold
        self.window_seconds = float(window_seconds)
        self.max_tracked_flows = max_tracked_flows
        self._history = OrderedDict()

    def process(self, event: PacketEvent):
        if event.protocol != "TCP" or event.flags != "S":
            return None
        if not event.src_ip or not event.dst_ip or event.dst_port is None:
            return None

        key = (event.src_ip, event.dst_port)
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
        events.append((event.timestamp, event.dst_ip))

        targets = {target for _, target in events}
        if len(targets) < self.host_threshold:
            return None

        events.clear()
        return Alert(
            timestamp=event.timestamp,
            category="host_scan",
            severity="high",
            source_ip=event.src_ip,
            message=(f"{event.src_ip} probed {len(targets)} hosts on TCP/{event.dst_port} "
                     f"within {self.window_seconds:g}s"),
            details={"destination_port": event.dst_port, "unique_targets": len(targets),
                     "targets": sorted(targets), "window_seconds": self.window_seconds},
        )
