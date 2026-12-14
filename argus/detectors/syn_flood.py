"""Bounded TCP SYN-rate detection."""
import math
from collections import OrderedDict, deque

from ..models import Alert, PacketEvent
from .base import Detector


class SynFloodDetector(Detector):
    """Detect a high rate of SYN packets addressed to one destination."""

    name = "syn_flood"

    def __init__(self, syn_threshold: int = 40, window_seconds: float = 3.0,
                 max_tracked_targets: int = 4096):
        if isinstance(syn_threshold, bool) or not isinstance(syn_threshold, int) or syn_threshold < 1:
            raise ValueError("syn_threshold must be a positive integer")
        if not isinstance(window_seconds, (int, float)) or not math.isfinite(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be a finite positive number")
        if isinstance(max_tracked_targets, bool) or not isinstance(max_tracked_targets, int) or max_tracked_targets < 1:
            raise ValueError("max_tracked_targets must be a positive integer")
        self.syn_threshold = syn_threshold
        self.window_seconds = float(window_seconds)
        self.max_tracked_targets = max_tracked_targets
        self._history = OrderedDict()

    def process(self, event: PacketEvent):
        if event.protocol != "TCP" or event.flags != "S" or not event.dst_ip:
            return None

        history = self._history.get(event.dst_ip)
        if history is None:
            history = {"events": deque(), "last_timestamp": event.timestamp}
            self._history[event.dst_ip] = history
            if len(self._history) > self.max_tracked_targets:
                self._history.popitem(last=False)
        elif event.timestamp < history["last_timestamp"]:
            return None
        else:
            history["last_timestamp"] = event.timestamp
            self._history.move_to_end(event.dst_ip)

        events = history["events"]
        cutoff = event.timestamp - self.window_seconds
        while events and events[0][0] < cutoff:
            events.popleft()
        events.append((event.timestamp, event.src_ip))

        if len(events) < self.syn_threshold:
            return None

        count = len(events)
        unique_sources = len({source for _, source in events})
        events.clear()
        return Alert(
            timestamp=event.timestamp,
            category="syn_flood",
            severity="critical",
            source_ip=event.dst_ip,
            message=(f"Possible SYN flood against {event.dst_ip}: {count} SYN packets "
                     f"from {unique_sources} source(s) in {self.window_seconds:g}s"),
            details={"target": event.dst_ip, "syn_count": count,
                     "unique_sources": unique_sources, "window_seconds": self.window_seconds},
        )
