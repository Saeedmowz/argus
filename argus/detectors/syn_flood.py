"""
SYN flood detection.

Flags a destination host receiving an abnormal rate of TCP SYN packets
within a short window -- a hallmark of a SYN flood denial-of-service
attack, where the attacker never completes the handshake.
"""

from collections import defaultdict, deque

from ..models import Alert, PacketEvent
from .base import Detector


class SynFloodDetector(Detector):
    name = "syn_flood"

    def __init__(self, syn_threshold: int = 40, window_seconds: float = 3.0):
        self.syn_threshold = syn_threshold
        self.window_seconds = window_seconds
        self._history = defaultdict(deque)

    def process(self, event: PacketEvent):
        if event.protocol != "TCP" or event.flags != "S":
            return None
        if not event.dst_ip:
            return None

        history = self._history[event.dst_ip]
        history.append(event.timestamp)

        cutoff = event.timestamp - self.window_seconds
        while history and history[0] < cutoff:
            history.popleft()

        if len(history) >= self.syn_threshold:
            count = len(history)
            history.clear()
            return Alert(
                timestamp=event.timestamp,
                category="syn_flood",
                severity="critical",
                source_ip=event.dst_ip,  # dedupe by target, not the spoofed/random source
                message=(
                    f"Possible SYN flood against {event.dst_ip}: "
                    f"{count} SYN packets from spoofed sources in {self.window_seconds:.0f}s"
                ),
                details={
                    "target": event.dst_ip,
                    "syn_count": count,
                    "window_seconds": self.window_seconds,
                },
            )
        return None
