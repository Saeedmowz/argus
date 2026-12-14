"""ARP IP-to-MAC change detection with bounded, expiring state."""
import math
from collections import OrderedDict

from ..models import Alert, PacketEvent
from .base import Detector


class ArpSpoofDetector(Detector):
    """Flag an observed IP address changing its advertised hardware address.

    This is a heuristic: legitimate failover, replacement hardware and some
    virtualized networks can also change an IP-to-MAC binding.
    """

    name = "arp_spoof"

    def __init__(self, binding_ttl_seconds: float = 3600.0, max_bindings: int = 8192):
        if not isinstance(binding_ttl_seconds, (int, float)) or not math.isfinite(binding_ttl_seconds) or binding_ttl_seconds <= 0:
            raise ValueError("binding_ttl_seconds must be a finite positive number")
        if isinstance(max_bindings, bool) or not isinstance(max_bindings, int) or max_bindings < 1:
            raise ValueError("max_bindings must be a positive integer")
        self.binding_ttl_seconds = float(binding_ttl_seconds)
        self.max_bindings = max_bindings
        self._bindings = OrderedDict()

    def process(self, event: PacketEvent):
        if event.protocol != "ARP" or not event.src_ip or not event.src_mac:
            return None

        mac = event.src_mac.strip()
        if not mac:
            return None

        previous = self._bindings.get(event.src_ip)
        if previous is not None:
            old_mac, last_seen = previous
            if event.timestamp < last_seen:
                return None
            if event.timestamp - last_seen > self.binding_ttl_seconds:
                previous = None
            elif old_mac.strip().lower() == mac.lower():
                self._bindings[event.src_ip] = (old_mac, event.timestamp)
                self._bindings.move_to_end(event.src_ip)
                return None

        if previous is None:
            self._bindings[event.src_ip] = (mac, event.timestamp)
            if len(self._bindings) > self.max_bindings:
                self._bindings.popitem(last=False)
            return None

        old_mac, previous_seen = previous
        binding_age = event.timestamp - previous_seen
        self._bindings[event.src_ip] = (mac, event.timestamp)
        self._bindings.move_to_end(event.src_ip)
        return Alert(
            timestamp=event.timestamp,
            category="arp_spoof",
            severity="critical",
            source_ip=event.src_ip,
            message=f"Possible ARP spoofing: {event.src_ip} changed from MAC {old_mac} to {mac}",
            details={"old_mac": old_mac, "new_mac": mac,
                     "binding_age_seconds": binding_age},
        )
