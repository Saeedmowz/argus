"""
ARP spoofing detection.

Tracks the IP-to-MAC bindings seen on the network. If an IP address
that was previously bound to one MAC address suddenly appears to come
from a different MAC, that's the classic signature of ARP cache
poisoning / man-in-the-middle spoofing.
"""

from ..models import Alert, PacketEvent
from .base import Detector


class ArpSpoofDetector(Detector):
    name = "arp_spoof"

    def __init__(self):
        self._bindings = {}

    def process(self, event: PacketEvent):
        if event.protocol != "ARP" or not event.src_ip or not event.src_mac:
            return None

        known_mac = self._bindings.get(event.src_ip)

        if known_mac is None:
            self._bindings[event.src_ip] = event.src_mac
            return None

        if known_mac != event.src_mac:
            old_mac = known_mac
            self._bindings[event.src_ip] = event.src_mac
            return Alert(
                timestamp=event.timestamp,
                category="arp_spoof",
                severity="critical",
                source_ip=event.src_ip,
                message=(
                    f"Possible ARP spoofing: {event.src_ip} changed from "
                    f"MAC {old_mac} to {event.src_mac}"
                ),
                details={"old_mac": old_mac, "new_mac": event.src_mac},
            )
        return None
