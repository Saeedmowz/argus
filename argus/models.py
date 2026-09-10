"""Core data models shared across the detection engine, sniffer, and simulator."""

import itertools
import time
from dataclasses import dataclass, field
from typing import Optional

_alert_id_counter = itertools.count(1)


@dataclass
class PacketEvent:
    """A protocol-agnostic representation of a captured or simulated packet.

    Both the live Scapy sniffer and the traffic simulator produce these,
    so every detector works identically against real or synthetic traffic.
    """

    timestamp: float
    protocol: str  # "TCP", "UDP", "ARP", "ICMP"
    src_ip: str
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    flags: Optional[str] = None  # TCP flags, e.g. "S", "SA", "A", "R"
    src_mac: Optional[str] = None
    length: int = 0


SEVERITY_LEVELS = ("info", "low", "medium", "high", "critical")


@dataclass
class Alert:
    id: int = field(default_factory=lambda: next(_alert_id_counter))
    timestamp: float = field(default_factory=time.time)
    category: str = "unknown"
    severity: str = "medium"
    source_ip: str = ""
    message: str = ""
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "category": self.category,
            "severity": self.severity,
            "source_ip": self.source_ip,
            "message": self.message,
            "details": self.details,
        }
