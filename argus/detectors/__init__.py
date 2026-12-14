"""Detection modules. Each detector consumes PacketEvent objects and may
raise Alert objects when it recognizes a suspicious pattern.
"""
from .arp_spoof import ArpSpoofDetector
from .host_scan import HostScanDetector
from .port_scan import PortScanDetector
from .syn_flood import SynFloodDetector

__all__ = ["ArpSpoofDetector", "HostScanDetector", "PortScanDetector", "SynFloodDetector"]
