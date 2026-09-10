"""Detection modules. Each detector consumes PacketEvent objects and may
raise Alert objects when it recognizes a suspicious pattern.
"""

from .arp_spoof import ArpSpoofDetector
from .port_scan import PortScanDetector
from .syn_flood import SynFloodDetector

__all__ = ["ArpSpoofDetector", "PortScanDetector", "SynFloodDetector"]
