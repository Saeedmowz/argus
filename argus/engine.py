"""The detection engine wires packet events through every registered
detector and forwards any raised alerts to the AlertManager.
"""

from .alerts import AlertManager
from .detectors import ArpSpoofDetector, PortScanDetector, SynFloodDetector
from .models import PacketEvent


class DetectionEngine:
    def __init__(self, alert_manager: AlertManager, detectors: list = None):
        self.alert_manager = alert_manager
        self.detectors = detectors or [
            PortScanDetector(),
            SynFloodDetector(),
            ArpSpoofDetector(),
        ]
        self.packets_processed = 0

    def feed(self, event: PacketEvent) -> None:
        self.packets_processed += 1
        for detector in self.detectors:
            alert = detector.process(event)
            if alert is not None:
                self.alert_manager.raise_alert(alert)
