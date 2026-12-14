"""Packet dispatch and detector orchestration."""
from .alerts import AlertManager
from .detectors import ArpSpoofDetector, HostScanDetector, PortScanDetector, SynFloodDetector
from .models import PacketEvent


class DetectionEngine:
    """Feed normalized packet events through a configurable detector pipeline.

    detector_options maps detector names to constructor keyword arguments,
    allowing thresholds and state budgets to be tuned without editing rules.
    Explicit detector instances can be supplied for custom pipelines.
    """

    _DEFAULT_DETECTORS = {
        "port_scan": PortScanDetector,
        "syn_flood": SynFloodDetector,
        "arp_spoof": ArpSpoofDetector,
        "host_scan": HostScanDetector,
    }

    def __init__(self, alert_manager: AlertManager, detectors: list = None,
                 detector_options: dict = None):
        if detectors is not None and detector_options:
            raise ValueError("use either detector instances or detector_options, not both")
        self.alert_manager = alert_manager
        if detectors is not None:
            self.detectors = list(detectors)
        else:
            options = detector_options or {}
            unknown = set(options) - set(self._DEFAULT_DETECTORS)
            if unknown:
                raise ValueError(f"unknown detector configuration: {', '.join(sorted(unknown))}")
            self.detectors = [
                detector(**options.get(name, {}))
                for name, detector in self._DEFAULT_DETECTORS.items()
            ]
        self.packets_processed = 0

    def feed(self, event: PacketEvent) -> None:
        if not isinstance(event, PacketEvent):
            raise TypeError("event must be a PacketEvent")
        self.packets_processed += 1
        for detector in self.detectors:
            alert = detector.process(event)
            if alert is not None:
                self.alert_manager.raise_alert(alert)
