from argus.detectors.host_scan import HostScanDetector
from argus.models import PacketEvent


def event(timestamp, target, source="10.0.0.9", port=22, flags="S"):
    return PacketEvent(timestamp=timestamp, protocol="TCP", src_ip=source,
                       dst_ip=target, dst_port=port, flags=flags)


def test_host_scan_detects_many_unique_hosts_on_same_port():
    detector = HostScanDetector(host_threshold=3, window_seconds=5)
    assert detector.process(event(1, "192.168.1.1")) is None
    assert detector.process(event(2, "192.168.1.2")) is None
    alert = detector.process(event(3, "192.168.1.3"))
    assert alert.category == "host_scan"
    assert alert.details["unique_targets"] == 3
    assert alert.details["destination_port"] == 22


def test_host_scan_ignores_repeated_target_and_non_syn():
    detector = HostScanDetector(host_threshold=2)
    detector.process(event(1, "192.168.1.1"))
    assert detector.process(event(2, "192.168.1.1")) is None
    assert detector.process(event(3, "192.168.1.2", flags="A")) is None


def test_host_scan_expires_old_events_and_bounds_state():
    detector = HostScanDetector(host_threshold=2, window_seconds=2, max_tracked_flows=2)
    detector.process(event(1, "192.168.1.1"))
    assert detector.process(event(4, "192.168.1.2")) is None
    for i in range(5):
        detector.process(event(5+i, f"192.168.2.{i}", source=f"10.0.0.{i}"))
    assert len(detector._history) <= 2
