from argus.detectors.port_scan import PortScanDetector
from argus.models import PacketEvent


def make_syn(ts, src, dst, port):
    return PacketEvent(
        timestamp=ts, protocol="TCP", src_ip=src, dst_ip=dst, dst_port=port, flags="S"
    )


def test_no_alert_below_threshold():
    detector = PortScanDetector(port_threshold=15, window_seconds=5.0)
    for i in range(10):
        alert = detector.process(make_syn(1000.0 + i * 0.1, "10.0.0.5", "10.0.0.1", 1000 + i))
    assert alert is None


def test_alert_raised_when_threshold_hit():
    detector = PortScanDetector(port_threshold=15, window_seconds=5.0)
    alert = None
    for i in range(15):
        alert = detector.process(make_syn(1000.0 + i * 0.1, "10.0.0.5", "10.0.0.1", 1000 + i))
    assert alert is not None
    assert alert.category == "port_scan"
    assert alert.source_ip == "10.0.0.5"


def test_old_events_outside_window_are_dropped():
    detector = PortScanDetector(port_threshold=15, window_seconds=5.0)
    for i in range(14):
        detector.process(make_syn(1000.0 + i * 0.1, "10.0.0.5", "10.0.0.1", 1000 + i))
    # Big time jump — earlier events should age out of the window
    alert = detector.process(make_syn(2000.0, "10.0.0.5", "10.0.0.1", 9999))
    assert alert is None


def test_non_syn_packets_are_ignored():
    detector = PortScanDetector(port_threshold=2, window_seconds=5.0)
    ack = PacketEvent(
        timestamp=1000.0, protocol="TCP", src_ip="10.0.0.5", dst_ip="10.0.0.1",
        dst_port=80, flags="A",
    )
    assert detector.process(ack) is None
