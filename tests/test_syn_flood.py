from argus.detectors.syn_flood import SynFloodDetector
from argus.models import PacketEvent


def make_syn(ts, src, dst):
    return PacketEvent(timestamp=ts, protocol="TCP", src_ip=src, dst_ip=dst, dst_port=80, flags="S")


def test_no_alert_below_threshold():
    detector = SynFloodDetector(syn_threshold=40, window_seconds=3.0)
    alert = None
    for i in range(30):
        alert = detector.process(make_syn(1000.0 + i * 0.01, f"1.1.1.{i}", "10.0.0.1"))
    assert alert is None


def test_alert_raised_at_threshold():
    detector = SynFloodDetector(syn_threshold=40, window_seconds=3.0)
    alert = None
    for i in range(40):
        alert = detector.process(make_syn(1000.0 + i * 0.01, f"1.1.1.{i}", "10.0.0.1"))
    assert alert is not None
    assert alert.category == "syn_flood"
    assert alert.details["target"] == "10.0.0.1"


def test_ignores_non_syn():
    detector = SynFloodDetector(syn_threshold=1, window_seconds=3.0)
    ack = PacketEvent(timestamp=1000.0, protocol="TCP", src_ip="1.1.1.1", dst_ip="10.0.0.1", flags="A")
    assert detector.process(ack) is None
