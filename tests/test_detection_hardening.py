import pytest

from argus.detectors import ArpSpoofDetector, PortScanDetector, SynFloodDetector
from argus.models import PacketEvent


def tcp(timestamp, source="10.0.0.2", target="10.0.0.1", port=80, flags="S"):
    return PacketEvent(timestamp=timestamp, protocol="TCP", src_ip=source,
                       dst_ip=target, dst_port=port, flags=flags)


def arp(timestamp, ip="10.0.0.1", mac="aa:bb:cc:dd:ee:ff"):
    return PacketEvent(timestamp=timestamp, protocol="ARP", src_ip=ip, src_mac=mac)


def test_port_scan_requires_distinct_ports_and_emits_details():
    detector = PortScanDetector(port_threshold=3, window_seconds=5)
    assert detector.process(tcp(1, port=22)) is None
    assert detector.process(tcp(2, port=22)) is None
    assert detector.process(tcp(3, port=80)) is None
    alert = detector.process(tcp(4, port=443))
    assert alert.category == "port_scan"
    assert alert.details["distinct_ports"] == 3


def test_port_scan_expires_old_events():
    detector = PortScanDetector(port_threshold=2, window_seconds=2)
    detector.process(tcp(1, port=22))
    assert detector.process(tcp(4, port=80)) is None


def test_port_scan_ignores_out_of_order_event():
    detector = PortScanDetector(port_threshold=2)
    detector.process(tcp(10, port=22))
    assert detector.process(tcp(9, port=80)) is None
    assert len(detector._history[("10.0.0.2", "10.0.0.1")]["events"]) == 1


def test_port_scan_bounds_tracked_flows():
    detector = PortScanDetector(max_tracked_flows=2)
    for i in range(5):
        detector.process(tcp(i, source=f"10.0.0.{i+1}"))
    assert len(detector._history) <= 2


def test_syn_detector_counts_unique_sources():
    detector = SynFloodDetector(syn_threshold=3, window_seconds=2)
    detector.process(tcp(1, source="a"))
    detector.process(tcp(1.5, source="a"))
    alert = detector.process(tcp(2, source="b"))
    assert alert.category == "syn_flood"
    assert alert.details["syn_count"] == 3
    assert alert.details["unique_sources"] == 2


def test_syn_detector_bounds_targets():
    detector = SynFloodDetector(max_tracked_targets=2)
    for i in range(5):
        detector.process(tcp(i, target=f"10.0.0.{i+1}"))
    assert len(detector._history) <= 2


def test_arp_detector_compares_mac_case_insensitively_and_detects_change():
    detector = ArpSpoofDetector()
    assert detector.process(arp(1, mac="AA:BB:CC:DD:EE:FF")) is None
    assert detector.process(arp(2, mac="aa:bb:cc:dd:ee:ff")) is None
    alert = detector.process(arp(3, mac="de:ad:be:ef:00:01"))
    assert alert.category == "arp_spoof"
    assert alert.details["old_mac"] == "AA:BB:CC:DD:EE:FF"
    assert alert.details["binding_age_seconds"] == 1


def test_arp_binding_expires_and_can_be_relearned():
    detector = ArpSpoofDetector(binding_ttl_seconds=5)
    detector.process(arp(1, mac="aa"))
    assert detector.process(arp(7, mac="bb")) is None


def test_arp_state_is_bounded():
    detector = ArpSpoofDetector(max_bindings=2)
    for i in range(5):
        detector.process(arp(i, ip=f"10.0.0.{i+1}"))
    assert len(detector._bindings) <= 2


@pytest.mark.parametrize("kwargs", [
    {"port_threshold": 0}, {"window_seconds": 0}, {"max_tracked_flows": 0}
])
def test_port_scan_rejects_invalid_configuration(kwargs):
    with pytest.raises(ValueError):
        PortScanDetector(**kwargs)


@pytest.mark.parametrize("kwargs", [
    {"syn_threshold": 0}, {"window_seconds": float("inf")}, {"max_tracked_targets": 0}
])
def test_syn_flood_rejects_invalid_configuration(kwargs):
    with pytest.raises(ValueError):
        SynFloodDetector(**kwargs)


@pytest.mark.parametrize("kwargs", [
    {"binding_ttl_seconds": 0}, {"max_bindings": 0}
])
def test_arp_detector_rejects_invalid_configuration(kwargs):
    with pytest.raises(ValueError):
        ArpSpoofDetector(**kwargs)
