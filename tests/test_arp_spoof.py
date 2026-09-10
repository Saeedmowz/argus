from argus.detectors.arp_spoof import ArpSpoofDetector
from argus.models import PacketEvent


def make_arp(ts, ip, mac):
    return PacketEvent(timestamp=ts, protocol="ARP", src_ip=ip, src_mac=mac)


def test_first_sighting_is_not_an_alert():
    detector = ArpSpoofDetector()
    alert = detector.process(make_arp(1000.0, "192.168.1.1", "AA:BB:CC:00:11:22"))
    assert alert is None


def test_same_mac_repeated_is_fine():
    detector = ArpSpoofDetector()
    detector.process(make_arp(1000.0, "192.168.1.1", "AA:BB:CC:00:11:22"))
    alert = detector.process(make_arp(1001.0, "192.168.1.1", "AA:BB:CC:00:11:22"))
    assert alert is None


def test_mac_change_triggers_alert():
    detector = ArpSpoofDetector()
    detector.process(make_arp(1000.0, "192.168.1.1", "AA:BB:CC:00:11:22"))
    alert = detector.process(make_arp(1002.0, "192.168.1.1", "DE:AD:BE:EF:00:01"))
    assert alert is not None
    assert alert.category == "arp_spoof"
    assert alert.details["old_mac"] == "AA:BB:CC:00:11:22"
    assert alert.details["new_mac"] == "DE:AD:BE:EF:00:01"
