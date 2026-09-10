from argus.alerts import AlertManager
from argus.engine import DetectionEngine
from argus.models import PacketEvent


def test_engine_counts_packets():
    manager = AlertManager()
    engine = DetectionEngine(manager)
    for i in range(5):
        engine.feed(PacketEvent(timestamp=1000.0 + i, protocol="TCP", src_ip="1.1.1.1"))
    assert engine.packets_processed == 5


def test_engine_triggers_detector_alert():
    manager = AlertManager(cooldown_seconds=0.0)
    engine = DetectionEngine(manager)
    for i in range(60):
        engine.feed(
            PacketEvent(
                timestamp=1000.0 + i * 0.01,
                protocol="TCP",
                src_ip="9.9.9.9",
                dst_ip="10.0.0.1",
                dst_port=80,
                flags="S",
            )
        )
    stats = manager.stats()
    assert stats["total_alerts"] >= 1
