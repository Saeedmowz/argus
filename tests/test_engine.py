import pytest

from argus.alerts import AlertManager
from argus.engine import DetectionEngine
from argus.models import PacketEvent


def test_engine_counts_packets():
    engine = DetectionEngine(AlertManager())
    for i in range(5):
        engine.feed(PacketEvent(timestamp=1000.0+i, protocol="TCP", src_ip="1.1.1.1"))
    assert engine.packets_processed == 5


def test_engine_supports_empty_explicit_detector_pipeline():
    engine = DetectionEngine(AlertManager(), detectors=[])
    engine.feed(PacketEvent(timestamp=1, protocol="TCP", src_ip="1.1.1.1"))
    assert engine.detectors == []
    assert engine.packets_processed == 1


def test_engine_applies_detector_options():
    engine = DetectionEngine(AlertManager(), detector_options={
        "port_scan": {"port_threshold": 2, "window_seconds": 1},
        "syn_flood": {"syn_threshold": 3},
    })
    assert engine.detectors[0].port_threshold == 2
    syn_detector = next(detector for detector in engine.detectors if detector.name == "syn_flood")
    assert syn_detector.syn_threshold == 3


def test_engine_rejects_unknown_detector_configuration():
    with pytest.raises(ValueError):
        DetectionEngine(AlertManager(), detector_options={"unknown": {}})


def test_engine_rejects_mixed_detector_configuration():
    with pytest.raises(ValueError):
        DetectionEngine(AlertManager(), detectors=[], detector_options={"port_scan": {}})


def test_engine_rejects_non_packet_input():
    engine = DetectionEngine(AlertManager())
    with pytest.raises(TypeError):
        engine.feed({"protocol": "TCP"})


def test_engine_triggers_detector_alert():
    manager = AlertManager(cooldown_seconds=0.0)
    engine = DetectionEngine(manager)
    for i in range(60):
        engine.feed(PacketEvent(
            timestamp=1000.0 + i * 0.01,
            protocol="TCP",
            src_ip="9.9.9.9",
            dst_ip="10.0.0.1",
            dst_port=80,
            flags="S",
        ))
    assert manager.stats()["total_alerts"] >= 1
