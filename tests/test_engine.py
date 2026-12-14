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
    assert engine.detectors[1].syn_threshold == 3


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
