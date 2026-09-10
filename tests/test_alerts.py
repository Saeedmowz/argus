from argus.alerts import AlertManager
from argus.models import Alert


def test_raise_alert_records_it():
    manager = AlertManager(cooldown_seconds=5.0)
    alert = Alert(timestamp=1000.0, category="port_scan", source_ip="1.1.1.1")
    result = manager.raise_alert(alert)
    assert result is alert
    assert len(manager.recent()) == 1


def test_cooldown_suppresses_duplicate():
    manager = AlertManager(cooldown_seconds=5.0)
    first = Alert(timestamp=1000.0, category="port_scan", source_ip="1.1.1.1")
    second = Alert(timestamp=1002.0, category="port_scan", source_ip="1.1.1.1")
    manager.raise_alert(first)
    result = manager.raise_alert(second)
    assert result is None
    assert len(manager.recent()) == 1


def test_cooldown_expires():
    manager = AlertManager(cooldown_seconds=5.0)
    first = Alert(timestamp=1000.0, category="port_scan", source_ip="1.1.1.1")
    later = Alert(timestamp=1010.0, category="port_scan", source_ip="1.1.1.1")
    manager.raise_alert(first)
    result = manager.raise_alert(later)
    assert result is later
    assert len(manager.recent()) == 2


def test_stats_counts_by_category_and_severity():
    manager = AlertManager(cooldown_seconds=0.0)
    manager.raise_alert(Alert(timestamp=1.0, category="port_scan", severity="high", source_ip="a"))
    manager.raise_alert(Alert(timestamp=2.0, category="syn_flood", severity="critical", source_ip="b"))
    stats = manager.stats()
    assert stats["total_alerts"] == 2
    assert stats["by_category"]["port_scan"] == 1
    assert stats["by_severity"]["critical"] == 1


def test_subscribe_notifies_listener():
    manager = AlertManager(cooldown_seconds=0.0)
    received = []
    manager.subscribe(received.append)
    alert = Alert(timestamp=1.0, category="port_scan", source_ip="a")
    manager.raise_alert(alert)
    assert received == [alert]
