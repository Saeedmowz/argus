import pytest
from argus.alerts import AlertManager
from argus.models import Alert

def alert(timestamp=100.0, category="port_scan", source="10.0.0.1"):
    return Alert(timestamp=timestamp, category=category, source_ip=source)

def test_raise_alert_records_it():
    manager=AlertManager(cooldown_seconds=5)
    item=alert(timestamp=1000)
    assert manager.raise_alert(item) is item
    assert len(manager.recent()) == 1

def test_cooldown_suppresses_duplicate_and_expires():
    manager=AlertManager(cooldown_seconds=5)
    manager.raise_alert(alert(timestamp=1000))
    assert manager.raise_alert(alert(timestamp=1002)) is None
    later=alert(timestamp=1010)
    assert manager.raise_alert(later) is later

def test_stats_counts_categories_and_severities():
    manager=AlertManager(cooldown_seconds=0)
    manager.raise_alert(alert(1,"port_scan","a"))
    manager.raise_alert(Alert(timestamp=2,category="syn_flood",severity="critical",source_ip="b"))
    stats=manager.stats()
    assert stats["total_alerts"] == 2
    assert stats["by_category"]["port_scan"] == 1
    assert stats["by_severity"]["critical"] == 1

def test_subscribe_and_unsubscribe():
    manager=AlertManager(cooldown_seconds=0)
    received=[]
    unsubscribe=manager.subscribe(received.append)
    item=alert()
    manager.raise_alert(item)
    unsubscribe()
    manager.raise_alert(alert(timestamp=101,source="another"))
    assert received == [item]

def test_history_is_bounded_and_recent_newest_first():
    manager=AlertManager(max_history=2,cooldown_seconds=0)
    for stamp in (1,2,3): manager.raise_alert(alert(stamp,source=str(stamp)))
    assert [item["timestamp"] for item in manager.recent()] == [3,2]
    assert manager.recent(0) == []
    with pytest.raises(ValueError): manager.recent(-1)

def test_failing_listener_does_not_interrupt_delivery(caplog):
    manager=AlertManager(cooldown_seconds=0)
    received=[]
    def fail(_): raise RuntimeError("listener failure")
    manager.subscribe(fail)
    manager.subscribe(received.append)
    item=alert()
    assert manager.raise_alert(item) is item
    assert received == [item]
    assert "Alert listener failed" in caplog.text

def test_json_export_creates_parent_directory(tmp_path):
    import json
    manager=AlertManager(cooldown_seconds=0)
    manager.raise_alert(alert())
    target=tmp_path/"nested"/"alerts.json"
    manager.save_json(str(target))
    assert json.loads(target.read_text(encoding="utf-8"))[0]["category"] == "port_scan"

def test_invalid_manager_configuration():
    with pytest.raises(ValueError): AlertManager(max_history=0)
    with pytest.raises(ValueError): AlertManager(cooldown_seconds=-1)
