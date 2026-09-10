"""Manages the lifecycle of alerts: storage, cooldown/dedup, and JSON persistence."""

import json
import time
from collections import deque
from pathlib import Path
from threading import Lock
from typing import Callable, Optional

from .models import Alert


class AlertManager:
    """Thread-safe alert store with a per-(category, source_ip) cooldown to
    avoid flooding the dashboard with duplicate alerts for an ongoing attack.
    """

    def __init__(self, max_history: int = 500, cooldown_seconds: float = 10.0):
        self._alerts = deque(maxlen=max_history)
        self._lock = Lock()
        self._cooldown_seconds = cooldown_seconds
        self._last_seen = {}
        self._listeners = []

    def subscribe(self, callback: Callable[[Alert], None]) -> None:
        self._listeners.append(callback)

    def raise_alert(self, alert: Alert) -> Optional[Alert]:
        key = (alert.category, alert.source_ip)
        now = alert.timestamp

        with self._lock:
            last = self._last_seen.get(key)
            if last is not None and (now - last) < self._cooldown_seconds:
                return None
            self._last_seen[key] = now
            self._alerts.append(alert)

        for listener in self._listeners:
            listener(alert)
        return alert

    def recent(self, limit: int = 100) -> list:
        with self._lock:
            items = list(self._alerts)[-limit:]
        return [a.to_dict() for a in reversed(items)]

    def stats(self) -> dict:
        with self._lock:
            items = list(self._alerts)
        by_category = {}
        by_severity = {}
        for a in items:
            by_category[a.category] = by_category.get(a.category, 0) + 1
            by_severity[a.severity] = by_severity.get(a.severity, 0) + 1
        return {
            "total_alerts": len(items),
            "by_category": by_category,
            "by_severity": by_severity,
        }

    def save_json(self, path: str) -> None:
        with self._lock:
            items = [a.to_dict() for a in self._alerts]
        Path(path).write_text(json.dumps(items, indent=2))

    def clear(self) -> None:
        with self._lock:
            self._alerts.clear()
            self._last_seen.clear()
