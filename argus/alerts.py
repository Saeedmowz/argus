"""Thread-safe alert lifecycle management: history, cooldowns and listeners."""
import json
import logging
import math
from collections import deque
from pathlib import Path
from threading import RLock
from typing import Callable, Optional
from .models import Alert

logger = logging.getLogger(__name__)

class AlertManager:
    """Bounded alert store. Listener failures never interrupt packet processing."""
    def __init__(self, max_history: int = 500, cooldown_seconds: float = 10.0):
        if isinstance(max_history, bool) or not isinstance(max_history, int) or max_history < 1:
            raise ValueError("max_history must be a positive integer")
        if not isinstance(cooldown_seconds, (int, float)) or not math.isfinite(cooldown_seconds) or cooldown_seconds < 0:
            raise ValueError("cooldown_seconds must be a finite non-negative number")
        self._alerts = deque(maxlen=max_history)
        self._lock = RLock()
        self._cooldown_seconds = float(cooldown_seconds)
        self._last_seen = {}
        self._listeners = []

    def subscribe(self, callback: Callable[[Alert], None]) -> Callable[[], None]:
        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._lock:
            self._listeners.append(callback)
        def unsubscribe():
            with self._lock:
                if callback in self._listeners:
                    self._listeners.remove(callback)
        return unsubscribe

    def raise_alert(self, alert: Alert) -> Optional[Alert]:
        key = (alert.category, alert.source_ip)
        now = alert.timestamp
        with self._lock:
            last = self._last_seen.get(key)
            if last is not None and now - last < self._cooldown_seconds:
                return None
            self._last_seen[key] = now
            self._alerts.append(alert)
            listeners = tuple(self._listeners)
        for listener in listeners:
            try:
                listener(alert)
            except Exception:
                logger.exception("Alert listener failed; continuing notification delivery")
        return alert

    def recent(self, limit: int = 100) -> list:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative integer")
        with self._lock:
            items = list(self._alerts)[-limit:] if limit else []
        return [item.to_dict() for item in reversed(items)]

    def stats(self) -> dict:
        with self._lock:
            items = list(self._alerts)
        categories, severities = {}, {}
        for alert in items:
            categories[alert.category] = categories.get(alert.category, 0) + 1
            severities[alert.severity] = severities.get(alert.severity, 0) + 1
        return {"total_alerts": len(items), "by_category": categories, "by_severity": severities}

    def save_json(self, path: str) -> None:
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            payload = [item.to_dict() for item in self._alerts]
        temporary = destination.with_name(destination.name + ".tmp")
        try:
            temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            temporary.replace(destination)
        finally:
            if temporary.exists():
                temporary.unlink()

    def clear(self) -> None:
        with self._lock:
            self._alerts.clear()
            self._last_seen.clear()
