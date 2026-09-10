"""
Flask web dashboard for Argus.

Serves a live view of alerts and traffic stats. Alerts stream to the
browser via Server-Sent Events (SSE), so the page updates in real time
with no polling/refresh needed.
"""

import json
import queue
import threading
import time

from flask import Flask, Response, jsonify, render_template

from ..alerts import AlertManager
from ..engine import DetectionEngine
from ..models import PacketEvent


def create_app(mode: str = "demo", speed: float = 1.0, iface: str = None) -> Flask:
    app = Flask(__name__)

    alert_manager = AlertManager()
    engine = DetectionEngine(alert_manager)
    subscriber_queues: list = []
    queues_lock = threading.Lock()

    def broadcast(alert):
        payload = json.dumps(alert.to_dict())
        with queues_lock:
            for q in subscriber_queues:
                q.put(payload)

    alert_manager.subscribe(broadcast)

    def run_demo():
        from .. import simulator

        for event in simulator.generate(speed=speed):
            engine.feed(event)

    def run_live():
        from .. import sniffer

        sniffer.start_capture(engine.feed, iface=iface)

    worker = threading.Thread(
        target=run_live if mode == "live" else run_demo, daemon=True
    )
    worker.start()

    @app.route("/")
    def index():
        return render_template("index.html", mode=mode)

    @app.route("/api/alerts")
    def api_alerts():
        return jsonify(alert_manager.recent(100))

    @app.route("/api/stats")
    def api_stats():
        stats = alert_manager.stats()
        stats["packets_processed"] = engine.packets_processed
        stats["mode"] = mode
        return jsonify(stats)

    @app.route("/api/stream")
    def api_stream():
        def event_stream():
            q = queue.Queue()
            with queues_lock:
                subscriber_queues.append(q)
            try:
                # Send a heartbeat comment immediately so the connection opens
                yield ": connected\n\n"
                while True:
                    try:
                        payload = q.get(timeout=15)
                        yield f"data: {payload}\n\n"
                    except queue.Empty:
                        yield ": heartbeat\n\n"
            finally:
                with queues_lock:
                    if q in subscriber_queues:
                        subscriber_queues.remove(q)

        return Response(event_stream(), mimetype="text/event-stream")

    return app
