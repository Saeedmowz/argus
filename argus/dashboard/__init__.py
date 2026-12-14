"""Flask dashboard API and Server-Sent Events stream."""
import json
import logging
import queue
import threading
from flask import Flask, Response, jsonify, render_template
from ..alerts import AlertManager
from ..engine import DetectionEngine

logger = logging.getLogger(__name__)
_STREAM_QUEUE_SIZE = 256

def create_app(mode: str = "demo", speed: float = 1.0, iface: str = None) -> Flask:
    if mode not in {"demo", "live"}:
        raise ValueError("mode must be 'demo' or 'live'")
    if speed <= 0:
        raise ValueError("speed must be greater than zero")
    app = Flask(__name__)
    alert_manager = AlertManager()
    engine = DetectionEngine(alert_manager)
    subscribers = set()
    subscribers_lock = threading.Lock()
    worker_state = {"status": "starting", "error": None}

    def broadcast(alert):
        payload = json.dumps(alert.to_dict())
        with subscribers_lock:
            clients = tuple(subscribers)
        for client in clients:
            try:
                client.put_nowait(payload)
            except queue.Full:
                try:
                    client.get_nowait()
                except queue.Empty:
                    pass
                try:
                    client.put_nowait(payload)
                except queue.Full:
                    logger.warning("Dropping event for a saturated dashboard client")

    alert_manager.subscribe(broadcast)

    def run_worker():
        try:
            worker_state["status"] = "running"
            if mode == "live":
                from .. import sniffer
                sniffer.start_capture(engine.feed, iface=iface)
            else:
                from .. import simulator
                for event in simulator.generate(speed=speed):
                    engine.feed(event)
        except Exception as exc:
            worker_state["status"] = "error"
            worker_state["error"] = str(exc)
            logger.exception("Argus traffic worker stopped unexpectedly")
        else:
            worker_state["status"] = "stopped"

    threading.Thread(target=run_worker, name="argus-traffic-worker", daemon=True).start()

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.route("/")
    def index():
        return render_template("index.html", mode=mode)

    @app.route("/health")
    def health():
        status = worker_state["status"]
        return jsonify({"status": status, "mode": mode}), (503 if status == "error" else 200)

    @app.route("/api/alerts")
    def api_alerts():
        return jsonify(alert_manager.recent(100))

    @app.route("/api/stats")
    def api_stats():
        result = alert_manager.stats()
        result.update({"packets_processed": engine.packets_processed, "mode": mode})
        return jsonify(result)

    @app.route("/api/stream")
    def api_stream():
        def event_stream():
            client = queue.Queue(maxsize=_STREAM_QUEUE_SIZE)
            with subscribers_lock:
                subscribers.add(client)
            try:
                yield "retry: 3000\\n: connected\\n\\n"
                while True:
                    try:
                        yield f"data: {client.get(timeout=15)}\\n\\n"
                    except queue.Empty:
                        yield ": heartbeat\\n\\n"
            finally:
                with subscribers_lock:
                    subscribers.discard(client)
        return Response(event_stream(), mimetype="text/event-stream",
                        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
    return app
