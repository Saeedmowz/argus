from argus.dashboard import create_app

def test_dashboard_routes_and_security_headers(monkeypatch):
    import argus.simulator
    monkeypatch.setattr(argus.simulator,"generate",lambda speed=1.0: iter(()))
    client=create_app().test_client()
    response=client.get("/")
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert client.get("/health").status_code == 200
    assert client.get("/api/alerts").json == []
    stats=client.get("/api/stats").json
    assert stats["packets_processed"] == 0
    assert stats["mode"] == "demo"

def test_dashboard_rejects_invalid_settings():
    import pytest
    with pytest.raises(ValueError): create_app(mode="unknown")
    with pytest.raises(ValueError): create_app(speed=0)
