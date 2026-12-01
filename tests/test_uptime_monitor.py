import re
import sqlite3

import pytest

from backend import uptime_monitor
from backend.app import create_app


@pytest.fixture()
def client(tmp_path):
    app = create_app(
        {
            "TESTING": True,
            "DATABASE_PATH": str(tmp_path / "test.sqlite"),
            "APP_SECRET_KEY": "test-app-secret-key",
            "APP_USERNAME": "operator",
            "APP_PASSWORD": "test-password",
        }
    )
    test_client = app.test_client()
    with test_client.session_transaction() as user_session:
        user_session["username"] = "operator"
        user_session["user_id"] = 1
        user_session["csrf_token"] = "test-csrf-token"
    return test_client


def create_monitor(client, url="https://example.com"):
    return client.post(
        "/api/monitors",
        json={"name": "Example", "url": url, "interval_seconds": 30},
        headers={"X-CSRF-Token": "test-csrf-token"},
    )


def test_monitor_api_validates_and_persists_monitors(client):
    assert create_monitor(client).status_code == 201
    assert create_monitor(client).status_code == 409
    assert create_monitor(client, "http://127.0.0.1").status_code == 400
    assert client.post(
        "/api/monitors",
        json={"name": "Example", "url": "https://example.org", "interval_seconds": True},
        headers={"X-CSRF-Token": "test-csrf-token"},
    ).status_code == 400

    monitors = client.get("/api/monitors").json
    assert len(monitors) == 1
    assert monitors[0]["status"] == "unknown"
    assert monitors[0]["interval_seconds"] == 30


def test_monitor_creation_is_rate_limited_per_account(client):
    headers = {"X-CSRF-Token": "test-csrf-token"}
    for index in range(20):
        response = client.post(
            "/api/monitors",
            json={
                "name": f"Site {index}",
                "url": f"https://example.com/site-{index}",
                "interval_seconds": 30,
            },
            headers=headers,
        )
        assert response.status_code == 201

    limited = client.post(
        "/api/monitors",
        json={"name": "Too many", "url": "https://example.com/overflow"},
        headers=headers,
    )
    assert limited.status_code == 429
    assert "limit reached" in limited.json["error"]


def test_workspace_pages_keep_features_separate(client):
    home = client.get("/")
    assert home.status_code == 302
    assert home.headers["Location"].endswith("/monitors")

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert b"Dashboard" in dashboard.data
    assert b'id="monitor-rows"' not in dashboard.data
    assert b'id="incident-list"' not in dashboard.data
    assert b"Public status page" in dashboard.data
    assert b"Log out" in dashboard.data

    monitors = client.get("/monitors")
    assert b"Your monitors" in monitors.data
    assert b"Response time" in monitors.data
    assert b'id="incident-list"' not in monitors.data

    incidents = client.get("/incidents")
    assert b"Incident history" in incidents.data
    assert b'id="monitor-rows"' not in incidents.data

    alerts = client.get("/alerts")
    assert b"Configure notifications" in alerts.data


def test_stale_session_is_cleared_after_account_disappears(client):
    with client.session_transaction() as user_session:
        user_session["user_id"] = 9999
        user_session["username"] = "deleted-user"

    response = client.get("/")
    assert response.status_code == 302
    assert response.headers["Location"].startswith("/login?")
    assert client.get("/api/monitors").status_code == 401


def test_checks_open_and_resolve_incidents(client, monkeypatch):
    monitor_id = create_monitor(client).json["id"]
    events = []
    outcomes = iter(
        [
            (False, None, 100.0, "Connection timed out."),
            (True, 200, 80.0, None),
        ]
    )
    monkeypatch.setattr(uptime_monitor, "check_url", lambda _url: next(outcomes))
    monkeypatch.setattr(
        uptime_monitor,
        "send_incident_webhooks",
        lambda _path, _monitor_id, event, _details: events.append(event),
    )
    database_path = client.application.config["DATABASE_PATH"]

    uptime_monitor.run_check(database_path, monitor_id)
    uptime_monitor.run_check(database_path, monitor_id)

    checks = client.get(f"/api/monitors/{monitor_id}/checks").json
    incidents = client.get(f"/api/monitors/{monitor_id}/incidents").json
    assert [check["status"] for check in checks] == ["up", "down"]
    assert incidents[0]["status"] == "resolved"
    assert incidents[0]["error"] == "Connection timed out."
    assert client.get("/api/monitors").json[0]["status"] == "up"
    assert events == ["monitor.down", "monitor.recovered"]


def test_incidents_can_be_acknowledged_and_manually_resolved(client, monkeypatch):
    monitor_id = create_monitor(client).json["id"]
    outcomes = iter(
        [
            (False, None, 100.0, "Connection timed out."),
            (False, None, 101.0, "Connection timed out."),
            (True, 200, 80.0, None),
            (False, None, 102.0, "Connection timed out."),
        ]
    )
    monkeypatch.setattr(uptime_monitor, "check_url", lambda _url: next(outcomes))
    monkeypatch.setattr(uptime_monitor, "send_incident_webhooks", lambda *_args: None)
    database_path = client.application.config["DATABASE_PATH"]
    uptime_monitor.run_check(database_path, monitor_id)

    incident = client.get("/api/incidents").json[0]
    headers = {"X-CSRF-Token": "test-csrf-token"}
    invalid = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"action": "close"},
        headers=headers,
    )
    assert invalid.status_code == 400

    acknowledged = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"action": "acknowledge"},
        headers=headers,
    )
    assert acknowledged.status_code == 200
    assert client.get("/api/incidents").json[0]["acknowledged_at"]

    resolved = client.patch(
        f"/api/incidents/{incident['id']}",
        json={"action": "resolve"},
        headers=headers,
    )
    assert resolved.status_code == 200
    assert client.get("/api/incidents").json[0]["resolution_source"] == "manual"

    uptime_monitor.run_check(database_path, monitor_id)
    assert len(client.get("/api/incidents").json) == 1
    uptime_monitor.run_check(database_path, monitor_id)
    uptime_monitor.run_check(database_path, monitor_id)
    incidents = client.get("/api/incidents").json
    assert len(incidents) == 2
    assert incidents[0]["status"] == "open"


def test_incident_columns_are_migrated_for_existing_databases(tmp_path):
    database_path = tmp_path / "legacy.sqlite"
    with sqlite3.connect(database_path) as database:
        database.execute(
            """CREATE TABLE incidents (
                id INTEGER PRIMARY KEY,
                monitor_id INTEGER NOT NULL,
                started_at TEXT NOT NULL,
                resolved_at TEXT,
                error TEXT
            )"""
        )

    uptime_monitor.initialize_monitor_database(str(database_path))

    with sqlite3.connect(database_path) as database:
        columns = {row[1] for row in database.execute("PRAGMA table_info(incidents)")}
    assert {"acknowledged_at", "resolution_source"} <= columns


def test_worker_claims_due_monitors_once(client):
    monitor_id = create_monitor(client).json["id"]
    database_path = client.application.config["DATABASE_PATH"]

    assert uptime_monitor.claim_due_monitors(database_path, 4) == [monitor_id]
    assert uptime_monitor.claim_due_monitors(database_path, 4) == []


def test_check_blocks_private_dns_results(monkeypatch):
    monkeypatch.setattr(
        uptime_monitor.socket,
        "getaddrinfo",
        lambda *_args, **_kwargs: [
            (2, 1, 6, "", ("127.0.0.1", 443))
        ],
    )

    is_up, status_code, _duration, error = uptime_monitor.check_url(
        "https://example.com"
    )

    assert not is_up
    assert status_code is None
    assert error == "Monitors must resolve only to public IP addresses."


def test_signup_hashes_password_and_logout_requires_signin(client):
    anonymous = client.application.test_client()
    signup_page = anonymous.get("/signup")
    token = re.search(rb'name="csrf_token" value="([^"]+)"', signup_page.data).group(1).decode()
    response = anonymous.post(
        "/signup",
        data={"username": "new-user", "password": "short", "csrf_token": token},
    )
    assert response.status_code == 200
    assert b"Password must contain 8" in response.data

    response = anonymous.post(
        "/signup",
        data={"username": "new-user", "password": "long-enough-password", "csrf_token": token},
    )
    assert response.status_code == 302
    with sqlite3.connect(client.application.config["DATABASE_PATH"]) as database:
        password_hash, public_token = database.execute(
            "SELECT password_hash, public_token FROM users WHERE username = 'new-user'"
        ).fetchone()
    assert password_hash != "long-enough-password"
    assert public_token
    with anonymous.session_transaction() as user_session:
        csrf = user_session["csrf_token"]
    assert anonymous.post("/logout", data={"csrf_token": csrf}).status_code == 302
    assert anonymous.get("/api/monitors").status_code == 401
    signup_page = anonymous.get("/signup")
    token = re.search(rb'name="csrf_token" value="([^"]+)"', signup_page.data).group(1).decode()
    duplicate = anonymous.post(
        "/signup",
        data={"username": "new-user", "password": "long-enough-password", "csrf_token": token},
    )
    assert duplicate.status_code == 200
    assert b"already taken" in duplicate.data


def test_users_cannot_read_each_others_monitors(client):
    monitor_id = create_monitor(client).json["id"]
    anonymous = client.application.test_client()
    signup_page = anonymous.get("/signup")
    token = re.search(rb'name="csrf_token" value="([^"]+)"', signup_page.data).group(1).decode()
    response = anonymous.post(
        "/signup",
        data={"username": "other-user", "password": "long-enough-password", "csrf_token": token},
    )
    assert response.status_code == 302
    assert anonymous.get("/api/monitors").json == []
    assert anonymous.get(f"/api/monitors/{monitor_id}/checks").status_code == 404


def test_tasks_are_private_to_each_account(client):
    created = client.post(
        "/api/tasks",
        json={"title": "Private task"},
        headers={"X-CSRF-Token": "test-csrf-token"},
    )
    anonymous = client.application.test_client()
    signup_page = anonymous.get("/signup")
    token = re.search(rb'name="csrf_token" value="([^"]+)"', signup_page.data).group(1).decode()
    assert anonymous.post(
        "/signup",
        data={"username": "task-user", "password": "long-enough-password", "csrf_token": token},
    ).status_code == 302
    assert anonymous.get("/api/tasks").json == []
    with anonymous.session_transaction() as user_session:
        csrf = user_session["csrf_token"]
    assert anonymous.patch(
        f"/api/tasks/{created.json['id']}",
        json={"completed": True},
        headers={"X-CSRF-Token": csrf},
    ).status_code == 404


def test_webhook_settings_and_public_status_page(client):
    monitor_id = create_monitor(client).json["id"]
    headers = {"X-CSRF-Token": "test-csrf-token"}
    assert client.get(f"/api/monitors/{monitor_id}/alerts").json["configured"] is False
    invalid = client.post(
        f"/api/monitors/{monitor_id}/alerts",
        json={"webhook_url": "http://127.0.0.1"},
        headers=headers,
    )
    assert invalid.status_code == 400
    saved = client.post(
        f"/api/monitors/{monitor_id}/alerts",
        json={"webhook_url": "https://hooks.example.com/notify"},
        headers=headers,
    )
    assert saved.status_code == 201
    assert client.get(f"/api/monitors/{monitor_id}/alerts").json["configured"] is True
    assert client.delete(
        f"/api/monitors/{monitor_id}/alerts", headers=headers
    ).json["deleted"]

    with sqlite3.connect(client.application.config["DATABASE_PATH"]) as database:
        token = database.execute(
            "SELECT public_token FROM users WHERE id = 1"
        ).fetchone()[0]
    status_page = client.application.test_client().get(f"/status/{token}")
    assert status_page.status_code == 200
    assert b"Example" in status_page.data
