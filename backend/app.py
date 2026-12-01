import os
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, abort, flash, g, jsonify, redirect, render_template, request, session, url_for
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from werkzeug.security import check_password_hash, generate_password_hash

from .uptime_monitor import initialize_monitor_database, validate_monitor_url

load_dotenv()

REQUEST_COUNT = Counter(
    "app_http_requests_total",
    "Total HTTP requests",
    ["method", "endpoint", "status"],
)
REQUEST_LATENCY = Histogram(
    "app_http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["method", "endpoint"],
)
TASK_ACTIONS = Counter("app_task_actions_total", "Task actions", ["action"])
APP_STARTED_AT = datetime.now(timezone.utc).isoformat()
RECENT_REQUESTS = deque(maxlen=2000)
REQUESTS_LOCK = threading.Lock()
MONITOR_CREATE_LIMIT_PER_HOUR = 20


def create_app(test_config=None):
    app = Flask(
        __name__,
        template_folder="../frontend/templates",
        static_folder="../frontend/static",
    )
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("APP_SECRET_KEY") or secrets.token_urlsafe(32),
        APP_SECRET_KEY=os.environ.get("APP_SECRET_KEY", ""),
        APP_USERNAME=os.environ.get("APP_USERNAME", ""),
        APP_PASSWORD=os.environ.get("APP_PASSWORD", ""),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_REFRESH_EACH_REQUEST=False,
        DATABASE_PATH=os.environ.get(
            "DATABASE_PATH", str(Path(app.instance_path) / "tasks.sqlite")
        ),
        DEPLOY_SHA=os.environ.get("DEPLOY_SHA", "local"),
        DEPLOYED_AT=os.environ.get("DEPLOYED_AT", "local"),
    )
    if test_config:
        app.config.update(test_config)

    Path(app.config["DATABASE_PATH"]).parent.mkdir(parents=True, exist_ok=True)
    initialize_monitor_database(app.config["DATABASE_PATH"])

    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE_PATH"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_error=None):
        database = g.pop("db", None)
        if database is not None:
            database.close()

    with app.app_context():
        database = get_db()
        database.execute(
            """CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )"""
        )
        task_columns = {row[1] for row in database.execute("PRAGMA table_info(tasks)")}
        if "user_id" not in task_columns:
            try:
                database.execute(
                    "ALTER TABLE tasks ADD COLUMN user_id INTEGER REFERENCES users(id)"
                )
            except sqlite3.OperationalError as error:
                if "duplicate column name" not in str(error).lower():
                    raise
        database.commit()
        if app.config["APP_USERNAME"] and app.config["APP_PASSWORD"]:
            database.execute(
                """INSERT OR IGNORE INTO users
                   (username, password_hash, public_token, created_at)
                   VALUES (?, ?, ?, ?)""",
                (
                    app.config["APP_USERNAME"].strip().lower(),
                    generate_password_hash(app.config["APP_PASSWORD"]),
                    secrets.token_urlsafe(24),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            database.commit()
        seeded_user = database.execute(
            "SELECT id FROM users WHERE username = ?",
            (app.config["APP_USERNAME"].strip().lower(),),
        ).fetchone() if app.config["APP_USERNAME"] else None
        if seeded_user:
            database.execute(
                "UPDATE tasks SET user_id = ? WHERE user_id IS NULL",
                (seeded_user["id"],),
            )
            database.execute(
                "UPDATE monitors SET user_id = ? WHERE user_id IS NULL",
                (seeded_user["id"],),
            )
            database.commit()

    @app.before_request
    def start_timer():
        request.environ["request_started_at"] = time.perf_counter()

    def validate_csrf():
        expected = session.get("csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            if request.path.startswith("/api/"):
                return jsonify(error="Invalid or missing CSRF token."), 400
            abort(400, description="Invalid or missing security token.")
        return None

    @app.before_request
    def require_authentication():
        if session.get("user_id") and get_db().execute(
            "SELECT 1 FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone() is None:
            session.clear()

        public_endpoints = {
            "static",
            "login",
            "signup",
            "health",
            "metrics",
            "public_status",
        }
        if request.endpoint in public_endpoints:
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                return validate_csrf()
            return None

        if not session.get("username") or not session.get("user_id"):
            if request.path.startswith("/api/"):
                return jsonify(error="Authentication required."), 401
            return redirect(url_for("login", next=request.full_path))

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            return validate_csrf()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("username") and session.get("user_id"):
            return redirect(url_for("monitors_page"))

        csrf_token = session.setdefault("csrf_token", secrets.token_urlsafe(32))
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            user = get_db().execute(
                "SELECT id, username, password_hash FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            if user and check_password_hash(user["password_hash"], password):
                next_path = request.args.get("next", "")
                parsed_next = urlsplit(next_path)
                session.clear()
                session.permanent = True
                session["username"] = user["username"]
                session["user_id"] = user["id"]
                session["csrf_token"] = secrets.token_urlsafe(32)
                if next_path.startswith("/") and not next_path.startswith("//") and not parsed_next.netloc:
                    return redirect(next_path)
                return redirect(url_for("monitors_page"))
            flash("Username or password is incorrect.")

        return render_template("login.html", csrf_token=csrf_token)

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if session.get("username") and session.get("user_id"):
            return redirect(url_for("monitors_page"))

        csrf_token = session.setdefault("csrf_token", secrets.token_urlsafe(32))
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            password = request.form.get("password", "")
            if not re.fullmatch(r"[a-z0-9_.-]{3,32}", username):
                flash("Username must be 3–32 letters, numbers, dots, dashes, or underscores.")
            elif len(password) < 8 or len(password) > 128:
                flash("Password must contain 8–128 characters.")
            else:
                try:
                    cursor = get_db().execute(
                        """INSERT INTO users
                           (username, password_hash, public_token, created_at)
                           VALUES (?, ?, ?, ?)""",
                        (
                            username,
                            generate_password_hash(password),
                            secrets.token_urlsafe(24),
                            datetime.now(timezone.utc).isoformat(),
                        ),
                    )
                    if cursor.lastrowid and get_db().execute(
                        "SELECT COUNT(*) FROM users"
                    ).fetchone()[0] == 1:
                        get_db().execute(
                            "UPDATE tasks SET user_id = ? WHERE user_id IS NULL",
                            (cursor.lastrowid,),
                        )
                        get_db().execute(
                            "UPDATE monitors SET user_id = ? WHERE user_id IS NULL",
                            (cursor.lastrowid,),
                        )
                    get_db().commit()
                except sqlite3.IntegrityError:
                    flash("That username is already taken.")
                else:
                    session.clear()
                    session.permanent = True
                    session["username"] = username
                    session["user_id"] = cursor.lastrowid
                    session["csrf_token"] = secrets.token_urlsafe(32)
                    return redirect(url_for("monitors_page"))

        return render_template("signup.html", csrf_token=csrf_token)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.after_request
    def record_request(response):
        endpoint = request.endpoint or "unknown"
        REQUEST_COUNT.labels(request.method, endpoint, str(response.status_code)).inc()
        started_at = request.environ.get("request_started_at")
        if started_at is not None:
            duration = time.perf_counter() - started_at
            REQUEST_LATENCY.labels(request.method, endpoint).observe(duration)
            with REQUESTS_LOCK:
                RECENT_REQUESTS.append((time.time(), duration, response.status_code))
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.endpoint not in {"static", "metrics", "health"}:
            response.headers["Cache-Control"] = "no-store"
        return response

    def render_workspace(page, page_title, template):
        csrf_token = session.setdefault("csrf_token", secrets.token_urlsafe(32))
        return render_template(
            template,
            csrf_token=csrf_token,
            current_user=session["username"],
            public_status_url=url_for(
                "public_status",
                token=get_db()
                .execute(
                    "SELECT public_token FROM users WHERE id = ?",
                    (session["user_id"],),
                )
                .fetchone()["public_token"],
            ),
            active_page=page,
            page_title=page_title,
        )

    @app.get("/")
    def home():
        return redirect(url_for("monitors_page"))

    @app.get("/dashboard")
    def dashboard_page():
        return render_workspace("dashboard", "Overview", "dashboard.html")

    @app.get("/monitors")
    def monitors_page():
        return render_workspace("monitors", "Monitors", "monitors.html")

    @app.get("/incidents")
    def incidents_page():
        return render_workspace("incidents", "Incidents", "incidents.html")

    @app.get("/alerts")
    def alerts_page():
        return render_workspace("alerts", "Alert settings", "alerts.html")

    @app.get("/status/<token>")
    def public_status(token):
        user = get_db().execute(
            "SELECT id, username FROM users WHERE public_token = ?", (token,)
        ).fetchone()
        if user is None:
            abort(404)
        monitors = get_db().execute(
            """SELECT name, url, last_checked_at, last_is_up, last_response_time_ms
               FROM monitors WHERE user_id = ? AND enabled = 1 ORDER BY name""",
            (user["id"],),
        ).fetchall()
        if not monitors:
            overall_status = "No monitors yet"
        elif any(row["last_is_up"] == 0 for row in monitors):
            overall_status = "Some issues"
        elif any(row["last_is_up"] is None for row in monitors):
            overall_status = "Waiting for first check"
        else:
            overall_status = "Operational"
        return render_template(
            "status_page.html",
            owner=user["username"],
            monitors=monitors,
            overall_status=overall_status,
        )

    @app.get("/api/health")
    def health():
        return jsonify(status="healthy", timestamp=datetime.now(timezone.utc).isoformat())

    @app.get("/api/overview")
    def overview():
        row = get_db().execute(
            """SELECT COUNT(*) AS total, SUM(completed) AS completed
               FROM tasks WHERE user_id = ?""",
            (session["user_id"],),
        ).fetchone()
        total = row["total"]
        completed = row["completed"] or 0
        cutoff = time.time() - 60
        with REQUESTS_LOCK:
            recent = [sample for sample in RECENT_REQUESTS if sample[0] >= cutoff]
        durations = sorted(sample[1] for sample in recent)
        p95_index = max(0, int(len(durations) * 0.95) - 1)
        error_count = sum(sample[2] >= 500 for sample in recent)
        return jsonify(
            tasks_total=total,
            tasks_completed=completed,
            tasks_open=total - completed,
            requests_per_minute=len(recent),
            p95_latency_ms=round(durations[p95_index] * 1000) if durations else 0,
            error_rate=round(error_count / len(recent) * 100, 2) if recent else 0,
            error_count=error_count,
            deploy_sha=app.config["DEPLOY_SHA"],
            deployed_at=app.config["DEPLOYED_AT"],
            started_at=APP_STARTED_AT,
        )

    @app.get("/api/tasks")
    def list_tasks():
        rows = get_db().execute(
            """SELECT id, title, completed, created_at FROM tasks
               WHERE user_id = ? ORDER BY id DESC""",
            (session["user_id"],),
        ).fetchall()
        return jsonify(
            [
                {
                    "id": row["id"],
                    "title": row["title"],
                    "completed": bool(row["completed"]),
                    "created_at": row["created_at"],
                }
                for row in rows
            ]
        )

    @app.post("/api/tasks")
    def create_task():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Expected a JSON object."), 400
        title = payload.get("title", "")
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 160:
            return jsonify(error="Title must contain 1 to 160 characters."), 400
        created_at = datetime.now(timezone.utc).isoformat()
        database = get_db()
        cursor = database.execute(
            "INSERT INTO tasks (user_id, title, created_at) VALUES (?, ?, ?)",
            (session["user_id"], title.strip(), created_at),
        )
        database.commit()
        TASK_ACTIONS.labels("created").inc()
        task = database.execute(
            "SELECT id, title, completed, created_at FROM tasks WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
        return jsonify(
            id=task["id"],
            title=task["title"],
            completed=bool(task["completed"]),
            created_at=task["created_at"],
        ), 201

    @app.patch("/api/tasks/<int:task_id>")
    def update_task(task_id):
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Expected a JSON object."), 400
        completed = payload.get("completed")
        if not isinstance(completed, bool):
            return jsonify(error="A boolean completed value is required."), 400
        database = get_db()
        cursor = database.execute(
            "UPDATE tasks SET completed = ? WHERE id = ? AND user_id = ?",
            (int(completed), task_id, session["user_id"]),
        )
        database.commit()
        if cursor.rowcount == 0:
            return jsonify(error="Task not found."), 404
        TASK_ACTIONS.labels("updated").inc()
        return jsonify(id=task_id, completed=completed)

    @app.delete("/api/tasks/<int:task_id>")
    def delete_task(task_id):
        database = get_db()
        cursor = database.execute(
            "DELETE FROM tasks WHERE id = ? AND user_id = ?",
            (task_id, session["user_id"]),
        )
        database.commit()
        if cursor.rowcount == 0:
            return jsonify(error="Task not found."), 404
        TASK_ACTIONS.labels("deleted").inc()
        return jsonify(deleted=True)

    @app.get("/api/monitors")
    def list_monitors():
        rows = get_db().execute(
            """SELECT id, name, url, interval_seconds, enabled, created_at,
                      last_checked_at, last_is_up, last_response_time_ms
               FROM monitors WHERE user_id = ? ORDER BY id DESC""",
            (session["user_id"],),
        ).fetchall()
        return jsonify(
            [
                {
                    "id": row["id"],
                    "name": row["name"],
                    "url": row["url"],
                    "interval_seconds": row["interval_seconds"],
                    "enabled": bool(row["enabled"]),
                    "created_at": row["created_at"],
                    "last_checked_at": row["last_checked_at"],
                    "status": (
                        "unknown"
                        if row["last_is_up"] is None
                        else "up" if row["last_is_up"] else "down"
                    ),
                    "response_time_ms": row["last_response_time_ms"],
                }
                for row in rows
            ]
        )

    @app.post("/api/monitors")
    def create_monitor():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Expected a JSON object."), 400

        name = payload.get("name")
        url = payload.get("url")
        interval_seconds = payload.get("interval_seconds", 60)
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
            return jsonify(error="Name must contain 1 to 80 characters."), 400
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, int):
            return jsonify(error="Check interval must be a whole number."), 400
        if not 30 <= interval_seconds <= 3600:
            return jsonify(error="Check interval must be between 30 and 3600 seconds."), 400
        try:
            url = validate_monitor_url(url)
        except ValueError as error:
            return jsonify(error=str(error)), 400

        database = get_db()
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
        recent_creations = database.execute(
            """SELECT COUNT(*) FROM monitors
               WHERE user_id = ? AND created_at >= ?""",
            (session["user_id"], cutoff),
        ).fetchone()[0]
        if recent_creations >= MONITOR_CREATE_LIMIT_PER_HOUR:
            return jsonify(
                error="Monitor creation limit reached. Try again in an hour."
            ), 429

        created_at = datetime.now(timezone.utc).isoformat()
        cursor = database.execute(
            """INSERT INTO monitors
               (user_id, name, url, interval_seconds, created_at, next_check_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(url) DO NOTHING""",
            (
                session["user_id"],
                name.strip(),
                url,
                interval_seconds,
                created_at,
                time.time(),
            ),
        )
        if cursor.rowcount == 0:
            return jsonify(error="A monitor with this URL already exists."), 409
        database.commit()
        return jsonify(
            id=cursor.lastrowid,
            name=name.strip(),
            url=url,
            interval_seconds=interval_seconds,
            enabled=True,
            status="unknown",
        ), 201

    @app.get("/api/monitors/<int:monitor_id>/checks")
    def list_monitor_checks(monitor_id):
        limit = request.args.get("limit", default=50, type=int)
        if limit is None or not 1 <= limit <= 200:
            return jsonify(error="Limit must be between 1 and 200."), 400
        database = get_db()
        if database.execute(
            "SELECT 1 FROM monitors WHERE id = ? AND user_id = ?",
            (monitor_id, session["user_id"]),
        ).fetchone() is None:
            return jsonify(error="Monitor not found."), 404
        rows = database.execute(
            """SELECT id, checked_at, is_up, status_code, response_time_ms, error
               FROM checks WHERE monitor_id = ?
               ORDER BY checked_at DESC LIMIT ?""",
            (monitor_id, limit),
        ).fetchall()
        return jsonify(
            [
                {
                    "id": row["id"],
                    "checked_at": row["checked_at"],
                    "status": "up" if row["is_up"] else "down",
                    "status_code": row["status_code"],
                    "response_time_ms": row["response_time_ms"],
                    "error": row["error"],
                }
                for row in rows
            ]
        )

    @app.get("/api/monitors/<int:monitor_id>/incidents")
    def list_monitor_incidents(monitor_id):
        database = get_db()
        if database.execute(
            "SELECT 1 FROM monitors WHERE id = ? AND user_id = ?",
            (monitor_id, session["user_id"]),
        ).fetchone() is None:
            return jsonify(error="Monitor not found."), 404
        rows = database.execute(
            """SELECT id, started_at, resolved_at, acknowledged_at,
                      resolution_source, error FROM incidents
               WHERE monitor_id = ? ORDER BY started_at DESC LIMIT 100""",
            (monitor_id,),
        ).fetchall()
        return jsonify(
            [
                {
                    "id": row["id"],
                    "started_at": row["started_at"],
                    "resolved_at": row["resolved_at"],
                    "acknowledged_at": row["acknowledged_at"],
                    "resolution_source": row["resolution_source"],
                    "error": row["error"],
                    "status": "resolved" if row["resolved_at"] else "open",
                }
                for row in rows
            ]
        )

    @app.get("/api/incidents")
    def list_incidents():
        rows = get_db().execute(
            """SELECT incidents.id, incidents.started_at, incidents.resolved_at,
                      incidents.acknowledged_at, incidents.resolution_source,
                      incidents.error, monitors.id AS monitor_id, monitors.name AS monitor_name
               FROM incidents
               JOIN monitors ON monitors.id = incidents.monitor_id
               WHERE monitors.user_id = ?
               ORDER BY incidents.started_at DESC LIMIT 200""",
            (session["user_id"],),
        ).fetchall()
        return jsonify(
            [
                {
                    "id": row["id"],
                    "monitor_id": row["monitor_id"],
                    "monitor_name": row["monitor_name"],
                    "started_at": row["started_at"],
                    "resolved_at": row["resolved_at"],
                    "acknowledged_at": row["acknowledged_at"],
                    "resolution_source": row["resolution_source"],
                    "error": row["error"],
                    "status": "resolved" if row["resolved_at"] else "open",
                }
                for row in rows
            ]
        )

    @app.patch("/api/incidents/<int:incident_id>")
    def update_incident(incident_id):
        payload = request.get_json(silent=True)
        action = payload.get("action") if isinstance(payload, dict) else None
        if not isinstance(action, str) or action not in {
            "acknowledge",
            "resolve",
        }:
            return jsonify(error="Action must be acknowledge or resolve."), 400

        database = get_db()
        incident = database.execute(
            """SELECT incidents.id, incidents.resolved_at
               FROM incidents
               JOIN monitors ON monitors.id = incidents.monitor_id
               WHERE incidents.id = ? AND monitors.user_id = ?""",
            (incident_id, session["user_id"]),
        ).fetchone()
        if incident is None:
            return jsonify(error="Incident not found."), 404
        if incident["resolved_at"] is not None:
            return jsonify(error="This incident is already resolved."), 409

        timestamp = datetime.now(timezone.utc).isoformat()
        if action == "acknowledge":
            database.execute(
                """UPDATE incidents SET acknowledged_at = COALESCE(acknowledged_at, ?)
                   WHERE id = ? AND resolved_at IS NULL""",
                (timestamp, incident_id),
            )
            acknowledged_at = database.execute(
                "SELECT acknowledged_at FROM incidents WHERE id = ?",
                (incident_id,),
            ).fetchone()["acknowledged_at"]
            resolved_at = None
        else:
            updated = database.execute(
                """UPDATE incidents
                   SET resolved_at = ?, resolution_source = 'manual'
                   WHERE id = ? AND resolved_at IS NULL""",
                (timestamp, incident_id),
            )
            if updated.rowcount == 0:
                database.rollback()
                return jsonify(error="This incident is already resolved."), 409
            acknowledged_at = None
            resolved_at = timestamp
        database.commit()
        return jsonify(
            id=incident_id,
            action=action,
            acknowledged_at=acknowledged_at,
            resolved_at=resolved_at,
        )

    @app.delete("/api/monitors/<int:monitor_id>")
    def delete_monitor(monitor_id):
        database = get_db()
        cursor = database.execute(
            "DELETE FROM monitors WHERE id = ? AND user_id = ?",
            (monitor_id, session["user_id"]),
        )
        database.commit()
        if cursor.rowcount == 0:
            return jsonify(error="Monitor not found."), 404
        return jsonify(deleted=True)

    @app.route("/api/monitors/<int:monitor_id>/alerts", methods=["GET", "POST", "DELETE"])
    def monitor_alerts(monitor_id):
        database = get_db()
        monitor = database.execute(
            "SELECT id FROM monitors WHERE id = ? AND user_id = ?",
            (monitor_id, session["user_id"]),
        ).fetchone()
        if monitor is None:
            return jsonify(error="Monitor not found."), 404

        if request.method == "GET":
            alert = database.execute(
                "SELECT webhook_url, created_at FROM alerts WHERE monitor_id = ?",
                (monitor_id,),
            ).fetchone()
            return jsonify(
                {
                    "configured": alert is not None,
                    "webhook_url": alert["webhook_url"] if alert else None,
                    "created_at": alert["created_at"] if alert else None,
                }
            )
        if request.method == "DELETE":
            database.execute("DELETE FROM alerts WHERE monitor_id = ?", (monitor_id,))
            database.commit()
            return jsonify(deleted=True)

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Expected a JSON object."), 400
        try:
            webhook_url = validate_monitor_url(payload.get("webhook_url"))
        except ValueError as error:
            return jsonify(error=str(error)), 400
        created_at = datetime.now(timezone.utc).isoformat()
        database.execute(
            """INSERT INTO alerts (monitor_id, webhook_url, created_at)
               VALUES (?, ?, ?)
               ON CONFLICT(monitor_id) DO UPDATE SET
                   webhook_url = excluded.webhook_url,
                   created_at = excluded.created_at""",
            (monitor_id, webhook_url, created_at),
        )
        database.commit()
        return jsonify(configured=True), 201

    @app.get("/metrics")
    def metrics():
        return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
