import ipaddress
import json
import logging
import socket
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


CHECK_TIMEOUT_SECONDS = 10


class NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def initialize_monitor_database(database_path):
    Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(database_path, timeout=5) as database:
        database.execute("PRAGMA foreign_keys = ON")
        database.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                public_token TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS monitors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                url TEXT NOT NULL UNIQUE,
                interval_seconds INTEGER NOT NULL CHECK(interval_seconds BETWEEN 30 AND 3600),
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                next_check_at REAL NOT NULL,
                last_checked_at TEXT,
                last_is_up INTEGER,
                last_response_time_ms REAL
            );
            CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
                checked_at TEXT NOT NULL,
                is_up INTEGER NOT NULL,
                status_code INTEGER,
                response_time_ms REAL NOT NULL,
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS checks_monitor_checked_at
                ON checks(monitor_id, checked_at DESC);
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
                started_at TEXT NOT NULL,
                resolved_at TEXT,
                acknowledged_at TEXT,
                resolution_source TEXT,
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS incidents_monitor_open
                ON incidents(monitor_id, resolved_at);
            CREATE TABLE IF NOT EXISTS alerts (
                monitor_id INTEGER PRIMARY KEY REFERENCES monitors(id) ON DELETE CASCADE,
                webhook_url TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        columns = {
            row[1] for row in database.execute("PRAGMA table_info(monitors)")
        }
        if "user_id" not in columns:
            try:
                database.execute(
                    "ALTER TABLE monitors ADD COLUMN user_id INTEGER REFERENCES users(id)"
                )
            except sqlite3.OperationalError as error:
                if "duplicate column name" not in str(error).lower():
                    raise
        incident_columns = {
            row[1] for row in database.execute("PRAGMA table_info(incidents)")
        }
        if "acknowledged_at" not in incident_columns:
            database.execute("ALTER TABLE incidents ADD COLUMN acknowledged_at TEXT")
        if "resolution_source" not in incident_columns:
            database.execute("ALTER TABLE incidents ADD COLUMN resolution_source TEXT")


def validate_monitor_url(url):
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("URL must be a string no longer than 2048 characters.")

    try:
        parsed = urlsplit(url.strip())
        port = parsed.port
    except ValueError as error:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from error

    scheme = parsed.scheme.lower()
    expected_port = 443 if scheme == "https" else 80
    try:
        host_is_private = not ipaddress.ip_address(parsed.hostname).is_global
    except ValueError:
        host_is_private = False
    if (
        scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or (port is not None and port != expected_port)
        or host_is_private
        or parsed.hostname.lower() == "localhost"
        or parsed.hostname.lower().endswith(".localhost")
    ):
        raise ValueError("Only public HTTP or HTTPS URLs on standard ports are allowed.")

    return url.strip()


def _ensure_public_destination(url):
    parsed = urlsplit(url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

    try:
        addresses = {entry[4][0] for entry in socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM
        )}
    except OSError as error:
        raise ValueError("The monitor hostname could not be resolved.") from error

    if not addresses or any(
        not ipaddress.ip_address(address).is_global for address in addresses
    ):
        raise ValueError("Monitors must resolve only to public IP addresses.")


def check_url(url):
    started = time.perf_counter()
    try:
        url = validate_monitor_url(url)
        _ensure_public_destination(url)
        request = Request(url, headers={"User-Agent": "UptimeMonitor/1.0"})
        opener = build_opener(NoRedirectHandler())
        try:
            response = opener.open(request, timeout=CHECK_TIMEOUT_SECONDS)
        except HTTPError as error:
            status_code = error.code
        else:
            status_code = response.status
            response.close()

        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return 200 <= status_code < 400, status_code, elapsed_ms, None
    except (OSError, URLError, TimeoutError, ValueError) as error:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
        return False, None, elapsed_ms, str(error)[:500]


def send_incident_webhooks(database_path, monitor_id, event, details):
    with sqlite3.connect(database_path, timeout=5) as database:
        alerts = database.execute(
            "SELECT webhook_url FROM alerts WHERE monitor_id = ?", (monitor_id,)
        ).fetchall()

    payload = json.dumps(
        {
            "event": event,
            "monitor_id": monitor_id,
            "status": "down" if event == "monitor.down" else "up",
            "details": details,
        }
    ).encode("utf-8")
    for (webhook_url,) in alerts:
        try:
            webhook_url = validate_monitor_url(webhook_url)
            _ensure_public_destination(webhook_url)
            webhook_request = Request(
                webhook_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            response = build_opener(NoRedirectHandler()).open(
                webhook_request, timeout=CHECK_TIMEOUT_SECONDS
            )
            response.close()
        except (OSError, URLError, TimeoutError, ValueError) as error:
            logging.warning(
                "Webhook delivery failed for monitor %s (%s).",
                monitor_id,
                type(error).__name__,
            )


def run_check(database_path, monitor_id):
    with sqlite3.connect(database_path, timeout=5) as database:
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA foreign_keys = ON")
        monitor = database.execute(
            "SELECT id, url, last_is_up FROM monitors WHERE id = ? AND enabled = 1",
            (monitor_id,),
        ).fetchone()
    if monitor is None:
        return None

    is_up, status_code, response_time_ms, error = check_url(monitor["url"])
    checked_at = datetime.now(timezone.utc).isoformat()
    incident_event = None

    with sqlite3.connect(database_path, timeout=5) as database:
        database.execute("PRAGMA foreign_keys = ON")
        database.execute(
            """INSERT INTO checks
               (monitor_id, checked_at, is_up, status_code, response_time_ms, error)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (monitor_id, checked_at, int(is_up), status_code, response_time_ms, error),
        )
        database.execute(
            """UPDATE monitors
               SET last_checked_at = ?, last_is_up = ?, last_response_time_ms = ?
               WHERE id = ?""",
            (checked_at, int(is_up), response_time_ms, monitor_id),
        )
        if is_up:
            resolved = database.execute(
                """UPDATE incidents
                   SET resolved_at = ?, resolution_source = 'recovered'
                   WHERE monitor_id = ? AND resolved_at IS NULL""",
                (checked_at, monitor_id),
            )
            if resolved.rowcount:
                incident_event = "monitor.recovered"
        else:
            incident = database.execute(
                "SELECT id FROM incidents WHERE monitor_id = ? AND resolved_at IS NULL",
                (monitor_id,),
            ).fetchone()
            manual_resolution = database.execute(
                """SELECT id FROM incidents
                   WHERE monitor_id = ? AND resolution_source = 'manual'
                   ORDER BY started_at DESC LIMIT 1""",
                (monitor_id,),
            ).fetchone()
            if incident is None and (
                monitor["last_is_up"] != 0 or manual_resolution is None
            ):
                database.execute(
                    """INSERT INTO incidents (monitor_id, started_at, error)
                       VALUES (?, ?, ?)""",
                    (monitor_id, checked_at, error or f"HTTP status {status_code}"),
                )
                incident_event = "monitor.down"
    if incident_event:
        send_incident_webhooks(
            database_path,
            monitor_id,
            incident_event,
            {
                "checked_at": checked_at,
                "status_code": status_code,
                "response_time_ms": response_time_ms,
                "error": error,
            },
        )
    return {
        "monitor_id": monitor_id,
        "checked_at": checked_at,
        "is_up": is_up,
        "status_code": status_code,
        "response_time_ms": response_time_ms,
        "error": error,
    }


def claim_due_monitors(database_path, limit):
    now = time.time()
    with sqlite3.connect(database_path, timeout=5) as database:
        database.row_factory = sqlite3.Row
        due = database.execute(
            """SELECT id, interval_seconds FROM monitors
               WHERE enabled = 1 AND next_check_at <= ?
               ORDER BY next_check_at LIMIT ?""",
            (now, limit),
        ).fetchall()
        claimed = []
        for monitor in due:
            updated = database.execute(
                """UPDATE monitors SET next_check_at = ?
                   WHERE id = ? AND next_check_at <= ?""",
                (now + monitor["interval_seconds"], monitor["id"], now),
            )
            if updated.rowcount:
                claimed.append(monitor["id"])
        return claimed
