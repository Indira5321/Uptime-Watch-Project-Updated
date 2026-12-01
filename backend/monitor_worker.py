import logging
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor, wait

from .uptime_monitor import claim_due_monitors, initialize_monitor_database, run_check


def main():
    database_path = os.environ.get("DATABASE_PATH", "instance/tasks.sqlite")
    worker_count = int(os.environ.get("MONITOR_WORKERS", "4"))
    if not 1 <= worker_count <= 32:
        raise ValueError("MONITOR_WORKERS must be between 1 and 32.")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    initialize_monitor_database(database_path)
    logging.info("Monitor worker started with %s check workers.", worker_count)

    pending = {}
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        while True:
            completed, _ = wait(pending, timeout=0)
            for future in completed:
                monitor_id = pending.pop(future)
                try:
                    result = future.result()
                except sqlite3.Error:
                    logging.exception(
                        "Could not save check for monitor %s; it will be retried at its next interval.",
                        monitor_id,
                    )
                    continue
                if result is not None:
                    if not result["is_up"]:
                        logging.warning(
                            "Monitor %s is down (HTTP %s): %s",
                            monitor_id,
                            result["status_code"] or "no response",
                            result["error"] or "HTTP response was unsuccessful.",
                        )
                        continue
                    logging.info(
                        "Monitor %s checked: %s (%s ms)",
                        monitor_id,
                        "up" if result["is_up"] else "down",
                        result["response_time_ms"],
                    )

            capacity = worker_count - len(pending)
            if capacity:
                for monitor_id in claim_due_monitors(database_path, capacity):
                    pending[executor.submit(run_check, database_path, monitor_id)] = monitor_id
            time.sleep(1)


if __name__ == "__main__":
    main()
