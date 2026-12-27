"""Run one scan at a time for the Worker, which is the only caller that can reach this port."""

from __future__ import annotations

import json
import os
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import scan

job: dict[str, Any] = {"state": "idle"}
guard = threading.Lock()


def work(repo: str, salt: str) -> None:
    global job
    try:
        outcome = {"state": "done", "repo": repo, "report": scan.scan_repo(repo, salt)}
    except Exception as error:  # reported to the Worker, which shows it on the page
        outcome = {"state": "failed", "repo": repo, "error": str(error) if isinstance(error, RuntimeError) else type(error).__name__}
    with guard:
        job = outcome


class Handler(BaseHTTPRequestHandler):
    def reply(self, status: int, value: dict[str, Any]) -> None:
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        with guard:
            current = job
        self.reply(200, current)

    def do_POST(self) -> None:
        global job
        order = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        repo = order["repo"]
        with guard:
            if job["state"] == "running":
                return self.reply(409, {"state": "running", "repo": job["repo"]})
            job = {"state": "running", "repo": repo}
        threading.Thread(target=work, args=(repo, order["salt"]), daemon=True).start()
        self.reply(202, {"state": "running", "repo": repo})

    def log_message(self, format: str, *args: Any) -> None:
        return


if __name__ == "__main__":
    # The first process in a container ignores this signal unless it is handled, and would keep running and billing.
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
