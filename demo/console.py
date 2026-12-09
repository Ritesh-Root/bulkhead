#!/usr/bin/env python3
"""Bulkhead console — a dependency-free local server.

Serves a single page that runs the attack demo on demand and renders the
divergence view. No CDN, no framework: the whole thing is stdlib so it starts on
any judge's machine in one command.

    python3 demo/console.py        # -> http://127.0.0.1:8765
"""

from __future__ import annotations

import json
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from demo.attack_demo import run_baseline, run_bulkhead  # noqa: E402

INDEX = (ROOT / "demo" / "console.html").read_text() if (ROOT / "demo" / "console.html").exists() else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):        # keep the console quiet
        pass

    def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, INDEX.encode())
        elif self.path == "/api/run":
            try:
                payload = {"baseline": run_baseline(), "bulkhead": run_bulkhead()}
                self._send(200, json.dumps(payload).encode(), "application/json")
            except Exception as e:
                self._send(500, json.dumps({"error": f"{type(e).__name__}: {e}"}).encode(),
                           "application/json")
        elif self.path == "/healthz":
            self._send(200, b"ok", "text/plain")
        elif self.path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
        else:
            self._send(404, b"not found", "text/plain")


def main(port: int = 8765, open_browser: bool = True) -> int:
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}"
    print(f"Bulkhead console on {url}")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    raise SystemExit(main(port))
