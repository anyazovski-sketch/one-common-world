"""Read-only HTTP API for browser clients.

The API deliberately reports network state as unavailable until a verified live
BFT state provider is explicitly attached. Process health is not network health.
"""
from __future__ import annotations

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit


def network_status() -> dict[str, Any]:
    """Return an honest unavailable state; never infer BFT health from process health."""
    return {
        "network_connected": False,
        "state": "unavailable",
        "bft": None,
        "validator_count": None,
        "quorum": None,
        "height": None,
        "reason": "No verified live BFT state provider is configured.",
    }


def make_handler(allowed_origins: set[str]):
    class Handler(BaseHTTPRequestHandler):
        server_version = "OCWReadOnlyAPI/0.1"

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            origin = self.headers.get("Origin")
            if origin in allowed_origins:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:
            origin = self.headers.get("Origin")
            if origin not in allowed_origins:
                self._send(403, {"error": "origin_not_allowed"})
                return
            self.send_response(204)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Vary", "Origin")
            self.end_headers()

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/health":
                self._send(200, {"ok": True, "service": "ocw-readonly-web-api", "api_version": "0.1.0"})
            elif path == "/v1/network/status":
                self._send(200, {"api_version": "0.1.0", **network_status()})
            else:
                self._send(404, {"error": "not_found"})

        def log_message(self, fmt: str, *args: Any) -> None:
            # Keep request logs concise and avoid leaking query strings.
            super().log_message(fmt, *args)

    return Handler


def create_server(host: str = "127.0.0.1", port: int = 8765,
                  allowed_origins: set[str] | None = None) -> ThreadingHTTPServer:
    origins = allowed_origins or set()
    return ThreadingHTTPServer((host, port), make_handler(origins))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the OCW read-only browser API")
    parser.add_argument("--host", default=os.environ.get("OCW_WEB_API_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("OCW_WEB_API_PORT", "8765")))
    parser.add_argument("--allow-origin", action="append", default=[])
    args = parser.parse_args(argv)
    origins = set(args.allow_origin)
    server = create_server(args.host, args.port, origins)
    print(f"OCW read-only API listening on http://{args.host}:{args.port}")
    print("Network status remains unavailable until a verified BFT provider is connected.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
