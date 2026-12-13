"""Read-only browser API backed by a live P2PNode BFT freshness check."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable
from urllib.parse import urlsplit


UNAVAILABLE = {
    "network_connected": False,
    "state": "unavailable",
    "bft": None,
    "validator_count": None,
    "quorum": None,
    "matching_validators": [],
    "reason": "No verified live BFT state provider is configured.",
}


class NetworkStatusMonitor:
    """Refresh a thread-safe public snapshot from P2PNode.require_fresh_bft_state."""

    def __init__(self, node, interval_seconds: float = 15.0):
        if not callable(getattr(node, "require_fresh_bft_state", None)):
            raise ValueError("node must expose require_fresh_bft_state()")
        if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)) or interval_seconds < 1:
            raise ValueError("interval_seconds must be at least one second")
        self.node = node
        self.interval_seconds = float(interval_seconds)
        self._lock = threading.Lock()
        self._snapshot = dict(UNAVAILABLE)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return json.loads(json.dumps(self._snapshot))

    async def refresh_once(self) -> dict[str, Any]:
        try:
            freshness = await self.node.require_fresh_bft_state()
            members = self.node.consensus_engine.members
            matching = freshness.get("matching_validators")
            if (freshness.get("fresh") is not True
                    or not isinstance(matching, list)
                    or len(set(matching)) < members.quorum_size):
                raise RuntimeError("fresh BFT quorum verification did not pass")
            snapshot = {
                "network_connected": True,
                "state": "quorum_verified",
                "bft": {
                    "epoch": freshness["epoch"],
                    "height": freshness["height"],
                    "value_hash": freshness["value_hash"],
                },
                "validator_count": len(members.validators),
                "quorum": members.quorum_size,
                "matching_validators": sorted(set(matching)),
                "reason": None,
            }
        except Exception as exc:
            snapshot = {
                **UNAVAILABLE,
                "reason": "BFT quorum verification failed: " + type(exc).__name__,
            }
        with self._lock:
            self._snapshot = snapshot
        return self.snapshot()

    async def run_forever(self) -> None:
        while True:
            await self.refresh_once()
            await asyncio.sleep(self.interval_seconds)


def make_handler(allowed_origins: set[str], status_provider: Callable[[], dict[str, Any]] | None = None):
    provider = status_provider or (lambda: dict(UNAVAILABLE))

    class Handler(BaseHTTPRequestHandler):
        server_version = "OCWReadOnlyAPI/0.2"

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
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
            self.send_header("Access-Control-Allow-Headers", "Accept, Content-Type")
            self.send_header("Vary", "Origin")
            self.end_headers()

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/health":
                self._send(200, {"ok": True, "service": "ocw-readonly-web-api", "api_version": "0.2.0"})
            elif path == "/v1/network/status":
                try:
                    status = provider()
                    if not isinstance(status, dict):
                        raise TypeError("status provider returned a non-object")
                    self._send(200, {"api_version": "0.2.0", **status})
                except Exception:
                    self._send(503, {"api_version": "0.2.0", **UNAVAILABLE,
                                     "reason": "Network status provider failed."})
            else:
                self._send(404, {"error": "not_found"})

        def log_message(self, fmt: str, *args: Any) -> None:
            super().log_message(fmt, *args)

    return Handler


def create_server(host: str = "127.0.0.1", port: int = 8765,
                  allowed_origins: set[str] | None = None,
                  status_provider: Callable[[], dict[str, Any]] | None = None) -> ThreadingHTTPServer:
    origins = allowed_origins or set()
    return ThreadingHTTPServer((host, port), make_handler(origins, status_provider))


async def serve_node_api(node, host: str = "127.0.0.1", port: int = 8765,
                         allowed_origins: set[str] | None = None,
                         refresh_interval: float = 15.0) -> None:
    """Serve the browser API alongside an already-started P2PNode."""
    monitor = NetworkStatusMonitor(node, refresh_interval)
    server = create_server(host, port, allowed_origins, monitor.snapshot)
    thread = threading.Thread(target=server.serve_forever, name="ocw-web-api", daemon=True)
    monitor_task = asyncio.create_task(monitor.run_forever(), name="ocw-web-status-monitor")
    thread.start()
    try:
        await asyncio.Event().wait()
    finally:
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the OCW read-only browser API")
    parser.add_argument("--host", default=os.environ.get("OCW_WEB_API_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("OCW_WEB_API_PORT", "8765")))
    parser.add_argument("--allow-origin", action="append", default=[])
    args = parser.parse_args(argv)
    if args.port != 0:
        parser.error("standalone mode is health-only; attach the API with serve_node_api(node, ...) to expose verified BFT status")
    server = create_server(args.host, args.port, set(args.allow_origin))
    print(f"OCW read-only health API listening on http://{args.host}:{server.server_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
