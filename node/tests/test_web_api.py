from __future__ import annotations

import asyncio
import json
import threading
import urllib.error
import urllib.request

from types import SimpleNamespace
from ocw_node.web_api import NetworkStatusMonitor, create_server


class FakeNode:
    def __init__(self, result=None, error=None):
        self.result = result or {
            "epoch": 2, "height": 42, "value_hash": "a" * 64,
            "matching_validators": ["v0", "v1", "v2"], "quorum": 3,
            "fresh": True,
        }
        self.error = error
        self.consensus_engine = SimpleNamespace(
            members=SimpleNamespace(validators={"v0": 1, "v1": 2, "v2": 3, "v3": 4}, quorum_size=3)
        )

    async def require_fresh_bft_state(self):
        if self.error:
            raise self.error
        return self.result


def request(server, path, origin=None):
    headers = {}
    if origin:
        headers["Origin"] = origin
    req = urllib.request.Request(f"http://127.0.0.1:{server.server_port}{path}", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=2) as response:
            return response.status, response.headers, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, error.headers, json.loads(error.read())


def serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def test_health_is_process_health_only():
    server = create_server(port=0)
    thread = serve(server)
    try:
        status, _, body = request(server, "/health")
        assert status == 200 and body["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_network_status_reports_verified_quorum_only_after_node_check():
    monitor = NetworkStatusMonitor(FakeNode())
    snapshot = asyncio.run(monitor.refresh_once())
    assert snapshot["network_connected"] is True
    assert snapshot["state"] == "quorum_verified"
    assert snapshot["validator_count"] == 4
    assert snapshot["quorum"] == 3
    assert snapshot["bft"]["height"] == 42


def test_network_status_fails_closed_when_quorum_check_fails():
    monitor = NetworkStatusMonitor(FakeNode(error=RuntimeError("no quorum")))
    snapshot = asyncio.run(monitor.refresh_once())
    assert snapshot["network_connected"] is False
    assert snapshot["state"] == "unavailable"
    assert snapshot["bft"] is None


def test_network_status_fails_closed_when_matching_set_below_quorum():
    node = FakeNode()
    node.result["matching_validators"] = ["v0", "v1"]
    snapshot = asyncio.run(NetworkStatusMonitor(node).refresh_once())
    assert snapshot["network_connected"] is False


def test_http_api_uses_status_provider_and_no_store():
    monitor = NetworkStatusMonitor(FakeNode())
    asyncio.run(monitor.refresh_once())
    server = create_server(port=0, status_provider=monitor.snapshot)
    thread = serve(server)
    try:
        status, headers, body = request(server, "/v1/network/status")
        assert status == 200
        assert headers.get("Cache-Control") == "no-store"
        assert body["state"] == "quorum_verified"
        assert body["matching_validators"] == ["v0", "v1", "v2"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_cors_is_allowlist_only():
    server = create_server(port=0, allowed_origins={"https://example.test"})
    thread = serve(server)
    try:
        _, allowed_headers, _ = request(server, "/health", "https://example.test")
        _, denied_headers, _ = request(server, "/health", "https://evil.test")
        assert allowed_headers.get("Access-Control-Allow-Origin") == "https://example.test"
        assert denied_headers.get("Access-Control-Allow-Origin") is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unknown_routes_return_404():
    server = create_server(port=0)
    thread = serve(server)
    try:
        status, _, body = request(server, "/v1/unknown")
        assert status == 404 and body["error"] == "not_found"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
