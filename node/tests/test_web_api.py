from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

from ocw_node.web_api import create_server


def request(server, path, origin=None):
    headers = {}
    if origin:
        headers["Origin"] = origin
    req = urllib.request.Request(
        f"http://127.0.0.1:{server.server_port}{path}", headers=headers
    )
    try:
        with urllib.request.urlopen(req, timeout=2) as response:
            return response.status, response.headers, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, error.headers, json.loads(error.read())


def test_health_is_process_health_only():
    server = create_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _, body = request(server, "/health")
        assert status == 200
        assert body["ok"] is True
        assert body["service"] == "ocw-readonly-web-api"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_network_status_never_claims_live_bft_without_provider():
    server = create_server(port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _, body = request(server, "/v1/network/status")
        assert status == 200
        assert body["network_connected"] is False
        assert body["state"] == "unavailable"
        assert body["bft"] is None
        assert body["validator_count"] is None
        assert body["quorum"] is None
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_cors_is_allowlist_only():
    server = create_server(port=0, allowed_origins={"https://example.test"})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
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
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _, body = request(server, "/v1/unknown")
        assert status == 404
        assert body["error"] == "not_found"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
