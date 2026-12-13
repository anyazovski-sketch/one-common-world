from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.one_id import (
    create_one_id, create_recovery_approvals, recover_one_id,
)
from ocw_node.web_api import IdentityTransitionService, create_server


def _recovery_document():
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", controller,
        [(f"guardian-{index + 1}", key.public_key()) for index, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    replacement = Ed25519PrivateKey.generate()
    request_id = "recovery-request-0123456789"
    issued_at = document["created_at"]
    approvals = create_recovery_approvals(
        document, replacement.public_key(),
        {"guardian-1": guardians[0], "guardian-3": guardians[2]},
        request_id, issued_at,
    )
    recovered = recover_one_id(document, replacement, approvals, request_id, issued_at)
    return recovered, request_id


def test_recovery_api_submits_only_threshold_recovery_documents():
    recovered, request_id = _recovery_document()
    submitted = []
    service = IdentityTransitionService(
        lambda document, nonce: submitted.append((document, nonce)) or {
            "status": "finalized", "one_id": document["one_id"],
            "epoch": 1, "height": 12,
        })
    server = create_server(port=0, identity_transition=service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/identity/recovery",
            data=json.dumps({"document": recovered, "request_id": request_id}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=2) as response:
            result = json.loads(response.read())
            assert response.status == 201
            assert result["status"] == "finalized"
            assert submitted == [(recovered, request_id)]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_recovery_api_rejects_mismatched_request_nonce():
    recovered, request_id = _recovery_document()
    service = IdentityTransitionService(
        lambda document, nonce: {"status": "finalized", "one_id": document["one_id"]})
    server = create_server(port=0, identity_transition=service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/identity/recovery",
            data=json.dumps({"document": recovered, "request_id": request_id + "-wrong"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=2)
            assert False, "mismatched recovery nonce must be rejected"
        except urllib.error.HTTPError as error:
            assert error.code == 400
            assert json.loads(error.read())["error"] == "invalid_request"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
