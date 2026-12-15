from __future__ import annotations

import asyncio
import json
import base64
import hashlib
import threading
import urllib.error
import urllib.request

from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import rfc8785
from ocw_node.one_id import create_one_id
from ocw_node.agent_double_ratchet import create_device_credential, RATCHET_DOMAIN
from ocw_node.agent_x3dh import create_prekey_bundle, create_prekey_claim_request, HANDSHAKE_DOMAIN
from ocw_node.p2p import node_id_for_key
from ocw_node.web_api import (
    IdentityLoginService, IdentityRegistrationService, NetworkStatusMonitor,
    ParticipantSearchService, BFTPrivateMessagingService, create_server,
)
from ocw_node.identity_email import IdentityEmailService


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



class FakeIdentityRegistry:
    def __init__(self, document):
        self.document = document

    def get_current(self, one_id):
        return self.document if self.document["one_id"] == one_id else None


def make_identity():
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", controller,
        [(f"guardian-{index + 1}", key.public_key()) for index, key in enumerate(guardians)],
        recovery_threshold=2, display_name="Test participant",
    )
    return document, controller


def signature_text(private_key, challenge):
    raw = private_key.sign(IdentityLoginService.DOMAIN + rfc8785.dumps(challenge))
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def test_one_id_login_challenge_requires_registered_identity_and_proof_of_control():
    document, controller = make_identity()
    service = IdentityLoginService(FakeIdentityRegistry(document))
    issued = service.create_challenge(document["one_id"])
    result = service.verify_challenge(
        issued["challenge_id"], signature_text(controller, issued["challenge"]))
    assert result["authenticated"] is True
    assert result["one_id"] == document["one_id"]
    assert service.authenticate(result["access_token"]) == document["one_id"]
    assert service.authenticate("invalid-token") is None


def test_one_id_login_challenge_is_one_time_and_rejects_bad_signature():
    document, _ = make_identity()
    service = IdentityLoginService(FakeIdentityRegistry(document))
    issued = service.create_challenge(document["one_id"])
    bad = base64.urlsafe_b64encode(b"x" * 64).rstrip(b"=").decode("ascii")
    try:
        service.verify_challenge(issued["challenge_id"], bad)
        assert False, "invalid signature must be rejected"
    except PermissionError:
        pass
    try:
        service.verify_challenge(issued["challenge_id"], bad)
        assert False, "challenge must not be reusable"
    except LookupError:
        pass


def test_one_id_login_http_endpoints_issue_bearer_session():
    document, controller = make_identity()
    auth = IdentityLoginService(FakeIdentityRegistry(document))
    server = create_server(port=0, identity_auth=auth)
    thread = serve(server)
    try:
        def post(path, payload, headers=None):
            request_headers = {"Content-Type": "application/json", **(headers or {})}
            req = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}{path}",
                data=json.dumps(payload).encode("utf-8"),
                headers=request_headers, method="POST")
            with urllib.request.urlopen(req, timeout=2) as response:
                return response.status, json.loads(response.read())

        status, issued = post("/v1/identity/login/challenge", {"one_id": document["one_id"]})
        assert status == 200
        token_result = signature_text(controller, issued["challenge"])
        status, session = post("/v1/identity/login/verify", {
            "challenge_id": issued["challenge_id"], "signature": token_result})
        assert status == 200 and session["authenticated"] is True
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/identity/me",
            headers={"Authorization": "Bearer " + session["access_token"]})
        with urllib.request.urlopen(req, timeout=2) as response:
            me = json.loads(response.read())
        assert me == {"authenticated": True, "one_id": document["one_id"]}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)



def test_one_id_registration_service_requires_valid_signed_genesis_document():
    document, _ = make_identity()
    submitted = []
    service = IdentityRegistrationService(
        lambda value: submitted.append(value) or {
            "status": "finalized", "one_id": value["one_id"], "epoch": 1, "height": 7})
    result = service.register(document)
    assert result["status"] == "finalized"
    assert submitted == [document]


def test_one_id_registration_http_endpoint_returns_bft_finality_result():
    document, _ = make_identity()
    service = IdentityRegistrationService(lambda value: {
        "status": "finalized", "one_id": value["one_id"], "epoch": 1, "height": 7,
        "value_hash": "b" * 64})
    server = create_server(port=0, identity_registration=service)
    thread = serve(server)
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/identity/register",
            data=json.dumps({"document": document}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=2) as response:
            result = json.loads(response.read())
            assert response.status == 201
            assert result["status"] == "finalized"
            assert result["one_id"] == document["one_id"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_one_id_registration_rejects_unsigned_or_invalid_document():
    document, _ = make_identity()
    document["display_name"] = "tampered"
    service = IdentityRegistrationService(lambda value: {
        "status": "finalized", "one_id": value["one_id"]})
    try:
        service.register(document)
        assert False, "tampered document must be rejected"
    except ValueError:
        pass



def test_one_id_login_refuses_to_issue_challenge_without_fresh_bft_state():
    document, _ = make_identity()
    service = IdentityLoginService(
        FakeIdentityRegistry(document),
        freshness_provider=lambda: {"fresh": False},
    )
    try:
        service.create_challenge(document["one_id"])
        assert False, "stale registry must not authenticate a browser login"
    except RuntimeError:
        pass



def request_signature(private_key, one_id, method, path, body, timestamp, nonce):
    body_hash = base64.urlsafe_b64encode(
        hashlib.sha256(rfc8785.dumps(body)).digest()).rstrip(b"=").decode("ascii")
    signed = {
        "one_id": one_id, "method": method, "path": path,
        "body_sha256": body_hash, "timestamp": timestamp, "nonce": nonce,
    }
    message = IdentityLoginService.REQUEST_DOMAIN + rfc8785.dumps(signed)
    return base64.urlsafe_b64encode(private_key.sign(message)).rstrip(b"=").decode("ascii")


def test_one_id_signed_request_is_verified_and_replay_is_rejected():
    import time
    document, controller = make_identity()
    auth = IdentityLoginService(FakeIdentityRegistry(document))
    server = create_server(port=0, identity_auth=auth)
    thread = serve(server)
    try:
        def post(path, payload, headers=None):
            req = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}{path}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", **(headers or {})},
                method="POST")
            try:
                with urllib.request.urlopen(req, timeout=2) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read())

        _, challenge = post("/v1/identity/login/challenge", {"one_id": document["one_id"]})
        _, session = post("/v1/identity/login/verify", {
            "challenge_id": challenge["challenge_id"],
            "signature": signature_text(controller, challenge["challenge"]),
        })
        body = {"operation": "profile.read"}
        timestamp = int(time.time())
        nonce = base64.urlsafe_b64encode(b"unique-request-nonce-123").rstrip(b"=").decode()
        signature = request_signature(
            controller, document["one_id"], "POST", "/v1/identity/request/verify",
            body, timestamp, nonce)
        headers = {
            "Authorization": "Bearer " + session["access_token"],
            "X-OCW-Request-Method": "POST",
            "X-OCW-Request-Path": "/v1/identity/request/verify",
            "X-OCW-Request-Timestamp": str(timestamp),
            "X-OCW-Request-Nonce": nonce,
            "X-OCW-Request-Signature": signature,
        }
        status, result = post("/v1/identity/request/verify", body, headers)
        assert status == 200 and result["accepted"] is True
        status, result = post("/v1/identity/request/verify", body, headers)
        assert status == 401 and result["error"] == "identity_proof_rejected"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)



def test_cors_preflight_allows_one_id_signature_headers():
    server = create_server(port=0, allowed_origins={"https://example.test"})
    thread = serve(server)
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/identity/request/verify",
            headers={
                "Origin": "https://example.test",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,x-ocw-request-signature",
            },
            method="OPTIONS",
        )
        with urllib.request.urlopen(req, timeout=2) as response:
            allowed = response.headers.get("Access-Control-Allow-Headers", "")
            assert response.status == 204
            assert "X-OCW-Request-Signature" in allowed
            assert "Authorization" in allowed
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)



def test_existing_session_authentication_is_separate_from_bft_freshness():
    import hashlib
    import time

    document, _ = make_identity()
    service = IdentityLoginService(
        FakeIdentityRegistry(document),
        freshness_provider=lambda: {"fresh": False},
    )
    token = "test-existing-session-token"
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    service._sessions[digest] = (document["one_id"], int(time.time()) + 300)

    # A transient stale BFT view must not misclassify a valid bearer session as
    # unauthenticated. The signed-request gate still refuses protected operations.
    assert service.authenticate(token) == document["one_id"]
    try:
        service.verify_signed_request(
            document["one_id"], "POST", "/v1/messaging/messages/send", {},
            int(time.time()), "request-nonce-123456", "invalid-signature")
        assert False, "signed operations must remain blocked without fresh BFT"
    except RuntimeError as error:
        assert "fresh BFT quorum" in str(error)


def test_participant_search_requires_fresh_bft_and_returns_only_current_signed_identity():
    document, _ = make_identity()
    service = ParticipantSearchService(
        FakeIdentityRegistry(document), lambda: {"fresh": True, "height": 9})
    result = service.search(document["one_id"])
    assert result == {"participant": document, "identity_source": "bft_registry"}


def test_participant_search_fails_closed_without_fresh_bft():
    document, _ = make_identity()
    service = ParticipantSearchService(
        FakeIdentityRegistry(document), lambda: {"fresh": False})
    try:
        service.search(document["one_id"])
        assert False, "stale BFT state must reject participant search"
    except RuntimeError:
        pass


def test_participant_search_does_not_enumerate_or_accept_partial_names():
    document, _ = make_identity()
    service = ParticipantSearchService(
        FakeIdentityRegistry(document), lambda: {"fresh": True})
    for query in ("Test participant", document["one_id"][:8], "", None):
        try:
            service.search(query)
            assert False, "only exact ONE ID lookup is supported"
        except (ValueError, LookupError):
            pass


def test_participant_search_http_requires_one_id_session_and_signed_request():
    import time
    document, controller = make_identity()
    registry = FakeIdentityRegistry(document)
    auth = IdentityLoginService(registry, freshness_provider=lambda: {"fresh": True})
    challenge = auth.create_challenge(document["one_id"])
    session = auth.verify_challenge(
        challenge["challenge_id"], signature_text(controller, challenge["challenge"]))
    search = ParticipantSearchService(registry, lambda: {"fresh": True})
    server = create_server(port=0, identity_auth=auth, participant_search=search)
    thread = serve(server)
    try:
        body = {"query": document["one_id"]}
        timestamp = int(time.time())
        path = "/v1/messaging/participants/search"
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer " + session["access_token"],
            "X-OCW-Request-Method": "POST",
            "X-OCW-Request-Path": path,
            "X-OCW-Request-Timestamp": str(timestamp),
            "X-OCW-Request-Nonce": "participant-search-nonce-0001",
            "X-OCW-Request-Signature": request_signature(
                controller, document["one_id"], "POST", path, body,
                timestamp, "participant-search-nonce-0001"),
        }
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}{path}",
            data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=2) as response:
            result = json.loads(response.read())
            assert response.status == 200
            assert result["participant"]["one_id"] == document["one_id"]
            assert result["identity_source"] == "bft_registry"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_private_messaging_key_publish_uses_existing_p2p_bft_dispatch():
    document, _ = make_identity()
    calls = []
    class FakeMessagingNode:
        node_id = "ocw-node:test"
        registry = FakeIdentityRegistry(document)
        agent_delivery = object()
        def enqueue_agent_message(self, *args):
            raise AssertionError("not used in key publication test")
        async def _dispatch(self, message_type, payload):
            calls.append((message_type, payload))
            return {"published": True, "bft_finalized": True}
    loop = asyncio.new_event_loop()
    try:
        service = BFTPrivateMessagingService(
            FakeMessagingNode(), loop, lambda: {"fresh": True})
        import threading
        worker = threading.Thread(target=loop.run_forever, daemon=True)
        worker.start()
        bundle = {"one_id": document["one_id"], "revision": 1}
        result = service.publish_keys(document["one_id"], bundle)
        assert result["bft_finalized"] is True
        assert calls[0][0] == "agent.prekey.publish"
        assert calls[0][1]["identity_document"] == document
        assert calls[0][1]["bundle"] == bundle
    finally:
        loop.call_soon_threadsafe(loop.stop)
        worker.join(timeout=2)
        loop.close()


def test_browser_device_enrollment_requires_controller_signature_and_bft_finality():
    import threading
    identity, controller = make_identity()
    device_key = Ed25519PrivateKey.generate()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "browser-test-device", "Browser test")
    class IdentityRegistry:
        def get_current(self, one_id):
            return identity if one_id == identity["one_id"] else None
    class DeviceRegistry:
        def __init__(self): self.state = {"status": "not_registered"}
        def status(self, one_id, device_id): return dict(self.state)
    class Node:
        registry = IdentityRegistry()
        agent_device_registry = DeviceRegistry()
        consensus_engine = object()
        agent_delivery = object()
        async def _dispatch(self, *args): return {}
        def enqueue_agent_message(self, *args): raise AssertionError("not used")
        async def require_fresh_bft_state(self):
            return {"fresh": True, "height": 8}
        async def submit_agent_device_enrollment(self, submitted, document, height):
            assert height == 9
            assert submitted == credential
            assert document == identity
            self.agent_device_registry.state = {
                "status": "active", "credential": dict(credential)}
            return {"submitted": True}
    node = Node()
    loop = asyncio.new_event_loop()
    worker = threading.Thread(target=loop.run_forever, daemon=True)
    worker.start()
    try:
        service = BFTPrivateMessagingService(node, loop, lambda: {"fresh": True})
        result = service.enroll_device(identity["one_id"], credential)
        assert result["status"] == "finalized"
        assert result["device"]["credential"] == credential
        forged = dict(credential)
        forged["label"] = "forged"
        try:
            service.enroll_device(identity["one_id"], forged)
            assert False, "forged controller signature must be rejected"
        except PermissionError:
            pass
    finally:
        loop.call_soon_threadsafe(loop.stop)
        worker.join(timeout=2)
        loop.close()


def test_private_message_send_verifies_bft_devices_and_ratchet_signature_before_replication():
    import base64
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    sender_identity, sender_controller = make_identity()
    recipient_identity, recipient_controller = make_identity()
    sender_device_key = Ed25519PrivateKey.generate()
    recipient_device_key = Ed25519PrivateKey.generate()
    sender_credential = create_device_credential(
        sender_identity, sender_controller, sender_device_key.public_key(), "sender-phone", "Sender phone")
    recipient_credential = create_device_credential(
        recipient_identity, recipient_controller, recipient_device_key.public_key(), "recipient-phone", "Recipient phone")

    class Registry:
        docs = {sender_identity["one_id"]: sender_identity,
                recipient_identity["one_id"]: recipient_identity}
        def get_current(self, one_id):
            return self.docs.get(one_id)

    class DeviceRegistry:
        credentials = {
            (sender_identity["one_id"], "sender-phone"): sender_credential,
            (recipient_identity["one_id"], "recipient-phone"): recipient_credential,
        }
        def require_active(self, one_id, device_id):
            credential = self.credentials.get((one_id, device_id))
            if credential is None:
                raise PermissionError("device not enrolled")
            return {"credential": credential}

    validators = {
        "v1": Ed25519PrivateKey.generate().public_key(),
        "v2": Ed25519PrivateKey.generate().public_key(),
    }
    class FakeMessagingNode:
        node_id = "ocw-node:local"
        registry = Registry()
        agent_device_registry = DeviceRegistry()
        consensus_engine = SimpleNamespace(members=SimpleNamespace(validators=validators))
        trusted_peers = {node_id_for_key(key): key for key in validators.values()}
        consensus_peers = {"v1": ("127.0.0.1", 9001), "v2": ("127.0.0.1", 9002)}
        agent_delivery = object()
        async def _dispatch(self, message_type, payload): return {}
        def __init__(self):
            self.queued = []
            self.replicated = None
        def enqueue_agent_message(self, one_id, stream_id, idempotency_key, payload):
            self.queued.append((one_id, stream_id, idempotency_key, payload))
            return {"sequence": 1, "duplicate": False}
        async def replicate_agent_messages_to_peers(self, peers, one_id, stream_id, min_replicas):
            self.replicated = (peers, one_id, stream_id, min_replicas)
            return {"sent": 1, "replica_acks": 2, "acknowledged": 1}

    node = FakeMessagingNode()
    envelope = {
        "protocol": "ocw-agent-double-ratchet", "version": 1,
        "session_id": "session-123", "sender_one_id": sender_identity["one_id"],
        "recipient_one_id": recipient_identity["one_id"],
        "sender_device_id": "sender-phone", "recipient_device_id": "recipient-phone",
        "dh": base64.urlsafe_b64encode(X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).rstrip(b"=").decode(),
        "pn": 0, "n": 0,
        "nonce": base64.urlsafe_b64encode(b"n" * 12).rstrip(b"=").decode(),
        "ciphertext": base64.urlsafe_b64encode(b"c" * 32).rstrip(b"=").decode(),
    }
    envelope["signature"] = base64.urlsafe_b64encode(sender_device_key.sign(
        RATCHET_DOMAIN + rfc8785.dumps(envelope))).rstrip(b"=").decode()
    loop = asyncio.new_event_loop()
    import threading
    worker = threading.Thread(target=loop.run_forever, daemon=True)
    worker.start()
    try:
        service = BFTPrivateMessagingService(node, loop, lambda: {"fresh": True})
        result = service.send(sender_identity["one_id"], envelope,
                              sender_credential, recipient_credential)
        assert result["accepted"] is True
        assert result["replication"]["replica_acks"] == 2
        assert len(node.queued) == 1
        assert node.replicated[3] == 2
        assert len(node.replicated[0]) == 2
    finally:
        loop.call_soon_threadsafe(loop.stop)
        worker.join(timeout=2)
        loop.close()


def test_private_message_send_rejects_bad_ratchet_signature_before_enqueue():
    import base64
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    sender_identity, sender_controller = make_identity()
    recipient_identity, recipient_controller = make_identity()
    sender_device_key = Ed25519PrivateKey.generate()
    recipient_device_key = Ed25519PrivateKey.generate()
    sender_credential = create_device_credential(
        sender_identity, sender_controller, sender_device_key.public_key(), "sender", "Sender")
    recipient_credential = create_device_credential(
        recipient_identity, recipient_controller, recipient_device_key.public_key(), "recipient", "Recipient")
    class Registry:
        def get_current(self, one_id):
            return {sender_identity["one_id"]: sender_identity,
                    recipient_identity["one_id"]: recipient_identity}.get(one_id)
    class DeviceRegistry:
        def require_active(self, one_id, device_id):
            credential = sender_credential if one_id == sender_identity["one_id"] else recipient_credential
            return {"credential": credential}
    class Node:
        registry = Registry()
        agent_device_registry = DeviceRegistry()
        agent_delivery = object()
        node_id = "ocw-node:local"
        consensus_engine = SimpleNamespace(members=SimpleNamespace(validators={}))
        trusted_peers = {}
        consensus_peers = {}
        def __init__(self): self.queued = []
        def enqueue_agent_message(self, *args): self.queued.append(args)
        async def _dispatch(self, message_type, payload): return {}
    node = Node()
    envelope = {
        "protocol": "ocw-agent-double-ratchet", "version": 1,
        "session_id": "session-123", "sender_one_id": sender_identity["one_id"],
        "recipient_one_id": recipient_identity["one_id"],
        "sender_device_id": "sender", "recipient_device_id": "recipient",
        "dh": base64.urlsafe_b64encode(X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).rstrip(b"=").decode(),
        "pn": 0, "n": 0,
        "nonce": base64.urlsafe_b64encode(b"n" * 12).rstrip(b"=").decode(),
        "ciphertext": base64.urlsafe_b64encode(b"c" * 32).rstrip(b"=").decode(),
        "signature": base64.urlsafe_b64encode(b"x" * 64).rstrip(b"=").decode(),
    }
    service = BFTPrivateMessagingService(node, asyncio.new_event_loop(),
                                         lambda: {"fresh": True})
    try:
        service.send(sender_identity["one_id"], envelope, sender_credential, recipient_credential)
        assert False, "invalid Ratchet signature must be rejected"
    except PermissionError:
        pass
    assert node.queued == []
    service.loop.close()


def test_open_conversation_requires_current_bft_identity_and_published_prekeys():
    sender, _ = make_identity()
    recipient, _ = make_identity()
    calls = []
    published = {"bundle": {"one_id": recipient["one_id"], "revision": 3},
                 "identity_document": recipient}
    class Registry:
        def get_current(self, one_id):
            return {sender["one_id"]: sender, recipient["one_id"]: recipient}.get(one_id)
    class DeviceRegistry:
        def list_active(self, one_id): return []
    class Node:
        registry = Registry()
        agent_device_registry = DeviceRegistry()
        agent_delivery = object()
        async def _dispatch(self, message_type, payload):
            calls.append((message_type, payload))
            return {"result": published}
        def enqueue_agent_message(self, *args):
            raise AssertionError("not used")
    loop = asyncio.new_event_loop()
    import threading
    worker = threading.Thread(target=loop.run_forever, daemon=True)
    worker.start()
    try:
        service = BFTPrivateMessagingService(Node(), loop, lambda: {"fresh": True})
        result = service.open_conversation(sender["one_id"], recipient["one_id"])
        assert result["conversation_id"].startswith("ocw-conv:")
        assert result["recipient_identity"] == recipient
        assert result["recipient_prekey_bundle"] == published["bundle"]
        assert result["key_source"] == "bft_prekey_registry"
        assert calls == [("agent.prekey.get", {"one_id": recipient["one_id"]})]
    finally:
        loop.call_soon_threadsafe(loop.stop)
        worker.join(timeout=2)
        loop.close()


def test_x3dh_handshake_requires_matching_bft_opk_claim_and_replicates_over_p2p():
    import base64
    sender, sender_controller = make_identity()
    recipient, recipient_controller = make_identity()
    opk_id = "opk-browser-test"
    bundle = create_prekey_bundle(
        recipient, recipient_controller, X25519PrivateKey.generate(),
        one_time_prekeys={opk_id: X25519PrivateKey.generate()}, revision=3)
    sender_bundle = create_prekey_bundle(
        sender, sender_controller, X25519PrivateKey.generate(), revision=2)
    transcript = {
        "protocol": "ocw-one-messenger-x3dh-handshake", "version": 1,
        "session_id": "x3dh-test-session",
        "initiator_one_id": sender["one_id"], "responder_one_id": recipient["one_id"],
        "responder_bundle_revision": 3,
        "responder_signed_prekey_id": bundle["signed_prekey"]["key_id"],
        "responder_one_time_prekey_id": opk_id,
        "initiator_ephemeral_key": base64.urlsafe_b64encode(b"e" * 32).rstrip(b"=").decode(),
        "initiator_identity_key": sender_bundle["identity_key"],
    }
    transcript["initiator_signature"] = base64.urlsafe_b64encode(
        sender_controller.sign(HANDSHAKE_DOMAIN + rfc8785.dumps(transcript))
    ).rstrip(b"=").decode()
    claim = create_prekey_claim_request(
        sender, sender_controller, recipient["one_id"], 3, opk_id,
        "stable-claim-id-for-retry-001")
    sender_credential = {"one_id": sender["one_id"], "device_id": "sender-device"}
    recipient_credential = {"one_id": recipient["one_id"], "device_id": "recipient-device"}

    class Registry:
        def get_current(self, one_id):
            return {sender["one_id"]: sender, recipient["one_id"]: recipient}.get(one_id)

    class Node:
        node_id = "ocw-node:test-origin"
        registry = Registry()
        agent_delivery = object()
        def __init__(self): self.queued = []
        async def _dispatch(self, *args): return {}
        def enqueue_agent_message(self, one_id, stream_id, idempotency_key, payload):
            self.queued.append((one_id, stream_id, idempotency_key, payload))
            return {"sequence": 1, "duplicate": False}
        async def replicate_agent_messages_to_peers(self, peers, one_id, stream_id, min_replicas):
            assert len(peers) == 2 and min_replicas == 2
            return {"durable": True, "replica_acks": 2}

    node = Node()
    service = BFTPrivateMessagingService(node, asyncio.new_event_loop(), lambda: {"fresh": True})
    service._fresh = lambda: {"fresh": True}
    service.get_keys = lambda one_id: (
        {"bundle": bundle, "identity_document": recipient,
         "available_one_time_prekey_ids": [opk_id]}
        if one_id == recipient["one_id"]
        else {"bundle": sender_bundle, "identity_document": sender})
    claims = []
    service.claim_key = lambda one_id, request: (
        claims.append((one_id, dict(request))) or {"claimed": True, "bft_finalized": True})
    service._active_device = lambda one_id, credential: (
        sender if one_id == sender["one_id"] else recipient, credential)
    service.list_devices = lambda one_id: {
        "devices": [{"credential": sender_credential if one_id == sender["one_id"] else recipient_credential}]}
    service._replication_peers = lambda: {
        "peer-a": ("127.0.0.1", 9001), "peer-b": ("127.0.0.1", 9002)}
    service._run = lambda coroutine, timeout=60: asyncio.run(coroutine)

    result = service.send_handshake(
        sender["one_id"], transcript, claim, sender_credential, recipient_credential)
    assert result["accepted"] is True
    assert result["bft_claim"]["claimed"] is True
    assert claims[0][0] == sender["one_id"]
    assert node.queued[0][0] == recipient["one_id"]
    assert node.queued[0][3]["kind"] == "x3dh_handshake"
    assert node.queued[0][3]["transcript"] == transcript
    assert node.queued[0][1].startswith(
        f"private-chat|{sender['one_id']}|{recipient['one_id']}|x3dh-test-session|")


def test_x3dh_handshake_rejects_claim_for_a_different_one_time_prekey():
    import base64
    sender, sender_controller = make_identity()
    recipient, recipient_controller = make_identity()
    opk_id = "opk-browser-test"
    bundle = create_prekey_bundle(
        recipient, recipient_controller, X25519PrivateKey.generate(),
        one_time_prekeys={opk_id: X25519PrivateKey.generate()}, revision=3)
    sender_bundle = create_prekey_bundle(
        sender, sender_controller, X25519PrivateKey.generate(), revision=2)
    transcript = {
        "protocol": "ocw-one-messenger-x3dh-handshake", "version": 1,
        "session_id": "x3dh-test-session",
        "initiator_one_id": sender["one_id"], "responder_one_id": recipient["one_id"],
        "responder_bundle_revision": 3,
        "responder_signed_prekey_id": bundle["signed_prekey"]["key_id"],
        "responder_one_time_prekey_id": opk_id,
        "initiator_ephemeral_key": base64.urlsafe_b64encode(b"e" * 32).rstrip(b"=").decode(),
        "initiator_identity_key": sender_bundle["identity_key"],
    }
    transcript["initiator_signature"] = base64.urlsafe_b64encode(
        sender_controller.sign(HANDSHAKE_DOMAIN + rfc8785.dumps(transcript))
    ).rstrip(b"=").decode()
    wrong_claim = create_prekey_claim_request(
        sender, sender_controller, recipient["one_id"], 3, "opk-not-in-transcript",
        "stable-claim-id-for-retry-002")
    class MinimalRegistry:
        def get_current(self, one_id):
            return {sender["one_id"]: sender, recipient["one_id"]: recipient}.get(one_id)
    class MinimalNode:
        agent_delivery = object()
        registry = MinimalRegistry()
        async def _dispatch(self, *args): return {}
        def enqueue_agent_message(self, *args): return {}
    service = BFTPrivateMessagingService(MinimalNode(), asyncio.new_event_loop(), lambda: {"fresh": True})
    service._fresh = lambda: {"fresh": True}
    service.get_keys = lambda one_id: (
        {"bundle": bundle, "identity_document": recipient}
        if one_id == recipient["one_id"]
        else {"bundle": sender_bundle, "identity_document": sender})
    service.claim_key = lambda *args: (_ for _ in ()).throw(AssertionError("claim must not run"))
    with __import__("pytest").raises(PermissionError):
        service.send_handshake(sender["one_id"], transcript, wrong_claim, {}, {})


def test_private_inbox_stream_discovery_merges_local_and_trusted_peer_streams():
    sender, _ = make_identity()
    recipient, _ = make_identity()
    stream_local = f"private-chat|{sender['one_id']}|{recipient['one_id']}|session-local|node-local"
    stream_remote = f"private-chat|{sender['one_id']}|{recipient['one_id']}|session-remote|node-remote"
    class Registry:
        def get_current(self, one_id):
            return {sender["one_id"]: sender, recipient["one_id"]: recipient}.get(one_id)
    class Delivery:
        def pending_streams(self, one_id):
            assert one_id == recipient["one_id"]
            return [{"stream_id": stream_local, "pending_count": 1, "first_sequence": 1}]
    class Node:
        registry = Registry()
        agent_delivery = Delivery()
        async def _dispatch(self, *args): return {}
        def enqueue_agent_message(self, *args): raise AssertionError("not used")
        async def request(self, peer_id, host, port, message_type, payload):
            assert message_type == "agent.delivery.streams"
            assert payload["one_id"] == recipient["one_id"]
            return {"streams": [{"stream_id": stream_remote, "pending_count": 2, "first_sequence": 3}]}
    service = BFTPrivateMessagingService(Node(), asyncio.new_event_loop(), lambda: {"fresh": True})
    service._fresh = lambda: {"fresh": True}
    service._replication_peers = lambda: {"peer-a": ("127.0.0.1", 9001)}
    service._run = lambda coroutine, timeout=60: asyncio.run(coroutine)
    result = service.list_inbox_streams(recipient["one_id"])
    assert {item["stream_id"] for item in result["streams"]} == {stream_local, stream_remote}
    assert all(item["recipient_one_id"] == recipient["one_id"] for item in result["streams"])


class FakeMailer:
    sender = "noreply@example.test"

    def __init__(self):
        self.messages = []

    def send(self, message):
        self.messages.append(message)


def test_email_verification_and_encrypted_recovery_delivery(tmp_path):
    import re
    import base64

    mailer = FakeMailer()
    now = [1_800_000_000]
    service = IdentityEmailService(
        mailer, str(tmp_path / "email.sqlite3"), clock=lambda: now[0])
    result = service.request_code("Person@Example.test")
    assert result["sent"] is True
    assert len(mailer.messages) == 1
    code_match = re.search(r"(?<!\d)(\d{6})(?!\d)", mailer.messages[0].get_body().get_content())
    assert code_match
    verified = service.verify_code("person@example.test", code_match.group(1))
    assert verified["verified"] is True
    files = [{
        "filename": f"one-id-guardian-{index}.guardian.json",
        "content_base64": base64.b64encode((b'{"encrypted":true}' + bytes([index]))).decode("ascii"),
    } for index in range(1, 4)]
    sent = service.send_recovery_files(
        "person@example.test", verified["delivery_token"],
        "one:" + "a" * 52, files)
    assert sent == {"sent": True, "attachments": 3}
    assert len(mailer.messages) == 2
    assert len(list(mailer.messages[-1].iter_attachments())) == 3
    try:
        service.send_recovery_files("person@example.test", verified["delivery_token"],
                                    "one:" + "a" * 52, files)
        assert False, "delivery token must be single-use"
    except PermissionError:
        pass


def test_email_verification_rejects_wrong_code_and_rate_limits(tmp_path):
    mailer = FakeMailer()
    now = [1_800_000_000]
    service = IdentityEmailService(mailer, str(tmp_path / "email.sqlite3"), clock=lambda: now[0])
    service.request_code("person@example.test")
    try:
        service.request_code("person@example.test")
        assert False, "resend must be rate limited"
    except RuntimeError as error:
        assert str(error) == "email_rate_limited"
    for _ in range(service.MAX_ATTEMPTS):
        try:
            service.verify_code("person@example.test", "000000")
        except PermissionError:
            pass
    try:
        service.verify_code("person@example.test", "000000")
        assert False, "attempt limit must reject further verification"
    except PermissionError:
        pass


def test_email_api_returns_unavailable_when_smtp_is_not_configured():
    server = create_server(port=0)
    thread = serve(server)
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/identity/email/request-code",
            data=json.dumps({"email": "person@example.test"}).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=2)
            assert False, "email endpoint must fail closed without SMTP"
        except urllib.error.HTTPError as error:
            assert error.code == 503
            assert json.loads(error.read())["error"] == "email_delivery_not_configured"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
