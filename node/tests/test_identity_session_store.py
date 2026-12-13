from __future__ import annotations

import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.identity_session_store import SQLiteIdentitySessionStore
from ocw_node.one_id import create_one_id
from ocw_node.web_api import IdentityLoginService
import rfc8785


def _identity():
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", controller,
        [(f"guardian-{index + 1}", key.public_key()) for index, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    return document, controller


def _login(service, document, controller):
    issued = service.create_challenge(document["one_id"])
    signature = base64.urlsafe_b64encode(
        controller.sign(IdentityLoginService.DOMAIN + rfc8785.dumps(issued["challenge"]))
    ).rstrip(b"=").decode("ascii")
    return service.verify_challenge(issued["challenge_id"], signature)


def test_sqlite_session_survives_service_restart_and_can_be_revoked(tmp_path):
    document, controller = _identity()
    database = str(tmp_path / "identity-sessions.sqlite3")
    store = SQLiteIdentitySessionStore(database)
    service = IdentityLoginService(
        type("Registry", (), {"get_current": lambda self, one_id: document if one_id == document["one_id"] else None})(),
        session_store=store,
    )
    session = _login(service, document, controller)
    assert session["session_persistence"] == "durable_local"
    token_hash = hashlib.sha256(session["access_token"].encode("ascii")).hexdigest()
    store.close()

    reopened = SQLiteIdentitySessionStore(database)
    restarted_service = IdentityLoginService(
        type("Registry", (), {"get_current": lambda self, one_id: document if one_id == document["one_id"] else None})(),
        session_store=reopened,
    )
    assert restarted_service.authenticate(session["access_token"]) == document["one_id"]
    assert restarted_service.revoke(session["access_token"]) is True
    assert restarted_service.authenticate(session["access_token"]) is None
    assert reopened.get_session(token_hash, session["expires_at"] - 1) is None
    reopened.close()


def test_sqlite_replay_nonce_is_atomic_and_survives_restart(tmp_path):
    database = str(tmp_path / "identity-sessions.sqlite3")
    store = SQLiteIdentitySessionStore(database)
    assert store.consume_nonce("one:test", "n" * 24, 200, 100) is True
    store.close()

    reopened = SQLiteIdentitySessionStore(database)
    assert reopened.consume_nonce("one:test", "n" * 24, 300, 150) is False
    assert reopened.consume_nonce("one:test", "m" * 24, 300, 150) is True
    reopened.purge_expired(301)
    assert reopened.consume_nonce("one:test", "n" * 24, 500, 301) is True
    reopened.close()


def test_sqlite_rejects_malformed_token_hash(tmp_path):
    store = SQLiteIdentitySessionStore(str(tmp_path / "identity-sessions.sqlite3"))
    try:
        store.get_session("not-a-hash", 100)
        assert False, "malformed token hash must be rejected"
    except ValueError:
        pass
    finally:
        store.close()
