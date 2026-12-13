"""End-to-end encrypted ONE-agent messages and portable encrypted key backups.

The relay sees only envelope metadata and ciphertext. X25519 + HKDF-SHA256 derives
a per-message key; ChaCha20-Poly1305 encrypts content; Ed25519 authenticates sender.
Private keys are caller-managed and must remain outside the repository.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .crypto import raw_public_key_bytes
from .one_id import verify_one_id, _public_key_from_text

KEY_BUNDLE_DOMAIN = b"OCW-AGENT-MESSAGING-KEY-BUNDLE-V1\\n"
MESSAGE_DOMAIN = b"OCW-AGENT-E2EE-MESSAGE-V1\\n"
BACKUP_DOMAIN = b"OCW-AGENT-KEY-BACKUP-V1\\n"


class AgentMessagingError(ValueError):
    pass


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str):
        raise AgentMessagingError("binary field must be base64url text")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise AgentMessagingError("invalid base64url field") from exc
    if _b64e(raw) != value:
        raise AgentMessagingError("non-canonical base64url field")
    return raw


def _raw_private(key) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


def _raw_public(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _controller_matches(identity: Mapping[str, Any], key: Ed25519PrivateKey) -> bool:
    return (verify_one_id(identity) and raw_public_key_bytes(key.public_key()) ==
            raw_public_key_bytes(_public_key_from_text(identity["controller"]["public_key"])))


def create_messaging_key_bundle(one_id_document: Mapping[str, Any],
                                controller_key: Ed25519PrivateKey,
                                encryption_key: X25519PrivateKey | None = None,
                                revision: int = 1) -> tuple[dict, X25519PrivateKey]:
    if not _controller_matches(one_id_document, controller_key):
        raise AgentMessagingError("valid ONE ID controller key is required")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise AgentMessagingError("key bundle revision must be positive")
    private_key = encryption_key or X25519PrivateKey.generate()
    unsigned = {
        "protocol": "ocw-agent-messaging-key-bundle",
        "version": 1,
        "one_id": one_id_document["one_id"],
        "revision": revision,
        "key_id": _b64e(secrets.token_bytes(16)),
        "algorithm": "X25519-HKDF-SHA256-CHACHA20POLY1305",
        "public_key": _b64e(_raw_public(private_key.public_key())),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    bundle = {**unsigned, "controller_signature": _b64e(
        controller_key.sign(KEY_BUNDLE_DOMAIN + rfc8785.dumps(unsigned)))}
    return bundle, private_key


def verify_messaging_key_bundle(bundle: Mapping[str, Any],
                                identity_document: Mapping[str, Any]) -> bool:
    required = {"protocol", "version", "one_id", "revision", "key_id", "algorithm",
                "public_key", "created_at", "controller_signature"}
    if not isinstance(bundle, Mapping) or set(bundle) != required:
        return False
    if not verify_one_id(identity_document) or bundle.get("one_id") != identity_document.get("one_id"):
        return False
    if bundle.get("protocol") != "ocw-agent-messaging-key-bundle" or bundle.get("version") != 1:
        return False
    if bundle.get("algorithm") != "X25519-HKDF-SHA256-CHACHA20POLY1305":
        return False
    if isinstance(bundle.get("revision"), bool) or not isinstance(bundle.get("revision"), int) or bundle["revision"] < 1:
        return False
    try:
        public = _b64d(bundle["public_key"])
        signature = _b64d(bundle["controller_signature"])
        if len(public) != 32 or len(signature) != 64 or len(_b64d(bundle["key_id"])) != 16:
            return False
        unsigned = {k: v for k, v in bundle.items() if k != "controller_signature"}
        _public_key_from_text(identity_document["controller"]["public_key"]).verify(
            signature, KEY_BUNDLE_DOMAIN + rfc8785.dumps(unsigned))
        return True
    except (Exception, InvalidSignature):
        return False


def encrypt_agent_message(plaintext: bytes, sender_one_id: Mapping[str, Any],
                          sender_controller_key: Ed25519PrivateKey,
                          recipient_bundle: Mapping[str, Any],
                          recipient_one_id: Mapping[str, Any],
                          stream_id: str, sequence: int,
                          idempotency_key: str) -> dict:
    if not isinstance(plaintext, bytes):
        raise AgentMessagingError("plaintext must be bytes")
    if not _controller_matches(sender_one_id, sender_controller_key):
        raise AgentMessagingError("sender ONE ID controller key is invalid")
    if not verify_messaging_key_bundle(recipient_bundle, recipient_one_id):
        raise AgentMessagingError("recipient messaging key bundle is invalid")
    if not isinstance(stream_id, str) or not stream_id or len(stream_id) > 256:
        raise AgentMessagingError("invalid stream ID")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise AgentMessagingError("sequence must be positive")
    if not isinstance(idempotency_key, str) or not idempotency_key or len(idempotency_key) > 256:
        raise AgentMessagingError("invalid idempotency key")

    ephemeral = X25519PrivateKey.generate()
    recipient_public = X25519PublicKey.from_public_bytes(_b64d(recipient_bundle["public_key"]))
    shared = ephemeral.exchange(recipient_public)
    salt = secrets.token_bytes(32)
    info = MESSAGE_DOMAIN + recipient_bundle["key_id"].encode("ascii")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)
    nonce = secrets.token_bytes(12)
    header = {
        "protocol": "ocw-agent-e2ee-message",
        "version": 1,
        "sender_one_id": sender_one_id["one_id"],
        "recipient_one_id": recipient_one_id["one_id"],
        "recipient_key_id": recipient_bundle["key_id"],
        "stream_id": stream_id,
        "sequence": sequence,
        "idempotency_key": idempotency_key,
        "ephemeral_public_key": _b64e(_raw_public(ephemeral.public_key())),
        "salt": _b64e(salt),
        "nonce": _b64e(nonce),
    }
    aad = rfc8785.dumps(header)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    unsigned = {**header, "ciphertext": _b64e(ciphertext)}
    signature = sender_controller_key.sign(MESSAGE_DOMAIN + rfc8785.dumps(unsigned))
    return {**unsigned, "sender_signature": _b64e(signature)}


def decrypt_agent_message(envelope: Mapping[str, Any],
                          sender_one_id: Mapping[str, Any],
                          recipient_one_id: Mapping[str, Any],
                          recipient_bundle: Mapping[str, Any],
                          recipient_encryption_key: X25519PrivateKey) -> bytes:
    required = {"protocol", "version", "sender_one_id", "recipient_one_id",
                "recipient_key_id", "stream_id", "sequence", "idempotency_key",
                "ephemeral_public_key", "salt", "nonce", "ciphertext", "sender_signature"}
    if not isinstance(envelope, Mapping) or set(envelope) != required:
        raise AgentMessagingError("malformed encrypted message")
    if not verify_one_id(sender_one_id) or not verify_one_id(recipient_one_id):
        raise AgentMessagingError("sender and recipient ONE IDs must be valid")
    if envelope["sender_one_id"] != sender_one_id["one_id"] or envelope["recipient_one_id"] != recipient_one_id["one_id"]:
        raise AgentMessagingError("message identity binding mismatch")
    if envelope["recipient_key_id"] != recipient_bundle.get("key_id") or not verify_messaging_key_bundle(recipient_bundle, recipient_one_id):
        raise AgentMessagingError("recipient key bundle mismatch or invalid signature")
    if envelope["protocol"] != "ocw-agent-e2ee-message" or envelope["version"] != 1:
        raise AgentMessagingError("unsupported encrypted message protocol")
    try:
        signature = _b64d(envelope["sender_signature"])
        unsigned = {k: v for k, v in envelope.items() if k != "sender_signature"}
        _public_key_from_text(sender_one_id["controller"]["public_key"]).verify(
            signature, MESSAGE_DOMAIN + rfc8785.dumps(unsigned))
        ephemeral = X25519PublicKey.from_public_bytes(_b64d(envelope["ephemeral_public_key"]))
        salt, nonce = _b64d(envelope["salt"]), _b64d(envelope["nonce"])
        ciphertext = _b64d(envelope["ciphertext"])
        if len(salt) != 32 or len(nonce) != 12:
            raise AgentMessagingError("invalid encryption parameters")
        shared = recipient_encryption_key.exchange(ephemeral)
        info = MESSAGE_DOMAIN + envelope["recipient_key_id"].encode("ascii")
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(shared)
        header = {k: v for k, v in unsigned.items() if k != "ciphertext"}
        return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, rfc8785.dumps(header))
    except InvalidSignature as exc:
        raise AgentMessagingError("sender signature verification failed") from exc
    except InvalidTag as exc:
        raise AgentMessagingError("ciphertext authentication failed") from exc
    except AgentMessagingError:
        raise
    except Exception as exc:
        raise AgentMessagingError("invalid encrypted message envelope") from exc


def encrypt_private_key_backup(private_key: X25519PrivateKey, passphrase: str) -> dict:
    if not isinstance(passphrase, str) or len(passphrase) < 14:
        raise AgentMessagingError("backup passphrase must contain at least 14 characters")
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    derived = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode("utf-8"))
    aad = BACKUP_DOMAIN + b"X25519-v1"
    ciphertext = ChaCha20Poly1305(derived).encrypt(nonce, _raw_private(private_key), aad)
    return {"protocol": "ocw-agent-key-backup", "version": 1, "kdf": "scrypt-32768-8-1",
            "cipher": "ChaCha20Poly1305", "salt": _b64e(salt), "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext)}


def decrypt_private_key_backup(backup: Mapping[str, Any], passphrase: str) -> X25519PrivateKey:
    required = {"protocol", "version", "kdf", "cipher", "salt", "nonce", "ciphertext"}
    if not isinstance(backup, Mapping) or set(backup) != required or backup.get("protocol") != "ocw-agent-key-backup" or backup.get("version") != 1:
        raise AgentMessagingError("invalid key backup")
    if backup.get("kdf") != "scrypt-32768-8-1" or backup.get("cipher") != "ChaCha20Poly1305":
        raise AgentMessagingError("unsupported key backup algorithms")
    if not isinstance(passphrase, str) or len(passphrase) < 14:
        raise AgentMessagingError("invalid backup passphrase")
    try:
        salt, nonce = _b64d(backup["salt"]), _b64d(backup["nonce"])
        if len(salt) != 16 or len(nonce) != 12:
            raise AgentMessagingError("invalid key backup parameters")
        derived = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode("utf-8"))
        raw = ChaCha20Poly1305(derived).decrypt(
            nonce, _b64d(backup["ciphertext"]), BACKUP_DOMAIN + b"X25519-v1")
        if len(raw) != 32:
            raise AgentMessagingError("invalid recovered private key")
        return X25519PrivateKey.from_private_bytes(raw)
    except InvalidTag as exc:
        raise AgentMessagingError("wrong passphrase or damaged key backup") from exc
    except AgentMessagingError:
        raise
    except Exception as exc:
        raise AgentMessagingError("invalid key backup") from exc


class AgentMessagingKeyDirectory:
    """Durable public-key bundle directory with monotonic revisions per ONE ID."""

    def __init__(self, path):
        import json
        import sqlite3
        from pathlib import Path
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS messaging_key_bundles(
                one_id TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                bundle_json TEXT NOT NULL, identity_json TEXT NOT NULL)""")

    def publish(self, bundle: Mapping[str, Any], identity_document: Mapping[str, Any]) -> dict:
        import json
        import sqlite3
        if not verify_messaging_key_bundle(bundle, identity_document):
            raise AgentMessagingError("invalid signed messaging key bundle")
        one_id, revision = bundle["one_id"], bundle["revision"]
        bundle_json = rfc8785.dumps(dict(bundle)).decode("utf-8")
        identity_json = rfc8785.dumps(dict(identity_document)).decode("utf-8")
        with sqlite3.connect(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT revision,bundle_json FROM messaging_key_bundles WHERE one_id=?",
                             (one_id,)).fetchone()
            if row:
                if revision < row[0]:
                    raise AgentMessagingError("stale messaging key bundle revision")
                if revision == row[0] and bundle_json != row[1]:
                    raise AgentMessagingError("conflicting bundle at the same revision")
            db.execute("""INSERT INTO messaging_key_bundles VALUES(?,?,?,?)
                ON CONFLICT(one_id) DO UPDATE SET revision=excluded.revision,
                bundle_json=excluded.bundle_json, identity_json=excluded.identity_json""",
                (one_id, revision, bundle_json, identity_json))
            db.commit()
        return {"one_id": one_id, "revision": revision, "published": True}

    def get(self, one_id: str) -> dict | None:
        import json
        import sqlite3
        with sqlite3.connect(self.path) as db:
            row = db.execute("""SELECT bundle_json,identity_json FROM messaging_key_bundles
                WHERE one_id=?""", (one_id,)).fetchone()
        if row is None:
            return None
        bundle, identity = json.loads(row[0]), json.loads(row[1])
        if not verify_messaging_key_bundle(bundle, identity):
            raise AgentMessagingError("stored messaging key bundle failed verification")
        return {"bundle": bundle, "identity_document": identity}
