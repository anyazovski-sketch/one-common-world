"""Reference Double Ratchet sessions and ONE-ID-bound multi-device credentials.

This module is a reviewable protocol prototype, not a claim of formal Signal
Protocol compatibility. Each device owns its private keys; device credentials
are signed by the ONE ID controller. Never commit private material.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .agent_e2ee import _b64d, _b64e, _raw_private, _raw_public
from .one_id import verify_one_id, _public_key_from_text

DEVICE_DOMAIN = b"OCW-ONE-ID-DEVICE-CREDENTIAL-V1\n"
RATCHET_DOMAIN = b"OCW-AGENT-DOUBLE-RATCHET-V1\n"
STATE_DOMAIN = b"OCW-AGENT-RATCHET-STATE-V1\n"


class RatchetError(ValueError):
    pass


def _chain_step(chain: bytes) -> tuple[bytes, bytes]:
    return hmac.new(chain, b"\x01", hashlib.sha256).digest(), hmac.new(
        chain, b"\x02", hashlib.sha256).digest()


def _root_step(root: bytes, dh_output: bytes) -> tuple[bytes, bytes]:
    material = HKDF(algorithm=hashes.SHA256(), length=64, salt=root,
                    info=RATCHET_DOMAIN + b"ROOT-STEP").derive(dh_output)
    return material[:32], material[32:]


def _initial_material(shared_secret: bytes, session_id: str) -> tuple[bytes, bytes, bytes]:
    material = HKDF(algorithm=hashes.SHA256(), length=96,
                    salt=hashlib.sha256(session_id.encode()).digest(),
                    info=RATCHET_DOMAIN + b"INITIAL").derive(shared_secret)
    return material[:32], material[32:64], material[64:]


class DoubleRatchetSession:
    """Stateful DH + symmetric ratchet with bounded skipped-key storage."""

    def __init__(self, *, session_id: str, local_one_id: str, remote_one_id: str,
                 role: str, root_key: bytes, send_chain: bytes, recv_chain: bytes,
                 local_dh: X25519PrivateKey, remote_dh_public: bytes | None,
                 signing_key: Ed25519PrivateKey, peer_signing_key: Ed25519PublicKey,
                 max_skip: int = 256, local_device_id: str | None = None,
                 remote_device_id: str | None = None):
        if role not in {"initiator", "responder"}:
            raise RatchetError("role must be initiator or responder")
        if not session_id or not local_one_id or not remote_one_id:
            raise RatchetError("invalid ratchet session identity")
        if any(len(x) != 32 for x in (root_key, send_chain, recv_chain)):
            raise RatchetError("ratchet keys must be 32 bytes")
        if isinstance(max_skip, bool) or not isinstance(max_skip, int) or not 1 <= max_skip <= 4096:
            raise RatchetError("max_skip must be between 1 and 4096")
        self.session_id, self.local_one_id, self.remote_one_id = session_id, local_one_id, remote_one_id
        self.role, self.root_key = role, root_key
        self.send_chain, self.recv_chain = send_chain, recv_chain
        self.local_dh, self.remote_dh_public = local_dh, remote_dh_public
        if (local_device_id is None) != (remote_device_id is None):
            raise RatchetError("both local and remote device IDs must be supplied together")
        if local_device_id is not None and (not local_device_id or not remote_device_id):
            raise RatchetError("device IDs must be non-empty")
        if local_one_id == remote_one_id and (
                local_device_id is None or local_device_id == remote_device_id):
            raise RatchetError("same-ONE-ID sessions require two distinct certified devices")
        self.local_device_id, self.remote_device_id = local_device_id, remote_device_id
        self.signing_key, self.peer_signing_key = signing_key, peer_signing_key
        self.max_skip = max_skip
        self.ns = self.nr = self.pn = 0
        self.skipped: dict[str, bytes] = {}

    @classmethod
    def initialize(cls, shared_secret: bytes, session_id: str, local_one_id: str,
                   remote_one_id: str, role: str, signing_key: Ed25519PrivateKey,
                   peer_signing_key: Ed25519PublicKey, max_skip: int = 256,
                   local_device_id: str | None = None,
                   remote_device_id: str | None = None):
        if not isinstance(shared_secret, bytes) or len(shared_secret) < 32:
            raise RatchetError("shared secret must contain at least 32 bytes")
        root, i2r, r2i = _initial_material(shared_secret, session_id)
        send, recv = (i2r, r2i) if role == "initiator" else (r2i, i2r)
        return cls(session_id=session_id, local_one_id=local_one_id,
                   remote_one_id=remote_one_id, role=role, root_key=root,
                   send_chain=send, recv_chain=recv,
                   local_dh=X25519PrivateKey.generate(), remote_dh_public=None,
                   signing_key=signing_key, peer_signing_key=peer_signing_key,
                   max_skip=max_skip, local_device_id=local_device_id,
                   remote_device_id=remote_device_id)

    @classmethod
    def initialize_for_devices(cls, shared_secret: bytes, session_id: str,
                                local_identity: Mapping[str, Any],
                                local_controller_key: Ed25519PrivateKey,
                                local_device_credential: Mapping[str, Any],
                                local_device_signing_key: Ed25519PrivateKey,
                                remote_identity: Mapping[str, Any],
                                remote_device_credential: Mapping[str, Any],
                                role: str, max_skip: int = 256):
        if not verify_device_credential(local_device_credential, local_identity):
            raise RatchetError("local device credential is invalid")
        if not verify_device_credential(remote_device_credential, remote_identity):
            raise RatchetError("remote device credential is invalid")
        controller_public = _public_key_from_text(local_identity["controller"]["public_key"])
        if controller_public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) != (
                local_controller_key.public_key().public_bytes(
                    serialization.Encoding.Raw, serialization.PublicFormat.Raw)):
            raise RatchetError("local ONE ID controller key mismatch")
        if _raw_public(local_device_signing_key.public_key()) != _b64d(
                local_device_credential["device_signing_public_key"]):
            raise RatchetError("local device signing key does not match its credential")
        remote_device_key = Ed25519PublicKey.from_public_bytes(
            _b64d(remote_device_credential["device_signing_public_key"]))
        return cls.initialize(
            shared_secret, session_id, local_identity["one_id"], remote_identity["one_id"],
            role, local_device_signing_key, remote_device_key, max_skip,
            local_device_credential["device_id"], remote_device_credential["device_id"])

    def _skip_until(self, until: int, remote_key: bytes):
        if until < self.nr or until - self.nr > self.max_skip:
            raise RatchetError("message gap exceeds skipped-key limit")
        tag = _b64e(remote_key)
        while self.nr < until:
            message_key, self.recv_chain = _chain_step(self.recv_chain)
            self.skipped[f"{tag}:{self.nr}"] = message_key
            self.nr += 1

    def _dh_ratchet(self, remote_key: bytes):
        self.pn = self.ns
        self.ns = self.nr = 0
        self.remote_dh_public = remote_key
        self.root_key, self.recv_chain = _root_step(
            self.root_key, self.local_dh.exchange(X25519PublicKey.from_public_bytes(remote_key)))
        self.local_dh = X25519PrivateKey.generate()
        self.root_key, self.send_chain = _root_step(
            self.root_key, self.local_dh.exchange(X25519PublicKey.from_public_bytes(remote_key)))

    def rotate_sending_key(self) -> None:
        """Advance the DH ratchet after an authenticated peer message."""
        if self.remote_dh_public is None:
            raise RatchetError("cannot rotate before receiving the peer ratchet key")
        self.pn = self.ns
        self.ns = 0
        self.local_dh = X25519PrivateKey.generate()
        self.root_key, self.send_chain = _root_step(
            self.root_key, self.local_dh.exchange(
                X25519PublicKey.from_public_bytes(self.remote_dh_public)))

    def encrypt(self, plaintext: bytes) -> dict:
        if not isinstance(plaintext, bytes):
            raise RatchetError("plaintext must be bytes")
        message_key, self.send_chain = _chain_step(self.send_chain)
        header = {
            "protocol": "ocw-agent-double-ratchet", "version": 1,
            "session_id": self.session_id, "sender_one_id": self.local_one_id,
            "recipient_one_id": self.remote_one_id,
            "sender_device_id": self.local_device_id, "recipient_device_id": self.remote_device_id,
            "dh": _b64e(_raw_public(self.local_dh.public_key())),
            "pn": self.pn, "n": self.ns, "nonce": _b64e(secrets.token_bytes(12)),
        }
        aad = rfc8785.dumps(header)
        ciphertext = ChaCha20Poly1305(message_key).encrypt(
            _b64d(header["nonce"]), plaintext, aad)
        unsigned = {**header, "ciphertext": _b64e(ciphertext)}
        signature = self.signing_key.sign(RATCHET_DOMAIN + rfc8785.dumps(unsigned))
        self.ns += 1
        return {**unsigned, "signature": _b64e(signature)}

    def decrypt(self, envelope: Mapping[str, Any]) -> bytes:
        required = {"protocol", "version", "session_id", "sender_one_id", "recipient_one_id",
                    "sender_device_id", "recipient_device_id",
                    "dh", "pn", "n", "nonce", "ciphertext", "signature"}
        if not isinstance(envelope, Mapping) or set(envelope) != required:
            raise RatchetError("malformed ratchet envelope")
        if (envelope["protocol"] != "ocw-agent-double-ratchet" or envelope["version"] != 1
                or envelope["session_id"] != self.session_id
                or envelope["sender_one_id"] != self.remote_one_id
                or envelope["recipient_one_id"] != self.local_one_id
                or envelope["sender_device_id"] != self.remote_device_id
                or envelope["recipient_device_id"] != self.local_device_id):
            raise RatchetError("ratchet envelope identity/session mismatch")
        try:
            unsigned = {k: v for k, v in envelope.items() if k != "signature"}
            self.peer_signing_key.verify(_b64d(envelope["signature"]),
                                         RATCHET_DOMAIN + rfc8785.dumps(unsigned))
            remote_key = _b64d(envelope["dh"])
            if len(remote_key) != 32:
                raise RatchetError("invalid remote ratchet public key")
            n, pn = envelope["n"], envelope["pn"]
            if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (n, pn)):
                raise RatchetError("invalid ratchet counters")
            skipped_id = f"{_b64e(remote_key)}:{n}"
            if skipped_id in self.skipped:
                message_key = self.skipped.pop(skipped_id)
            else:
                if self.remote_dh_public is None:
                    self.remote_dh_public = remote_key
                elif remote_key != self.remote_dh_public:
                    self._skip_until(pn, self.remote_dh_public)
                    self._dh_ratchet(remote_key)
                self._skip_until(n, remote_key)
                message_key, self.recv_chain = _chain_step(self.recv_chain)
                self.nr += 1
            header = {k: envelope[k] for k in (
                "protocol", "version", "session_id", "sender_one_id", "recipient_one_id",
                "sender_device_id", "recipient_device_id", "dh", "pn", "n", "nonce")}
            nonce = _b64d(envelope["nonce"])
            if len(nonce) != 12:
                raise RatchetError("invalid ratchet nonce")
            return ChaCha20Poly1305(message_key).decrypt(
                nonce, _b64d(envelope["ciphertext"]), rfc8785.dumps(header))
        except InvalidSignature as exc:
            raise RatchetError("sender signature verification failed") from exc
        except InvalidTag as exc:
            raise RatchetError("ratchet authentication failed") from exc
        except RatchetError:
            raise
        except Exception as exc:
            raise RatchetError("invalid ratchet envelope") from exc

    def export_encrypted_state(self, passphrase: str) -> dict:
        if not isinstance(passphrase, str) or len(passphrase) < 14:
            raise RatchetError("state passphrase must contain at least 14 characters")
        state = {
            "session_id": self.session_id, "local_one_id": self.local_one_id,
            "remote_one_id": self.remote_one_id, "role": self.role,
            "local_device_id": self.local_device_id, "remote_device_id": self.remote_device_id,
            "root_key": _b64e(self.root_key), "send_chain": _b64e(self.send_chain),
            "recv_chain": _b64e(self.recv_chain), "local_dh_private": _b64e(_raw_private(self.local_dh)),
            "remote_dh_public": _b64e(self.remote_dh_public) if self.remote_dh_public else None,
            "ns": self.ns, "nr": self.nr, "pn": self.pn,
            "skipped": {k: _b64e(v) for k, v in self.skipped.items()},
        }
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())
        ciphertext = ChaCha20Poly1305(key).encrypt(
            nonce, rfc8785.dumps(state), STATE_DOMAIN + self.session_id.encode())
        return {"protocol": "ocw-agent-ratchet-state", "version": 1,
                "session_id": self.session_id, "salt": _b64e(salt),
                "nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}

    @classmethod
    def restore_encrypted_state(cls, backup: Mapping[str, Any], passphrase: str,
                                signing_key: Ed25519PrivateKey,
                                peer_signing_key: Ed25519PublicKey, max_skip: int = 256):
        required = {"protocol", "version", "session_id", "salt", "nonce", "ciphertext"}
        if not isinstance(backup, Mapping) or set(backup) != required or backup.get("protocol") != "ocw-agent-ratchet-state" or backup.get("version") != 1:
            raise RatchetError("invalid ratchet state backup")
        if not isinstance(passphrase, str) or len(passphrase) < 14:
            raise RatchetError("invalid state passphrase")
        try:
            salt, nonce = _b64d(backup["salt"]), _b64d(backup["nonce"])
            if len(salt) != 16 or len(nonce) != 12:
                raise RatchetError("invalid state backup parameters")
            key = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode())
            raw = ChaCha20Poly1305(key).decrypt(
                nonce, _b64d(backup["ciphertext"]), STATE_DOMAIN + backup["session_id"].encode())
            state = json.loads(raw)
            session = cls(session_id=state["session_id"], local_one_id=state["local_one_id"],
                remote_one_id=state["remote_one_id"], role=state["role"],
                root_key=_b64d(state["root_key"]), send_chain=_b64d(state["send_chain"]),
                recv_chain=_b64d(state["recv_chain"]),
                local_dh=X25519PrivateKey.from_private_bytes(_b64d(state["local_dh_private"])),
                remote_dh_public=_b64d(state["remote_dh_public"]) if state["remote_dh_public"] else None,
                signing_key=signing_key, peer_signing_key=peer_signing_key, max_skip=max_skip,
                local_device_id=state.get("local_device_id"),
                remote_device_id=state.get("remote_device_id"))
            if session.session_id != backup["session_id"]:
                raise RatchetError("ratchet backup session mismatch")
            session.ns, session.nr, session.pn = state["ns"], state["nr"], state["pn"]
            session.skipped = {k: _b64d(v) for k, v in state["skipped"].items()}
            if any(isinstance(v, bool) or not isinstance(v, int) or v < 0
                   for v in (session.ns, session.nr, session.pn)) or len(session.skipped) > max_skip:
                raise RatchetError("invalid ratchet backup counters")
            return session
        except InvalidTag as exc:
            raise RatchetError("wrong passphrase or damaged ratchet backup") from exc
        except RatchetError:
            raise
        except Exception as exc:
            raise RatchetError("invalid ratchet state backup") from exc


def create_device_credential(identity_document: Mapping[str, Any],
                             controller_key: Ed25519PrivateKey,
                             device_signing_public_key: Ed25519PublicKey,
                             device_id: str, label: str) -> dict:
    if not verify_one_id(identity_document):
        raise RatchetError("valid ONE ID is required")
    if not isinstance(device_id, str) or not device_id or len(device_id) > 128:
        raise RatchetError("invalid device ID")
    if not isinstance(label, str) or not label or len(label) > 128:
        raise RatchetError("invalid device label")
    if _public_key_from_text(identity_document["controller"]["public_key"]).public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw) != controller_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw):
        raise RatchetError("controller key does not match ONE ID")
    unsigned = {"protocol": "ocw-one-id-device", "version": 1,
                "one_id": identity_document["one_id"], "device_id": device_id,
                "label": label, "device_signing_public_key": _b64e(_raw_public(device_signing_public_key)),
                "created_at": int(time.time())}
    return {**unsigned, "controller_signature": _b64e(
        controller_key.sign(DEVICE_DOMAIN + rfc8785.dumps(unsigned)))}


def verify_device_credential(credential: Mapping[str, Any],
                             identity_document: Mapping[str, Any]) -> bool:
    required = {"protocol", "version", "one_id", "device_id", "label",
                "device_signing_public_key", "created_at", "controller_signature"}
    if not isinstance(credential, Mapping) or set(credential) != required:
        return False
    if not verify_one_id(identity_document) or credential.get("one_id") != identity_document.get("one_id"):
        return False
    if credential.get("protocol") != "ocw-one-id-device" or credential.get("version") != 1:
        return False
    try:
        if len(_b64d(credential["device_signing_public_key"])) != 32:
            return False
        _public_key_from_text(identity_document["controller"]["public_key"]).verify(
            _b64d(credential["controller_signature"]),
            DEVICE_DOMAIN + rfc8785.dumps({k: v for k, v in credential.items()
                                           if k != "controller_signature"}))
        return True
    except Exception:
        return False


def create_device_revocation(identity_document: Mapping[str, Any],
                            controller_key: Ed25519PrivateKey,
                            device_id: str) -> dict:
    if not verify_one_id(identity_document):
        raise RatchetError("valid ONE ID is required")
    if not isinstance(device_id, str) or not device_id:
        raise RatchetError("invalid device ID")
    expected = _public_key_from_text(identity_document["controller"]["public_key"]).public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    actual = controller_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if expected != actual:
        raise RatchetError("controller key does not match ONE ID")
    unsigned = {"protocol": "ocw-one-id-device-revocation", "version": 1,
                "one_id": identity_document["one_id"], "device_id": device_id,
                "revoked_at": int(time.time()), "revocation_id": _b64e(secrets.token_bytes(16))}
    return {**unsigned, "controller_signature": _b64e(
        controller_key.sign(DEVICE_DOMAIN + b"REVOKE" + rfc8785.dumps(unsigned)))}


def verify_device_revocation(revocation: Mapping[str, Any],
                             identity_document: Mapping[str, Any]) -> bool:
    required = {"protocol", "version", "one_id", "device_id", "revoked_at",
                "revocation_id", "controller_signature"}
    if not isinstance(revocation, Mapping) or set(revocation) != required:
        return False
    if not verify_one_id(identity_document) or revocation.get("one_id") != identity_document.get("one_id"):
        return False
    if revocation.get("protocol") != "ocw-one-id-device-revocation" or revocation.get("version") != 1:
        return False
    try:
        _public_key_from_text(identity_document["controller"]["public_key"]).verify(
            _b64d(revocation["controller_signature"]),
            DEVICE_DOMAIN + b"REVOKE" + rfc8785.dumps(
                {k: v for k, v in revocation.items() if k != "controller_signature"}))
        return True
    except Exception:
        return False


class OneIDDeviceRegistry:
    """Local durable device registry; global revocation needs BFT replication."""

    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS devices(
                one_id TEXT NOT NULL, device_id TEXT NOT NULL, credential_json TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(one_id,device_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS device_revocations(
                one_id TEXT NOT NULL, device_id TEXT NOT NULL, revocation_id TEXT NOT NULL,
                revocation_json TEXT NOT NULL, PRIMARY KEY(one_id,device_id))""")

    def enroll(self, credential: Mapping[str, Any], identity_document: Mapping[str, Any]) -> dict:
        if not verify_device_credential(credential, identity_document):
            raise RatchetError("invalid controller-signed device credential")
        with sqlite3.connect(self.path) as db:
            revoked = db.execute("SELECT 1 FROM device_revocations WHERE one_id=? AND device_id=?",
                                 (credential["one_id"], credential["device_id"])).fetchone()
            if revoked:
                raise RatchetError("device has a recorded revocation and cannot be re-enrolled")
            row = db.execute("SELECT credential_json FROM devices WHERE one_id=? AND device_id=?",
                             (credential["one_id"], credential["device_id"])).fetchone()
            encoded = rfc8785.dumps(dict(credential)).decode()
            if row and row[0] != encoded:
                raise RatchetError("device ID already enrolled with different credential")
            db.execute("INSERT OR IGNORE INTO devices(one_id,device_id,credential_json) VALUES(?,?,?)",
                       (credential["one_id"], credential["device_id"], encoded))
            db.commit()
        return {"one_id": credential["one_id"], "device_id": credential["device_id"], "enrolled": True}

    def revoke(self, revocation: Mapping[str, Any],
               identity_document: Mapping[str, Any]) -> bool:
        if not verify_device_revocation(revocation, identity_document):
            raise RatchetError("invalid controller-signed device revocation")
        encoded = rfc8785.dumps(dict(revocation)).decode()
        with sqlite3.connect(self.path) as db:
            db.execute("""INSERT OR IGNORE INTO device_revocations
                VALUES(?,?,?,?)""", (revocation["one_id"], revocation["device_id"],
                                      revocation["revocation_id"], encoded))
            db.execute("UPDATE devices SET revoked=1 WHERE one_id=? AND device_id=?",
                       (revocation["one_id"], revocation["device_id"]))
            db.commit()
            return True

    def is_active(self, credential: Mapping[str, Any], identity_document: Mapping[str, Any]) -> bool:
        if not verify_device_credential(credential, identity_document):
            return False
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT credential_json,revoked FROM devices WHERE one_id=? AND device_id=?",
                             (credential["one_id"], credential["device_id"])).fetchone()
            revoked = db.execute("SELECT 1 FROM device_revocations WHERE one_id=? AND device_id=?",
                                 (credential["one_id"], credential["device_id"])).fetchone()
        return bool(row and not revoked and row[0] == rfc8785.dumps(dict(credential)).decode() and row[1] == 0)
