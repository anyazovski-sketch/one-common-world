"""Authenticated X3DH-style asynchronous prekey establishment for ONE ID.

This is an OCW protocol profile, not Signal wire compatibility. The bundle is
controller-signed and binds static X25519 identity, signed prekey and one-time
prekeys to a verified ONE ID document. Callers must obtain the identity from a
fresh BFT registry and atomically consume one-time prekeys at the recipient.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .one_id import verify_one_id, _public_key_from_text

BUNDLE_DOMAIN = b"OCW-ONE-MESSENGER-X3DH-BUNDLE-V1\\n"
SPK_DOMAIN = b"OCW-ONE-MESSENGER-X3DH-SPK-V1\\n"
HANDSHAKE_DOMAIN = b"OCW-ONE-MESSENGER-X3DH-HANDSHAKE-V1\\n"
KDF_DOMAIN = b"OCW-ONE-MESSENGER-X3DH-ROOT-V1\\n"


class PrekeyError(ValueError):
    """Invalid or unsafe initial key agreement."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str):
        raise PrekeyError("binary value must be base64url text")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except Exception as exc:
        raise PrekeyError("invalid base64url value") from exc
    if _b64e(raw) != value:
        raise PrekeyError("non-canonical base64url value")
    return raw


def _pub(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)


def _controller_matches(identity: Mapping[str, Any], key: Ed25519PrivateKey) -> bool:
    if not verify_one_id(identity):
        return False
    expected = _public_key_from_text(identity["controller"]["public_key"])
    actual = key.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw)
    return actual == expected.public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw)


def create_prekey_bundle(identity: Mapping[str, Any],
                         controller_key: Ed25519PrivateKey,
                         identity_dh_key: X25519PrivateKey,
                         signed_prekey: X25519PrivateKey | None = None,
                         one_time_prekeys: Mapping[str, X25519PrivateKey] | None = None,
                         revision: int = 1) -> dict:
    """Create public prekeys; caller retains every private key locally."""
    if not _controller_matches(identity, controller_key):
        raise PrekeyError("valid ONE ID controller key is required")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise PrekeyError("revision must be a positive integer")
    spk = signed_prekey or X25519PrivateKey.generate()
    opks = dict(one_time_prekeys or {})
    if len(opks) > 100 or any(not isinstance(k, str) or not k or len(k) > 128
                              or not isinstance(v, X25519PrivateKey)
                              for k, v in opks.items()):
        raise PrekeyError("one-time prekeys must contain at most 100 named X25519 keys")
    unsigned_spk = {"one_id": identity["one_id"], "revision": revision,
                    "key_id": "spk-" + _b64e(secrets.token_bytes(12)),
                    "public_key": _b64e(_pub(spk))}
    spk_record = {**unsigned_spk, "signature": _b64e(
        controller_key.sign(SPK_DOMAIN + rfc8785.dumps(unsigned_spk)))}
    unsigned = {
        "protocol": "ocw-one-messenger-prekey-bundle", "version": 1,
        "claim_protocol": "ocw-bft-prekey-claims-v1",
        "one_id": identity["one_id"], "revision": revision,
        "identity_key": _b64e(_pub(identity_dh_key)),
        "signed_prekey": spk_record,
        "one_time_prekeys": [{"key_id": key_id, "public_key": _b64e(_pub(key))}
                             for key_id, key in sorted(opks.items())],
    }
    return {**unsigned, "bundle_signature": _b64e(
        controller_key.sign(BUNDLE_DOMAIN + rfc8785.dumps(unsigned)))}


def verify_prekey_bundle(bundle: Mapping[str, Any],
                         identity: Mapping[str, Any]) -> bool:
    required = {"protocol", "version", "one_id", "revision", "identity_key",
                "signed_prekey", "one_time_prekeys", "bundle_signature"}
    allowed = required | {"claim_protocol"}
    if not isinstance(bundle, Mapping) or not required.issubset(bundle) or not set(bundle).issubset(allowed):
        return False
    if "claim_protocol" in bundle and bundle["claim_protocol"] != "ocw-bft-prekey-claims-v1":
        return False
    if not verify_one_id(identity) or bundle.get("one_id") != identity.get("one_id"):
        return False
    if bundle.get("protocol") != "ocw-one-messenger-prekey-bundle" or bundle.get("version") != 1:
        return False
    revision = bundle.get("revision")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        return False
    try:
        if len(_b64d(bundle["identity_key"])) != 32:
            return False
        spk = bundle["signed_prekey"]
        if not isinstance(spk, Mapping) or set(spk) != {"one_id", "revision", "key_id", "public_key", "signature"}:
            return False
        if spk["one_id"] != bundle["one_id"] or spk["revision"] != revision:
            return False
        if not isinstance(spk["key_id"], str) or not spk["key_id"] or len(_b64d(spk["public_key"])) != 32:
            return False
        controller = _public_key_from_text(identity["controller"]["public_key"])
        spk_unsigned = {k: v for k, v in spk.items() if k != "signature"}
        controller.verify(_b64d(spk["signature"]), SPK_DOMAIN + rfc8785.dumps(spk_unsigned))
        opks = bundle["one_time_prekeys"]
        if not isinstance(opks, list) or len(opks) > 100:
            return False
        ids = set()
        for item in opks:
            if not isinstance(item, Mapping) or set(item) != {"key_id", "public_key"}:
                return False
            if not isinstance(item["key_id"], str) or not item["key_id"] or item["key_id"] in ids:
                return False
            ids.add(item["key_id"])
            if len(_b64d(item["public_key"])) != 32:
                return False
        unsigned = {k: v for k, v in bundle.items() if k != "bundle_signature"}
        controller.verify(_b64d(bundle["bundle_signature"]), BUNDLE_DOMAIN + rfc8785.dumps(unsigned))
        return True
    except Exception:
        return False


def _derive(parts: list[bytes], session_id: str, initiator_one_id: str,
            responder_one_id: str) -> bytes:
    if not isinstance(session_id, str) or not session_id or len(session_id) > 256:
        raise PrekeyError("invalid session ID")
    if any(len(part) != 32 for part in parts):
        raise PrekeyError("X25519 agreement returned an invalid secret")
    context = rfc8785.dumps({"session_id": session_id, "initiator": initiator_one_id,
                             "responder": responder_one_id, "version": 1})
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=hashlib.sha256(context).digest(),
                info=KDF_DOMAIN + b"".join(parts)).derive(b"".join(parts))


def initiate_prekey_handshake(local_identity: Mapping[str, Any],
                              local_controller_key: Ed25519PrivateKey,
                              local_identity_dh_key: X25519PrivateKey,
                              remote_identity: Mapping[str, Any],
                              remote_bundle: Mapping[str, Any],
                              session_id: str,
                              one_time_prekey_id: str | None = None) -> tuple[dict, bytes, X25519PrivateKey]:
    """Initiator side. Returns signed transcript, root secret and ephemeral private key."""
    if (not _controller_matches(local_identity, local_controller_key)
            or not verify_prekey_bundle(remote_bundle, remote_identity)):
        raise PrekeyError("valid local controller and signed remote prekeys are required")
    if _pub(local_identity_dh_key) == b"":
        raise PrekeyError("invalid local identity DH key")
    opks = {item["key_id"]: item["public_key"] for item in remote_bundle["one_time_prekeys"]}
    if one_time_prekey_id is not None and one_time_prekey_id not in opks:
        raise PrekeyError("requested one-time prekey is unavailable")
    selected = one_time_prekey_id or (sorted(opks)[0] if opks else None)
    ephemeral = X25519PrivateKey.generate()
    remote_ik = X25519PublicKey.from_public_bytes(_b64d(remote_bundle["identity_key"]))
    remote_spk = X25519PublicKey.from_public_bytes(_b64d(remote_bundle["signed_prekey"]["public_key"]))
    dh_parts = [local_identity_dh_key.exchange(remote_spk),
                ephemeral.exchange(remote_ik), ephemeral.exchange(remote_spk)]
    if selected is not None:
        dh_parts.append(ephemeral.exchange(X25519PublicKey.from_public_bytes(_b64d(opks[selected]))))
    secret = _derive(dh_parts, session_id, local_identity["one_id"], remote_identity["one_id"])
    transcript = {
        "protocol": "ocw-one-messenger-x3dh-handshake", "version": 1,
        "session_id": session_id, "initiator_one_id": local_identity["one_id"],
        "responder_one_id": remote_identity["one_id"],
        "responder_bundle_revision": remote_bundle["revision"],
        "responder_signed_prekey_id": remote_bundle["signed_prekey"]["key_id"],
        "responder_one_time_prekey_id": selected,
        "initiator_ephemeral_key": _b64e(_pub(ephemeral)),
        "initiator_identity_key": _b64e(_pub(local_identity_dh_key)),
    }
    transcript["initiator_signature"] = _b64e(
        local_controller_key.sign(HANDSHAKE_DOMAIN + rfc8785.dumps(transcript)))
    return transcript, secret, ephemeral


def respond_prekey_handshake(transcript: Mapping[str, Any],
                             local_identity: Mapping[str, Any],
                             local_signed_prekey: X25519PrivateKey,
                             local_identity_dh_key: X25519PrivateKey,
                             local_one_time_prekeys: Mapping[str, X25519PrivateKey],
                             remote_identity: Mapping[str, Any],
                             remote_bundle: Mapping[str, Any]) -> bytes:
    """Responder side. Caller must atomically consume the selected one-time prekey."""
    required = {"protocol", "version", "session_id", "initiator_one_id",
                "responder_one_id", "responder_bundle_revision",
                "responder_signed_prekey_id", "responder_one_time_prekey_id",
                "initiator_ephemeral_key", "initiator_identity_key", "initiator_signature"}
    if not isinstance(transcript, Mapping) or set(transcript) != required:
        raise PrekeyError("malformed X3DH handshake transcript")
    if not verify_one_id(local_identity) or not verify_one_id(remote_identity):
        raise PrekeyError("current ONE ID documents are required")
    if (transcript["protocol"] != "ocw-one-messenger-x3dh-handshake"
            or transcript["version"] != 1
            or transcript["initiator_one_id"] != remote_identity["one_id"]
            or transcript["responder_one_id"] != local_identity["one_id"]
            or transcript["responder_bundle_revision"] != remote_bundle.get("revision")
            or not verify_prekey_bundle(remote_bundle, local_identity)
            or not verify_prekey_bundle(remote_bundle, local_identity)):
        raise PrekeyError("handshake identity or prekey bundle binding failed")
    spk = remote_bundle["signed_prekey"]
    if transcript["responder_signed_prekey_id"] != spk["key_id"]:
        raise PrekeyError("handshake references a different signed prekey")
    selected = transcript["responder_one_time_prekey_id"]
    if selected is not None and (not isinstance(selected, str) or selected not in local_one_time_prekeys):
        raise PrekeyError("one-time prekey is missing or already consumed")
    unsigned_transcript = {k: v for k, v in transcript.items() if k != "initiator_signature"}
    try:
        _public_key_from_text(remote_identity["controller"]["public_key"]).verify(
            _b64d(transcript["initiator_signature"]),
            HANDSHAKE_DOMAIN + rfc8785.dumps(unsigned_transcript))
    except Exception as exc:
        raise PrekeyError("initiator handshake signature verification failed") from exc
    ephemeral = X25519PublicKey.from_public_bytes(_b64d(transcript["initiator_ephemeral_key"]))
    initiator_ik = X25519PublicKey.from_public_bytes(_b64d(transcript["initiator_identity_key"]))
    parts = [local_signed_prekey.exchange(initiator_ik),
             local_identity_dh_key.exchange(ephemeral),
             local_signed_prekey.exchange(ephemeral)]
    if selected is not None:
        parts.append(local_one_time_prekeys[selected].exchange(ephemeral))
    return _derive(parts, transcript["session_id"], remote_identity["one_id"], local_identity["one_id"])




def initialize_double_ratchet(shared_secret: bytes, session_id: str,
                              local_one_id: str, remote_one_id: str, role: str,
                              signing_key: Ed25519PrivateKey,
                              peer_signing_key: Ed25519PublicKey):
    """Turn a verified X3DH result into the existing pairwise Double Ratchet."""
    from .agent_double_ratchet import DoubleRatchetSession
    if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
        raise PrekeyError("verified X3DH root secret must be exactly 32 bytes")
    try:
        return DoubleRatchetSession.initialize(
            shared_secret, session_id, local_one_id, remote_one_id, role,
            signing_key, peer_signing_key)
    except Exception as exc:
        raise PrekeyError("cannot initialize Double Ratchet from X3DH result") from exc


def encrypt_and_enqueue(ratchet, delivery_node, stream_id: str,
                        plaintext: bytes) -> dict:
    """Encrypt first, then durably enqueue only the ratchet envelope for P2P delivery."""
    if not isinstance(stream_id, str) or not stream_id or len(stream_id) > 256:
        raise PrekeyError("invalid delivery stream ID")
    envelope = ratchet.encrypt(plaintext)
    message_id = f"{envelope['session_id']}:{envelope['sender_one_id']}:{envelope['n']}"
    try:
        stored = delivery_node.enqueue_agent_message(
            envelope["sender_one_id"], stream_id, message_id, envelope)
    except Exception as exc:
        raise PrekeyError("encrypted message could not be durably queued") from exc
    return {"envelope": envelope, "delivery": stored, "queued": True}


PREKEY_CLAIM_DOMAIN = b"OCW-ONE-MESSENGER-PREKEY-CLAIM-V1\\n"


def create_prekey_claim_request(requester_identity: Mapping[str, Any],
                                requester_controller_key: Ed25519PrivateKey,
                                target_one_id: str, revision: int,
                                key_id: str, claim_id: str) -> dict:
    """Sign an idempotent request to atomically consume a recipient one-time prekey."""
    if not _controller_matches(requester_identity, requester_controller_key):
        raise PrekeyError("requester controller key does not match ONE ID")
    if (not isinstance(target_one_id, str) or not target_one_id or len(target_one_id) > 256
            or isinstance(revision, bool) or not isinstance(revision, int) or revision < 1
            or not isinstance(key_id, str) or not key_id or len(key_id) > 128
            or not isinstance(claim_id, str) or not 16 <= len(claim_id) <= 128):
        raise PrekeyError("invalid prekey claim request")
    statement = {"one_id": target_one_id, "revision": revision, "key_id": key_id,
                 "claim_id": claim_id, "requester_one_id": requester_identity["one_id"]}
    return {"one_id": target_one_id, "revision": revision, "key_id": key_id,
            "claim_id": claim_id, "requester_identity": dict(requester_identity),
            "request_signature": _b64e(requester_controller_key.sign(
                PREKEY_CLAIM_DOMAIN + rfc8785.dumps(statement)))}
