"""Read-only browser API backed by a live P2PNode BFT freshness check."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Mapping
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



class IdentityLoginService:
    """Short-lived challenge/response authentication for registered ONE IDs.

    Session state and request nonces are applied from the validator BFT commit
    stream. Local SQLite is only a deterministic per-node materialized view; it
    is never authoritative without a fresh BFT quorum.
    """
    DOMAIN = b"OCW-ONE-ID-LOGIN-V1\n"

    def __init__(self, registry, challenge_ttl: int = 120, session_ttl: int = 900,
                 freshness_provider: Callable[[], dict[str, Any]] | None = None,
                 session_store=None):
        import time
        import secrets
        if registry is None or not callable(getattr(registry, "get_current", None)):
            raise ValueError("identity registry must expose get_current(one_id)")
        self.registry = registry
        self.freshness_provider = freshness_provider
        self.session_store = session_store
        self.challenge_ttl = challenge_ttl
        self.session_ttl = session_ttl
        self._lock = threading.Lock()
        self._challenges = {}
        self._sessions = {}
        self._time = time
        self._secrets = secrets

    @staticmethod
    def _decode_signature(value: str) -> bytes:
        import base64
        if not isinstance(value, str) or not value or "=" in value:
            raise ValueError("invalid signature encoding")
        try:
            raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
        except Exception as exc:
            raise ValueError("invalid signature encoding") from exc
        if len(raw) != 64 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
            raise ValueError("invalid signature encoding")
        return raw

    def create_challenge(self, one_id: str) -> dict[str, Any]:
        import rfc8785
        if self.freshness_provider is not None:
            freshness = self.freshness_provider()
            if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
                raise RuntimeError("fresh BFT quorum is required before login")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from .one_id import _b64d, _b64e, verify_one_id
        if not isinstance(one_id, str) or not 4 <= len(one_id) <= 128:
            raise ValueError("invalid ONE ID")
        document = self.registry.get_current(one_id)
        if not isinstance(document, dict) or not verify_one_id(document, expected_one_id=one_id):
            raise LookupError("identity_not_available")
        controller = document.get("controller", {})
        controller_public_key = controller.get("public_key", "")
        public_key = Ed25519PublicKey.from_public_bytes(_b64d(controller_public_key, 32))
        now = int(self._time.time())
        challenge_id = self._secrets.token_urlsafe(24)
        challenge = {
            "domain": "OCW-ONE-ID-LOGIN-V1",
            "one_id": one_id,
            "nonce": self._secrets.token_urlsafe(32),
            "issued_at": now,
            "expires_at": now + self.challenge_ttl,
        }
        with self._lock:
            self._purge_locked(now)
            self._challenges[challenge_id] = (challenge, public_key, controller_public_key)
        return {"challenge_id": challenge_id, "challenge": challenge}

    def verify_challenge(self, challenge_id: str, signature: str) -> dict[str, Any]:
        import hashlib
        import rfc8785
        from cryptography.exceptions import InvalidSignature
        if not isinstance(challenge_id, str) or not isinstance(signature, str):
            raise ValueError("challenge_id and signature are required")
        now = int(self._time.time())
        with self._lock:
            self._purge_locked(now)
            item = self._challenges.pop(challenge_id, None)
        if item is None:
            raise LookupError("challenge_expired_or_unknown")
        challenge, public_key, challenged_controller_public_key = item
        try:
            public_key.verify(self._decode_signature(signature), self.DOMAIN + rfc8785.dumps(challenge))
        except (InvalidSignature, ValueError) as exc:
            raise PermissionError("invalid_identity_proof") from exc
        current_document = self.registry.get_current(challenge["one_id"])
        from .one_id import verify_one_id
        if (not isinstance(current_document, dict)
                or not verify_one_id(current_document, expected_one_id=challenge["one_id"])
                or current_document.get("controller", {}).get("public_key")
                != challenged_controller_public_key):
            raise PermissionError("identity_controller_changed")
        token = self._secrets.token_urlsafe(32)
        expires_at = now + self.session_ttl
        token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
        if self.session_store is not None:
            self.session_store.create_session(
                token_hash, challenge["one_id"], expires_at,
                controller_public_key=challenged_controller_public_key,
                challenge=challenge, controller_signature=signature)
        else:
            with self._lock:
                self._sessions[token_hash] = (challenge["one_id"], expires_at)
        return {
            "authenticated": True,
            "one_id": challenge["one_id"],
            "access_token": token,
            "token_type": "Bearer",
            "expires_at": expires_at,
            "session_persistence": (
                "bft_replicated" if getattr(self.session_store, "consensus_backed", False)
                else "durable_local" if self.session_store is not None else "process_local"
            ),
        }

    REQUEST_DOMAIN = b"OCW-ONE-ID-REQUEST-V1\n"
    REVOKE_DOMAIN = b"OCW-ONE-ID-SESSION-REVOKE-V1\n"

    def verify_signed_request(self, one_id: str, method: str, path: str,
                              body: Mapping[str, Any], timestamp: int,
                              nonce: str, signature: str) -> dict[str, Any]:
        import hashlib
        import rfc8785
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from .one_id import _b64d, _b64e, verify_one_id

        if self.freshness_provider is not None:
            freshness = self.freshness_provider()
            if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
                raise RuntimeError("fresh BFT quorum is required for signed requests")
        now = int(self._time.time())
        if (not isinstance(timestamp, int) or isinstance(timestamp, bool)
                or abs(now - timestamp) > 60):
            raise PermissionError("signed request timestamp is outside the allowed window")
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            raise ValueError("signed request nonce is invalid")
        if not isinstance(method, str) or method != method.upper() or method not in {
                "GET", "POST", "PUT", "PATCH", "DELETE"}:
            raise ValueError("signed request method is invalid")
        if not isinstance(path, str) or not path.startswith("/v1/") or "?" in path or "#" in path:
            raise ValueError("signed request path is invalid")
        if not isinstance(body, Mapping):
            raise ValueError("signed request body must be an object")

        document = self.registry.get_current(one_id)
        if not isinstance(document, dict) or not verify_one_id(document, expected_one_id=one_id):
            raise LookupError("identity_not_available")
        public_key = Ed25519PublicKey.from_public_bytes(
            _b64d(document["controller"]["public_key"], 32))
        body_hash = _b64e(hashlib.sha256(rfc8785.dumps(dict(body))).digest())
        signed = {
            "one_id": one_id,
            "method": method,
            "path": path,
            "body_sha256": body_hash,
            "timestamp": timestamp,
            "nonce": nonce,
        }
        try:
            public_key.verify(
                self._decode_signature(signature),
                self.REQUEST_DOMAIN + rfc8785.dumps(signed),
            )
        except (InvalidSignature, ValueError) as exc:
            raise PermissionError("invalid_signed_request") from exc

        if self.session_store is not None:
            if not self.session_store.consume_nonce(
                    one_id, nonce, timestamp + 120, timestamp,
                    request_envelope=signed, signature=signature):
                raise PermissionError("signed_request_replay")
        else:
            replay_key = (one_id, nonce)
            with self._lock:
                self._request_nonces = {
                    item: expiry for item, expiry in getattr(self, "_request_nonces", {}).items()
                    if expiry > now
                }
                if replay_key in self._request_nonces:
                    raise PermissionError("signed_request_replay")
                if len(self._request_nonces) >= 100000:
                    raise RuntimeError("signed request replay cache is full")
                self._request_nonces[replay_key] = now + 120
        return signed

    def authenticate(self, token: str) -> str | None:
        import hashlib
        if not isinstance(token, str) or not token:
            return None
        if self.freshness_provider is not None:
            try:
                freshness = self.freshness_provider()
            except Exception:
                return None
            if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
                return None
        now = int(self._time.time())
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if self.session_store is not None:
            return self.session_store.get_session(digest, now)
        with self._lock:
            self._purge_locked(now)
            session = self._sessions.get(digest)
        return session[0] if session else None

    def revoke(self, token: str, statement: Mapping[str, Any] | None = None,
               signature: str | None = None) -> bool:
        import hashlib
        import rfc8785
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        if not isinstance(token, str) or not token:
            return False
        one_id = self.authenticate(token)
        if one_id is None:
            return False
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if self.session_store is not None and getattr(self.session_store, "consensus_backed", False):
            if (not isinstance(statement, Mapping)
                    or set(statement) != {"one_id", "token_hash", "timestamp", "nonce"}
                    or statement.get("one_id") != one_id
                    or statement.get("token_hash") != digest
                    or isinstance(statement.get("timestamp"), bool)
                    or not isinstance(statement.get("timestamp"), int)
                    or abs(int(self._time.time()) - statement["timestamp"]) > 60
                    or not isinstance(statement.get("nonce"), str)
                    or not 16 <= len(statement["nonce"]) <= 128):
                raise PermissionError("invalid_session_revocation_proof")
            document = self.registry.get_current(one_id)
            from .one_id import _b64d, verify_one_id
            if not isinstance(document, dict) or not verify_one_id(document, expected_one_id=one_id):
                raise PermissionError("identity_not_available")
            try:
                public_key = Ed25519PublicKey.from_public_bytes(
                    _b64d(document["controller"]["public_key"], 32))
                public_key.verify(
                    self._decode_signature(signature),
                    self.REVOKE_DOMAIN + rfc8785.dumps(dict(statement)))
            except (InvalidSignature, ValueError, TypeError, KeyError) as exc:
                raise PermissionError("invalid_session_revocation_signature") from exc
            return self.session_store.revoke_session(
                digest, one_id=one_id, statement=statement, signature=signature)
        if self.session_store is not None:
            return self.session_store.revoke_session(digest)
        with self._lock:
            return self._sessions.pop(digest, None) is not None

    def _purge_locked(self, now: int) -> None:
        self._challenges = {
            key: value for key, value in self._challenges.items()
            if value[0]["expires_at"] > now
        }
        self._sessions = {
            key: value for key, value in self._sessions.items()
            if value[1] > now
        }



class BFTSocialContentService:
    """ONE ID-authenticated social API over the node's BFT-finalized projection."""
    def __init__(self,node,loop,freshness_provider):
        self.node=node
        self.loop=loop
        self.freshness_provider=freshness_provider
    def _fresh(self):
        freshness=self.freshness_provider()
        if not isinstance(freshness,Mapping) or freshness.get("fresh") is not True:
            raise RuntimeError("fresh BFT quorum is required for social content")
    def _run(self,coroutine,timeout=45):
        return asyncio.run_coroutine_threadsafe(coroutine,self.loop).result(timeout=timeout)
    def publish(self,one_id,event):
        import secrets
        self._fresh()
        identity=self.node.registry.get_current(one_id)
        if not isinstance(identity,Mapping) or event.get("author_one_id")!=one_id:
            raise PermissionError("social event must belong to authenticated current ONE ID")
        kind=event.get("kind")
        operation={"post":"social.post.publish","repost":"social.post.repost","profile":"social.profile.update","community_create":"community.create","community_member":"community.membership","community_post":"community.post.publish"}.get(kind)
        if operation is None:
            raise ValueError("unsupported social event kind")
        command={"operation":operation,"command_id":secrets.token_urlsafe(24),
                 "event":dict(event),"identity_document":dict(identity)}
        return self._run(self.node.submit_social_content_command(command))
    def feed(self,limit=50,before_height=None):
        self._fresh()
        return {"items":self.node.social_content_registry.feed(limit,before_height),
                "source":"bft_finalized_social_projection"}
    def profile(self,one_id):
        self._fresh()
        identity=self.node.registry.get_current(one_id)
        if not isinstance(identity,Mapping):
            raise LookupError("ONE ID not found in current BFT registry")
        profile=self.node.social_content_registry.profile_events(one_id)
        return {"identity":dict(identity),"profile":profile,
                "source":"bft_registry_and_finalized_social_projection"}
    def upload_media(self, encoded, mime):
        self._fresh()
        import base64
        if not isinstance(encoded,str) or len(encoded)>700000:
            raise ValueError("image upload is too large")
        raw=base64.urlsafe_b64decode(encoded+"="*((4-len(encoded)%4)%4))
        result=self.node.media_store.put(raw,mime)
        replicated=self._run(self.node.replicate_media_blob(result["sha256"],raw,result["mime"],2))
        return {**result,"replicas":replicated["replicas"],"replica_nodes":replicated["replica_nodes"]}
    def media_bytes(self,digest):
        self._fresh()
        item=self.node.media_store.get(digest)
        if item is not None: return item
        from .p2p import node_id_for_key
        for validator_id,(host,port) in self.node.consensus_peers.items():
            public=self.node.consensus_engine.members.validators.get(validator_id)
            if public is None: continue
            peer_id=node_id_for_key(public)
            if peer_id not in self.node.trusted_peers: continue
            try:
                result=self._run(self.node.request(peer_id,host,port,"media.get",{"sha256":digest},timeout=10))
                if result.get("found") is True:
                    import base64
                    raw=base64.urlsafe_b64decode(result["data"]+"="*((4-len(result["data"])%4)%4))
                    stored=self.node.media_store.import_replica(digest,raw,result["mime"])
                    return raw,stored["mime"]
            except Exception:
                continue
        return None
    def communities(self,requester_one_id,limit=50):
        self._fresh()
        return {"items":self.node.social_content_registry.communities_feed(limit, requester_one_id),
                "source":"bft_finalized_community_projection"}
    def _require_community_read(self,community_id,requester_one_id):
        details=self.node.social_content_registry.community_details(community_id)
        if details is None: raise LookupError("community_not_found")
        if details["event"]["rules"]["visibility"]=="private":
            members=self.node.social_content_registry.community_members(community_id)
            if not any(item["member_one_id"]==requester_one_id and item["status"]=="active" for item in members):
                raise PermissionError("private_community_membership_required")
    def community_members(self,community_id,requester_one_id):
        self._fresh()
        self._require_community_read(community_id,requester_one_id)
        return {"items":self.node.social_content_registry.community_members(community_id),
                "source":"bft_finalized_community_membership"}
    def community_feed(self,community_id,limit=50,requester_one_id=None):
        self._fresh()
        self._require_community_read(community_id,requester_one_id)
        return {"items":self.node.social_content_registry.community_feed(community_id,limit),
                "source":"bft_finalized_community_posts"}


class IdentityRegistrationService:
    """Validate public ONE ID documents and delegate registration to the BFT node."""

    def __init__(self, submitter: Callable[[dict[str, Any]], dict[str, Any]]):
        if not callable(submitter):
            raise ValueError("identity registration submitter must be callable")
        self.submitter = submitter

    def register(self, document: Any) -> dict[str, Any]:
        from .one_id import verify_one_id
        if not isinstance(document, dict) or document.get("revision") != 1:
            raise ValueError("registration requires a revision-1 identity document")
        if not verify_one_id(document):
            raise ValueError("identity document signature or structure is invalid")
        result = self.submitter(dict(document))
        if not isinstance(result, dict) or result.get("status") not in {
                "finalized", "already_finalized"}:
            raise RuntimeError("BFT registry did not confirm identity finalization")
        return result


class IdentityTransitionService:
    """Validate a guardian-authorized recovery document and submit it to BFT."""

    def __init__(self, submitter: Callable[[dict[str, Any], str], dict[str, Any]]):
        if not callable(submitter):
            raise ValueError("identity transition submitter must be callable")
        self.submitter = submitter

    def recover(self, document: Any, request_id: Any) -> dict[str, Any]:
        from .one_id import verify_one_id
        if not isinstance(document, dict) or not verify_one_id(document):
            raise ValueError("recovery requires a valid signed ONE ID document")
        transition = document.get("transition")
        if (document.get("revision", 0) < 2 or not isinstance(transition, Mapping)
                or transition.get("type") != "threshold_recovery"):
            raise ValueError("only threshold-recovery transitions are accepted here")
        if (not isinstance(request_id, str) or not 16 <= len(request_id) <= 128
                or transition.get("nonce") != request_id):
            raise ValueError("recovery request_id does not match the signed transition nonce")
        # The P2P node rechecks the previous registry revision and guardian threshold
        # before proposing the command; this API layer never treats a client claim as final.
        result = self.submitter(dict(document), request_id)
        if not isinstance(result, dict) or result.get("status") not in {
                "finalized", "already_finalized"}:
            raise RuntimeError("BFT registry did not confirm the recovery transition")
        return result



class ParticipantSearchService:
    """Exact ONE ID lookup over the BFT identity registry; deliberately no enumeration."""

    def __init__(self, registry, freshness_provider):
        if registry is None or not callable(getattr(registry, "get_current", None)):
            raise ValueError("identity registry must expose get_current(one_id)")
        if not callable(freshness_provider):
            raise ValueError("fresh BFT quorum provider is required")
        self.registry = registry
        self.freshness_provider = freshness_provider

    def search(self, query: str) -> dict[str, Any]:
        from .one_id import verify_one_id
        if not isinstance(query, str) or not 4 <= len(query) <= 128:
            raise ValueError("participant query must be an exact ONE ID")
        freshness = self.freshness_provider()
        if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
            raise RuntimeError("fresh BFT quorum is required for participant search")
        document = self.registry.get_current(query)
        if (not isinstance(document, dict)
                or not verify_one_id(document, expected_one_id=query)):
            raise LookupError("participant_not_found")
        # Return the signed public identity document; never return local key-vault data.
        return {"participant": document, "identity_source": "bft_registry"}


class BFTPrivateMessagingService:
    """Browser API adapter over the node's BFT prekey registry and P2P delivery queue.

    It stores only signed public prekeys and opaque ratchet ciphertext. The
    identity registry, device registry, and reliable message store remain the
    existing node-owned BFT/P2P components.
    """

    def __init__(self, node, loop, freshness_provider):
        if not callable(getattr(node, "_dispatch", None)):
            raise ValueError("P2P node dispatch is required")
        if not callable(getattr(node, "enqueue_agent_message", None)):
            raise ValueError("P2P reliable message queue is required")
        if getattr(node, "agent_delivery", None) is None:
            raise ValueError("P2P reliable message store is required")
        self.node = node
        self.loop = loop
        self.freshness_provider = freshness_provider

    def _fresh(self):
        freshness = self.freshness_provider()
        if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
            raise RuntimeError("fresh BFT quorum is required for private messaging")
        return freshness

    def _run(self, coroutine, timeout=60):
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        return future.result(timeout=timeout)

    def publish_keys(self, authenticated_one_id, bundle):
        if not isinstance(bundle, Mapping) or bundle.get("one_id") != authenticated_one_id:
            raise PermissionError("messaging key bundle must belong to the authenticated ONE ID")
        identity = self.node.registry.get_current(authenticated_one_id)
        if not isinstance(identity, Mapping):
            raise LookupError("current ONE ID is unavailable")
        return self._run(self.node._dispatch("agent.prekey.publish", {
            "bundle": dict(bundle), "identity_document": dict(identity)}))

    def get_keys(self, one_id):
        if not isinstance(one_id, str) or not 4 <= len(one_id) <= 128:
            raise ValueError("exact target ONE ID is required")
        self._fresh()
        result = self._run(self.node._dispatch("agent.prekey.get", {"one_id": one_id}))
        return result.get("result")

    def list_devices(self, one_id):
        from .one_id import verify_one_id
        self._fresh()
        identity = self.node.registry.get_current(one_id)
        if not isinstance(identity, Mapping) or not verify_one_id(
                identity, expected_one_id=one_id):
            raise LookupError("target ONE ID is not current in BFT registry")
        registry = getattr(self.node, "agent_device_registry", None)
        if registry is None or not callable(getattr(registry, "list_active", None)):
            raise RuntimeError("BFT device registry listing is unavailable")
        return {"one_id": one_id, "devices": registry.list_active(one_id),
                "device_source": "bft_device_registry"}

    def enroll_device(self, authenticated_one_id, credential):
        from .agent_double_ratchet import verify_device_credential
        self._fresh()
        identity = self.node.registry.get_current(authenticated_one_id)
        if (not isinstance(identity, Mapping)
                or not verify_device_credential(credential, identity)
                or credential.get("one_id") != authenticated_one_id):
            raise PermissionError("device credential is not signed by the current ONE ID controller")
        registry = getattr(self.node, "agent_device_registry", None)
        if registry is None:
            raise RuntimeError("BFT device registry is unavailable")
        prior = registry.status(authenticated_one_id, credential["device_id"])
        if prior.get("status") == "active":
            if prior.get("credential") != dict(credential):
                raise PermissionError("device ID is already bound to another credential")
            return {"status": "already_finalized", "device": prior}
        if prior.get("status") == "revoked":
            raise PermissionError("revoked device ID cannot be enrolled again")
        async def submit_and_confirm():
            height = self.node.consensus_engine and self.node.require_fresh_bft_state
            if height is None:
                raise RuntimeError("BFT consensus is unavailable for device enrollment")
            fresh = await self.node.require_fresh_bft_state()
            result = await self.node.submit_agent_device_enrollment(
                credential, identity, fresh["height"] + 1)
            if result.get("status") in {"finalized", "already_finalized"}:
                return result
            # A proposal is not an enrollment. Wait only for the exact credential
            # to appear in the BFT-applied projection and re-prove fresh quorum.
            for _ in range(200):
                state = registry.status(authenticated_one_id, credential["device_id"])
                if state.get("status") == "active" and state.get("credential") == dict(credential):
                    await self.node.require_fresh_bft_state()
                    return {"status": "finalized", "device": state, "proposal": result}
                await asyncio.sleep(0.1)
            raise RuntimeError("BFT device enrollment was proposed but not finalized")
        return self._run(submit_and_confirm(), timeout=30)

    def claim_key(self, authenticated_one_id, payload):
        if not isinstance(payload, Mapping):
            raise ValueError("prekey claim object is required")
        requester = self.node.registry.get_current(authenticated_one_id)
        if not isinstance(requester, Mapping):
            raise LookupError("current requester ONE ID is unavailable")
        claim = dict(payload)
        claim["requester_identity"] = dict(requester)
        return self._run(self.node._dispatch("agent.prekey.claim", claim))

    def open_conversation(self, authenticated_one_id, recipient_one_id):
        import hashlib
        import rfc8785
        from .one_id import verify_one_id
        self._fresh()
        if not isinstance(recipient_one_id, str) or not 4 <= len(recipient_one_id) <= 128:
            raise ValueError("exact recipient ONE ID is required")
        sender = self.node.registry.get_current(authenticated_one_id)
        recipient = self.node.registry.get_current(recipient_one_id)
        if (not isinstance(sender, Mapping)
                or not verify_one_id(sender, expected_one_id=authenticated_one_id)):
            raise LookupError("authenticated ONE ID is not current in BFT registry")
        if (not isinstance(recipient, Mapping)
                or not verify_one_id(recipient, expected_one_id=recipient_one_id)):
            raise LookupError("recipient ONE ID is not current in BFT registry")
        if authenticated_one_id == recipient_one_id:
            raise ValueError("a private conversation requires two distinct ONE IDs")
        published = self.get_keys(recipient_one_id)
        if not isinstance(published, Mapping):
            raise LookupError("recipient has not published a BFT prekey bundle")
        if published.get("identity_document") != dict(recipient):
            raise RuntimeError("recipient prekey bundle is not anchored to the current BFT identity")
        participants = sorted([authenticated_one_id, recipient_one_id])
        digest = hashlib.sha256(rfc8785.dumps({
            "protocol": "ocw-private-conversation-v1",
            "participants": participants,
        })).hexdigest()
        return {"conversation_id": "ocw-conv:" + digest,
                "participants": participants,
                "recipient_identity": dict(recipient),
                "recipient_prekey_bundle": published["bundle"],
                "recipient_devices": [
                    item["credential"] for item in self.list_devices(recipient_one_id)["devices"]
                    if isinstance(item, Mapping) and isinstance(item.get("credential"), Mapping)
                ],
                "key_source": "bft_prekey_registry"}

    @staticmethod
    def _decode_b64(value, expected_length=None):
        import base64
        if not isinstance(value, str) or not value or "=" in value:
            raise ValueError("invalid base64url value")
        try:
            raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
        except Exception as exc:
            raise ValueError("invalid base64url value") from exc
        if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
            raise ValueError("non-canonical base64url value")
        if expected_length is not None and len(raw) != expected_length:
            raise ValueError("invalid binary field length")
        return raw

    def _active_device(self, one_id, credential):
        from .agent_double_ratchet import verify_device_credential
        identity = self.node.registry.get_current(one_id)
        registry = getattr(self.node, "agent_device_registry", None)
        if not isinstance(identity, Mapping) or registry is None:
            raise PermissionError("BFT identity and device registries are required")
        if (not isinstance(credential, Mapping)
                or not verify_device_credential(credential, identity)
                or credential.get("one_id") != one_id):
            raise PermissionError("device credential is invalid for the current ONE ID")
        state = registry.require_active(one_id, credential["device_id"])
        if state.get("credential") != dict(credential):
            raise PermissionError("device credential is not the active BFT registry version")
        return identity, credential

    def _replication_peers(self):
        from .p2p import node_id_for_key
        engine = getattr(self.node, "consensus_engine", None)
        members = getattr(engine, "members", None) if engine is not None else None
        validators = getattr(members, "validators", {}) if members is not None else {}
        peers = {}
        for validator_id, address in (getattr(self.node, "consensus_peers", None) or {}).items():
            public_key = validators.get(validator_id)
            if public_key is None or not isinstance(address, (tuple, list)) or len(address) != 2:
                continue
            peer_id = node_id_for_key(public_key)
            if peer_id == getattr(self.node, "node_id", None):
                continue
            if peer_id in getattr(self.node, "trusted_peers", {}):
                peers[peer_id] = (address[0], address[1])
        return peers

    def send_handshake(self, sender_one_id, transcript, claim_request,
                       sender_credential, recipient_credential):
        """BFT-claim a recipient OPK, then queue the signed X3DH transcript over P2P."""
        import rfc8785
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from .agent_x3dh import HANDSHAKE_DOMAIN
        from .one_id import verify_one_id

        self._fresh()
        required = {"protocol", "version", "session_id", "initiator_one_id",
                    "responder_one_id", "responder_bundle_revision",
                    "responder_signed_prekey_id", "responder_one_time_prekey_id",
                    "initiator_ephemeral_key", "initiator_identity_key",
                    "initiator_signature"}
        if not isinstance(transcript, Mapping) or set(transcript) != required:
            raise ValueError("malformed X3DH handshake transcript")
        if (transcript.get("protocol") != "ocw-one-messenger-x3dh-handshake"
                or transcript.get("version") != 1
                or transcript.get("initiator_one_id") != sender_one_id
                or not isinstance(transcript.get("responder_one_id"), str)
                or not isinstance(transcript.get("session_id"), str)
                or not 1 <= len(transcript["session_id"]) <= 32):
            raise ValueError("X3DH handshake identity or session is invalid")
        recipient_one_id = transcript["responder_one_id"]
        sender_identity = self.node.registry.get_current(sender_one_id)
        recipient_identity = self.node.registry.get_current(recipient_one_id)
        if (not isinstance(sender_identity, Mapping)
                or not verify_one_id(sender_identity, expected_one_id=sender_one_id)
                or not isinstance(recipient_identity, Mapping)
                or not verify_one_id(recipient_identity, expected_one_id=recipient_one_id)):
            raise PermissionError("both current ONE ID identities are required")
        published = self.get_keys(recipient_one_id)
        if (not isinstance(published, Mapping)
                or published.get("identity_document") != dict(recipient_identity)):
            raise LookupError("recipient BFT prekey bundle is unavailable or stale")
        bundle = published.get("bundle")
        if (not isinstance(bundle, Mapping)
                or bundle.get("revision") != transcript.get("responder_bundle_revision")
                or bundle.get("signed_prekey", {}).get("key_id") != transcript.get("responder_signed_prekey_id")):
            raise PermissionError("X3DH transcript does not reference the current BFT prekey bundle")
        sender_published = self.get_keys(sender_one_id)
        if (not isinstance(sender_published, Mapping)
                or sender_published.get("identity_document") != dict(sender_identity)
                or sender_published.get("bundle", {}).get("identity_key") != transcript.get("initiator_identity_key")):
            raise PermissionError("X3DH initiator identity key is not anchored to its current BFT prekey bundle")
        opk_id = transcript.get("responder_one_time_prekey_id")
        if not isinstance(opk_id, str) or not any(
                item.get("key_id") == opk_id for item in bundle.get("one_time_prekeys", [])
                if isinstance(item, Mapping)):
            raise ValueError("X3DH handshake must reference a published one-time prekey")
        unsigned = {key: value for key, value in transcript.items()
                    if key != "initiator_signature"}
        self._decode_b64(transcript["initiator_ephemeral_key"], 32)
        self._decode_b64(transcript["initiator_identity_key"], 32)
        signature = self._decode_b64(transcript["initiator_signature"], 64)
        try:
            Ed25519PublicKey.from_public_bytes(
                self._decode_b64(sender_identity["controller"]["public_key"], 32)
            ).verify(signature, HANDSHAKE_DOMAIN + rfc8785.dumps(unsigned))
        except Exception as exc:
            raise PermissionError("X3DH initiator controller signature is invalid") from exc

        if not isinstance(claim_request, Mapping):
            raise ValueError("signed BFT one-time-prekey claim is required")
        expected_claim = {
            "one_id": recipient_one_id,
            "revision": bundle["revision"],
            "key_id": opk_id,
        }
        requester_doc = claim_request.get("requester_identity")
        if (any(claim_request.get(key) != value for key, value in expected_claim.items())
                or not isinstance(requester_doc, Mapping)
                or requester_doc.get("one_id") != sender_one_id):
            raise PermissionError("BFT prekey claim does not match the X3DH transcript")
        claim_id = claim_request.get("claim_id")
        if not isinstance(claim_id, str) or not 16 <= len(claim_id) <= 128:
            raise ValueError("stable BFT claim ID is required for safe retries")
        sender_identity, sender_credential = self._active_device(sender_one_id, sender_credential)
        recipient_identity, recipient_credential = self._active_device(
            recipient_one_id, recipient_credential)
        sender_devices = self.list_devices(sender_one_id)["devices"]
        recipient_devices = self.list_devices(recipient_one_id)["devices"]
        if (len(sender_devices) != 1
                or sender_devices[0].get("credential") != dict(sender_credential)
                or len(recipient_devices) != 1
                or recipient_devices[0].get("credential") != dict(recipient_credential)):
            raise PermissionError("X3DH handshake currently requires one active device per ONE ID")
        claim_result = self.claim_key(sender_one_id, claim_request)
        if not isinstance(claim_result, Mapping) or claim_result.get("claimed") is not True:
            raise RuntimeError("one-time prekey claim has not reached BFT finality")
        session_id = transcript["session_id"]
        origin_node_id = self.node.node_id
        stream_id = f"private-chat|{sender_one_id}|{recipient_one_id}|{session_id}|{origin_node_id}"
        payload = {
            "kind": "x3dh_handshake",
            "transcript": dict(transcript),
            "sender_identity": dict(sender_identity),
            "sender_device_credential": dict(sender_credential),
            "recipient_device_credential": dict(recipient_credential),
            "bft_prekey_claim": {
                "one_id": recipient_one_id, "revision": bundle["revision"],
                "key_id": opk_id, "claim_id": claim_id,
                "requester_one_id": sender_one_id,
            },
        }
        stored = self.node.enqueue_agent_message(
            recipient_one_id, stream_id,
            f"{session_id}:x3dh:{sender_credential['device_id']}", payload)
        peers = self._replication_peers()
        if len(peers) < 2:
            raise RuntimeError("two trusted P2P replica peers are required; claimed handshake retained locally")
        replication = self._run(self.node.replicate_agent_messages_to_peers(
            peers, recipient_one_id, stream_id, min_replicas=2))
        return {
            "accepted": True, "queued": True, "handshake": "x3dh",
            "sequence": stored["sequence"], "duplicate": stored["duplicate"],
            "origin_node_id": origin_node_id, "bft_claim": claim_result,
            "replication": replication,
        }

    def send(self, sender_one_id, envelope, sender_credential, recipient_credential):
        import rfc8785
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from .agent_double_ratchet import RATCHET_DOMAIN

        self._fresh()
        required = {"protocol", "version", "session_id", "sender_one_id", "recipient_one_id",
                    "sender_device_id", "recipient_device_id", "dh", "pn", "n",
                    "nonce", "ciphertext", "signature"}
        if not isinstance(envelope, Mapping) or set(envelope) != required:
            raise ValueError("malformed Double Ratchet envelope")
        recipient_one_id = envelope.get("recipient_one_id")
        if envelope.get("sender_one_id") != sender_one_id:
            raise PermissionError("message sender does not match authenticated ONE ID")
        if envelope.get("protocol") != "ocw-agent-double-ratchet" or envelope.get("version") != 1:
            raise ValueError("unsupported encrypted message protocol")
        session_id = envelope.get("session_id")
        if not isinstance(session_id, str) or not 1 <= len(session_id) <= 32:
            raise ValueError("invalid ratchet session ID")
        for counter in ("pn", "n"):
            value = envelope.get(counter)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError("invalid ratchet message counter")
        if not isinstance(envelope.get("ciphertext"), str) or len(envelope["ciphertext"]) > 180000:
            raise ValueError("ciphertext is missing or too large")
        if not isinstance(envelope.get("dh"), str) or not isinstance(envelope.get("nonce"), str):
            raise ValueError("ratchet public key and nonce are required")
        try:
            self._decode_b64(envelope["dh"], 32)
        except ValueError as exc:
            raise ValueError("invalid envelope dh encoding") from exc
        try:
            self._decode_b64(envelope["nonce"], 12)
        except ValueError as exc:
            raise ValueError("invalid envelope nonce encoding") from exc
        try:
            ciphertext = self._decode_b64(envelope["ciphertext"])
        except ValueError as exc:
            raise ValueError("invalid envelope ciphertext encoding") from exc
        if not 16 <= len(ciphertext) <= 131072:
            raise ValueError("ciphertext length is outside the permitted range")
        try:
            signature = self._decode_b64(envelope.get("signature"), 64)
        except ValueError as exc:
            raise ValueError("invalid envelope signature encoding") from exc

        sender_identity, sender_credential = self._active_device(sender_one_id, sender_credential)
        recipient_identity, recipient_credential = self._active_device(recipient_one_id, recipient_credential)
        if (envelope.get("sender_device_id") != sender_credential["device_id"]
                or envelope.get("recipient_device_id") != recipient_credential["device_id"]):
            raise PermissionError("ratchet envelope device identifiers do not match BFT credentials")
        unsigned = {key: value for key, value in envelope.items() if key != "signature"}
        public_key = Ed25519PublicKey.from_public_bytes(
            self._decode_b64(sender_credential["device_signing_public_key"], 32))
        try:
            public_key.verify(signature,
                              RATCHET_DOMAIN + rfc8785.dumps(unsigned))
        except Exception as exc:
            raise PermissionError("Double Ratchet sender signature is invalid") from exc

        origin_node_id = self.node.node_id
        stream_id = f"private-chat|{sender_one_id}|{recipient_one_id}|{session_id}|{origin_node_id}"
        idempotency_key = f"{session_id}:{sender_credential['device_id']}:{envelope['n']}"
        stored = self.node.enqueue_agent_message(
            recipient_one_id, stream_id, idempotency_key, dict(envelope))
        peers = self._replication_peers()
        if len(peers) < 2:
            raise RuntimeError("two trusted P2P replica peers are required; ciphertext retained locally")
        replication = self._run(self.node.replicate_agent_messages_to_peers(
            peers, recipient_one_id, stream_id, min_replicas=2))
        return {"accepted": True, "queued": True, "sequence": stored["sequence"],
                "duplicate": stored["duplicate"], "origin_node_id": origin_node_id,
                "replication": replication, "encryption": "double_ratchet_e2ee"}

    def list_inbox_streams(self, recipient_one_id):
        """Discover only unprocessed private-chat streams addressed to the authenticated ONE ID."""
        from .one_id import verify_one_id
        self._fresh()
        recipient = self.node.registry.get_current(recipient_one_id)
        if not isinstance(recipient, Mapping) or not verify_one_id(
                recipient, expected_one_id=recipient_one_id):
            raise LookupError("recipient ONE ID is not current in BFT registry")
        found = {}
        local = self.node.agent_delivery.pending_streams(recipient_one_id)
        for item in local:
            found[item["stream_id"]] = item
        peers = self._replication_peers()
        if peers:
            async def discover():
                calls = [
                    self.node.request(peer_id, address[0], address[1],
                                      "agent.delivery.streams", {"one_id": recipient_one_id})
                    for peer_id, address in peers.items()
                ]
                return await asyncio.gather(*calls, return_exceptions=True)
            responses = self._run(discover())
            for response in responses:
                if isinstance(response, Exception) or not isinstance(response, Mapping):
                    continue
                for item in response.get("streams", []):
                    if isinstance(item, Mapping) and isinstance(item.get("stream_id"), str):
                        found[item["stream_id"]] = dict(item)
        visible = []
        for stream_id, item in found.items():
            parts = stream_id.split("|")
            if (len(parts) != 5 or parts[0] != "private-chat"
                    or parts[2] != recipient_one_id or not parts[1].startswith("one:")):
                continue
            sender = self.node.registry.get_current(parts[1])
            if not isinstance(sender, Mapping) or not verify_one_id(
                    sender, expected_one_id=parts[1]):
                continue
            visible.append({
                "stream_id": stream_id,
                "sender_one_id": parts[1], "recipient_one_id": recipient_one_id,
                "session_id": parts[3], "origin_node_id": parts[4],
                "pending_count": item.get("pending_count", 0),
                "first_sequence": item.get("first_sequence", 1),
            })
        visible.sort(key=lambda item: (item["sender_one_id"], item["session_id"],
                                       item["origin_node_id"]))
        return {"streams": visible, "source": "local_and_trusted_p2p_replicas"}

    def sync(self, recipient_one_id, sender_one_id, session_id, origin_node_id,
             after_sequence=0, limit=100):
        self._fresh()
        if not isinstance(sender_one_id, str) or not isinstance(session_id, str) or not 1 <= len(session_id) <= 32:
            raise ValueError("sender ONE ID and bounded session ID are required")
        if isinstance(after_sequence, bool) or not isinstance(after_sequence, int) or after_sequence < 0:
            raise ValueError("after_sequence must be non-negative")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")
        sender_identity = self.node.registry.get_current(sender_one_id)
        if not isinstance(sender_identity, Mapping):
            raise LookupError("sender ONE ID is not current in BFT registry")
        if not isinstance(origin_node_id, str) or not origin_node_id:
            raise ValueError("origin node ID is required")
        stream_id = f"private-chat|{sender_one_id}|{recipient_one_id}|{session_id}|{origin_node_id}"
        peers = self._replication_peers()
        if peers:
            async def recover_from_replicas():
                calls = [
                    self.node.recover_agent_messages_from_peer(
                        peer_id, address[0], address[1], recipient_one_id, stream_id,
                        after_sequence=after_sequence, limit=limit)
                    for peer_id, address in peers.items()
                ]
                return await asyncio.gather(*calls, return_exceptions=True)
            self._run(recover_from_replicas())
        messages = self.node.agent_delivery.pending_inbox(
            recipient_one_id, stream_id, after_sequence, limit)
        return {"messages": messages, "stream_id": stream_id,
                "next_after_sequence": messages[-1]["sequence"] if messages else after_sequence}

    def acknowledge(self, recipient_one_id, sender_one_id, session_id, origin_node_id,
                    sequence, payload_hash):
        self._fresh()
        if (isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1
                or not isinstance(payload_hash, str) or len(payload_hash) != 64):
            raise ValueError("invalid message acknowledgement")
        if not isinstance(origin_node_id, str) or not origin_node_id:
            raise ValueError("origin node ID is required")
        stream_id = f"private-chat|{sender_one_id}|{recipient_one_id}|{session_id}|{origin_node_id}"
        rows = self.node.agent_delivery.inbox(recipient_one_id, stream_id, sequence - 1, 1)
        if not rows or rows[0]["sequence"] != sequence or rows[0]["payload_hash"] != payload_hash:
            raise LookupError("message acknowledgement does not match durable inbox record")
        def mark_processed(db, context):
            return {"acknowledged": True, "sequence": sequence, "payload_hash": payload_hash}
        return self.node.agent_delivery.process_message_once(
            recipient_one_id, stream_id, sequence, mark_processed)

def make_handler(allowed_origins: set[str], status_provider: Callable[[], dict[str, Any]] | None = None, identity_auth: IdentityLoginService | None = None, identity_registration: IdentityRegistrationService | None = None, identity_transition: IdentityTransitionService | None = None, participant_search: ParticipantSearchService | None = None, messaging: BFTPrivateMessagingService | None = None,
                  identity_email=None, social=None):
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
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Accept, Content-Type, Authorization, X-OCW-Request-Method, X-OCW-Request-Path, X-OCW-Request-Timestamp, X-OCW-Request-Nonce, X-OCW-Request-Signature")
            self.send_header("Vary", "Origin")
            self.end_headers()

        def _read_json(self) -> dict[str, Any]:
            length_text = self.headers.get("Content-Length", "0")
            try:
                length = int(length_text)
            except ValueError:
                raise ValueError("invalid_content_length")
            if length < 1 or length > 800000:
                raise ValueError("request_body_size_invalid")
            raw = self.rfile.read(length)
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("json_object_required")
            return payload

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            try:
                payload = self._read_json()
                if path == "/v1/media/upload":
                    if identity_auth is None or social is None:
                        self._send(503, {"error":"media_api_unavailable"})
                        return
                    auth_header=self.headers.get("Authorization","")
                    token=auth_header[7:] if auth_header.startswith("Bearer ") else ""
                    one_id=identity_auth.authenticate(token)
                    if one_id is None:
                        self._send(401,{"error":"authentication_required"})
                        return
                    identity_auth.verify_signed_request(
                        one_id,"POST",path,payload,
                        int(self.headers.get("X-OCW-Request-Timestamp","0")),
                        self.headers.get("X-OCW-Request-Nonce",""),
                        self.headers.get("X-OCW-Request-Signature",""))
                    self._send(201,social.upload_media(payload.get("data"),payload.get("mime")))
                elif path == "/v1/identity/email/request-code":
                    if identity_email is None:
                        self._send(503, {"error": "email_delivery_not_configured"})
                        return
                    self._send(202, identity_email.request_code(payload.get("email")))
                elif path == "/v1/identity/email/verify-code":
                    if identity_email is None:
                        self._send(503, {"error": "email_delivery_not_configured"})
                        return
                    self._send(200, identity_email.verify_code(
                        payload.get("email"), payload.get("code")))
                elif path == "/v1/identity/email/send-recovery":
                    if identity_email is None:
                        self._send(503, {"error": "email_delivery_not_configured"})
                        return
                    self._send(202, identity_email.send_recovery_files(
                        payload.get("email"), payload.get("delivery_token"),
                        payload.get("one_id"), payload.get("files")))
                elif path == "/v1/identity/register":
                    if identity_registration is None:
                        self._send(503, {"error": "bft_identity_registration_unavailable"})
                        return
                    result = identity_registration.register(payload.get("document"))
                    self._send(201 if result.get("status") == "finalized" else 200, result)
                elif path == "/v1/identity/recovery":
                    if identity_transition is None:
                        self._send(503, {"error": "bft_identity_recovery_unavailable"})
                        return
                    result = identity_transition.recover(
                        payload.get("document"), payload.get("request_id"))
                    self._send(201 if result.get("status") == "finalized" else 200, result)
                elif path == "/v1/identity/login/challenge":
                    if identity_auth is None:
                        self._send(503, {"error": "identity_auth_unavailable"})
                        return
                    result = identity_auth.create_challenge(payload.get("one_id"))
                    self._send(200, result)
                elif path == "/v1/identity/login/verify":
                    if identity_auth is None:
                        self._send(503, {"error": "identity_auth_unavailable"})
                        return
                    result = identity_auth.verify_challenge(
                        payload.get("challenge_id"), payload.get("signature"))
                    self._send(200, result)
                elif path == "/v1/identity/logout":
                    if identity_auth is None:
                        self._send(503, {"error": "identity_auth_unavailable"})
                        return
                    auth_header = self.headers.get("Authorization", "")
                    token = auth_header[7:] if auth_header.startswith("Bearer ") else ""
                    if identity_auth.authenticate(token) is None:
                        self._send(401, {"error": "authentication_required"})
                        return
                    self._send(200, {"revoked": identity_auth.revoke(
                        token, payload.get("statement"), payload.get("signature"))})
                elif path == "/v1/identity/request/verify":
                    if identity_auth is None:
                        self._send(503, {"error": "identity_auth_unavailable"})
                        return
                    auth_header = self.headers.get("Authorization", "")
                    token = auth_header[7:] if auth_header.startswith("Bearer ") else ""
                    one_id = identity_auth.authenticate(token)
                    if one_id is None:
                        self._send(401, {"error": "authentication_required"})
                        return
                    proof = identity_auth.verify_signed_request(
                        one_id,
                        self.headers.get("X-OCW-Request-Method", ""),
                        self.headers.get("X-OCW-Request-Path", ""),
                        payload,
                        int(self.headers.get("X-OCW-Request-Timestamp", "0")),
                        self.headers.get("X-OCW-Request-Nonce", ""),
                        self.headers.get("X-OCW-Request-Signature", ""),
                    )
                    self._send(200, {"accepted": True, **proof})
                elif path == "/v1/messaging/participants/search":
                    if identity_auth is None or participant_search is None:
                        self._send(503, {"error": "participant_search_unavailable"})
                        return
                    auth_header = self.headers.get("Authorization", "")
                    token = auth_header[7:] if auth_header.startswith("Bearer ") else ""
                    one_id = identity_auth.authenticate(token)
                    if one_id is None:
                        self._send(401, {"error": "authentication_required"})
                        return
                    identity_auth.verify_signed_request(
                        one_id, "POST", path, payload,
                        int(self.headers.get("X-OCW-Request-Timestamp", "0")),
                        self.headers.get("X-OCW-Request-Nonce", ""),
                        self.headers.get("X-OCW-Request-Signature", ""),
                    )
                    result = participant_search.search(payload.get("query"))
                    self._send(200, result)
                elif path.startswith("/v1/social/") or path.startswith("/v1/communities/"):
                    if identity_auth is None or social is None:
                        self._send(503, {"error":"social_api_unavailable"})
                        return
                    auth_header=self.headers.get("Authorization","")
                    token=auth_header[7:] if auth_header.startswith("Bearer ") else ""
                    one_id=identity_auth.authenticate(token)
                    if one_id is None:
                        self._send(401,{"error":"authentication_required"})
                        return
                    identity_auth.verify_signed_request(
                        one_id,"POST",path,payload,
                        int(self.headers.get("X-OCW-Request-Timestamp","0")),
                        self.headers.get("X-OCW-Request-Nonce",""),
                        self.headers.get("X-OCW-Request-Signature",""))
                    if path=="/v1/social/feed":
                        self._send(200,social.feed(payload.get("limit",50),payload.get("before_height")))
                    elif path=="/v1/social/profile/get":
                        target=payload.get("one_id",one_id)
                        self._send(200,social.profile(target))
                    elif path=="/v1/social/events/publish":
                        result=social.publish(one_id,payload.get("event"))
                        self._send(201,result)
                    elif path=="/v1/communities/list":
                        self._send(200,social.communities(one_id,payload.get("limit",50)))
                    elif path=="/v1/communities/members":
                        self._send(200,social.community_members(payload.get("community_id"),one_id))
                    elif path=="/v1/communities/feed":
                        self._send(200,social.community_feed(payload.get("community_id"),payload.get("limit",50),one_id))
                    else:
                        self._send(404,{"error":"not_found"})
                elif path.startswith("/v1/messaging/"):
                    if identity_auth is None or messaging is None:
                        self._send(503, {"error": "private_messaging_unavailable"})
                        return
                    auth_header = self.headers.get("Authorization", "")
                    token = auth_header[7:] if auth_header.startswith("Bearer ") else ""
                    one_id = identity_auth.authenticate(token)
                    if one_id is None:
                        self._send(401, {"error": "authentication_required"})
                        return
                    identity_auth.verify_signed_request(
                        one_id, "POST", path, payload,
                        int(self.headers.get("X-OCW-Request-Timestamp", "0")),
                        self.headers.get("X-OCW-Request-Nonce", ""),
                        self.headers.get("X-OCW-Request-Signature", ""),
                    )
                    if path == "/v1/messaging/conversations/open":
                        result = messaging.open_conversation(one_id, payload.get("recipient_one_id"))
                        self._send(200, result)
                    elif path == "/v1/messaging/keys/publish":
                        result = messaging.publish_keys(one_id, payload.get("bundle"))
                        self._send(200, result)
                    elif path == "/v1/messaging/keys/get":
                        result = messaging.get_keys(payload.get("one_id"))
                        self._send(200, {"result": result})
                    elif path == "/v1/messaging/devices/list":
                        result = messaging.list_devices(payload.get("one_id"))
                        self._send(200, result)
                    elif path == "/v1/messaging/devices/enroll":
                        result = messaging.enroll_device(one_id, payload.get("credential"))
                        self._send(200, result)
                    elif path == "/v1/messaging/keys/claim":
                        result = messaging.claim_key(one_id, payload)
                        self._send(200, result)
                    elif path == "/v1/messaging/handshakes/send":
                        result = messaging.send_handshake(
                            one_id, payload.get("transcript"), payload.get("claim_request"),
                            payload.get("sender_device_credential"),
                            payload.get("recipient_device_credential"))
                        self._send(202, result)
                    elif path == "/v1/messaging/messages/send":
                        result = messaging.send(
                            one_id, payload.get("envelope"),
                            payload.get("sender_device_credential"),
                            payload.get("recipient_device_credential"))
                        self._send(202, result)
                    elif path == "/v1/messaging/messages/inbox":
                        result = messaging.list_inbox_streams(one_id)
                        self._send(200, result)
                    elif path == "/v1/messaging/messages/sync":
                        result = messaging.sync(
                            one_id, payload.get("sender_one_id"), payload.get("session_id"),
                            payload.get("origin_node_id"), payload.get("after_sequence", 0), payload.get("limit", 100))
                        self._send(200, result)
                    elif path == "/v1/messaging/messages/ack":
                        result = messaging.acknowledge(
                            one_id, payload.get("sender_one_id"), payload.get("session_id"),
                            payload.get("origin_node_id"), payload.get("sequence"), payload.get("payload_hash"))
                        self._send(200, result)
                    else:
                        self._send(404, {"error": "not_found"})
                else:
                    self._send(404, {"error": "not_found"})
            except LookupError:
                self._send(404, {"error": "identity_or_challenge_not_available"})
            except PermissionError:
                self._send(401, {"error": "identity_proof_rejected"})
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                self._send(400, {"error": "invalid_request"})
            except Exception:
                self._send(503, {"error": "identity_service_unavailable"})

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/health":
                self._send(200, {"ok": True, "service": "ocw-node-web-api", "api_version": "0.2.0"})
            elif path == "/v1/identity/me":
                auth_header = self.headers.get("Authorization", "")
                token = auth_header[7:] if auth_header.startswith("Bearer ") else ""
                one_id = identity_auth.authenticate(token) if identity_auth is not None else None
                if one_id is None:
                    self._send(401, {"error": "authentication_required"})
                else:
                    self._send(200, {"authenticated": True, "one_id": one_id})
            elif path.startswith("/v1/media/"):
                digest=path.rsplit("/",1)[-1]
                try:
                    item=social.media_bytes(digest) if social is not None else None
                    if item is None:
                        self._send(404,{"error":"media_not_found"})
                    else:
                        data,mime=item
                        self.send_response(200)
                        self.send_header("Content-Type",mime)
                        self.send_header("Content-Length",str(len(data)))
                        self.send_header("Cache-Control","public, max-age=31536000, immutable")
                        self.send_header("X-Content-Type-Options","nosniff")
                        self.end_headers()
                        self.wfile.write(data)
                except Exception:
                    self._send(503,{"error":"media_unavailable"})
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
                  status_provider: Callable[[], dict[str, Any]] | None = None,
                  identity_auth: IdentityLoginService | None = None,
                  identity_registration: IdentityRegistrationService | None = None,
                  identity_transition: IdentityTransitionService | None = None,
                  participant_search: ParticipantSearchService | None = None,
                  messaging: BFTPrivateMessagingService | None = None,
                  identity_email=None, social=None) -> ThreadingHTTPServer:
    origins = allowed_origins or set()
    return ThreadingHTTPServer((host, port), make_handler(
        origins, status_provider, identity_auth, identity_registration, identity_transition,
        participant_search, messaging, identity_email, social))


async def serve_node_api(node, host: str = "127.0.0.1", port: int = 8765,
                         allowed_origins: set[str] | None = None,
                         refresh_interval: float = 15.0) -> None:
    """Serve the browser API alongside an already-started P2PNode."""
    monitor = NetworkStatusMonitor(node, refresh_interval)
    loop = asyncio.get_running_loop()
    identity_auth = None
    participant_search = None
    messaging = None
    social = None
    session_store = None
    if getattr(node, "registry", None) is not None:
        session_store = getattr(node, "identity_session_registry", None)
        if session_store is not None:
            def submit_session_command(command):
                future = asyncio.run_coroutine_threadsafe(
                    node.submit_identity_session_command(command), loop)
                return future.result(timeout=45)
            session_store.submitter = submit_session_command
        def identity_freshness():
            future = asyncio.run_coroutine_threadsafe(node.require_fresh_bft_state(), loop)
            return future.result(timeout=10)
        if session_store is None:
            raise RuntimeError("BFT identity session registry is not configured")
        identity_auth = IdentityLoginService(
            node.registry, freshness_provider=identity_freshness,
            session_store=session_store)
        participant_search = ParticipantSearchService(node.registry, identity_freshness)
        messaging = BFTPrivateMessagingService(node, loop, identity_freshness)
        social = BFTSocialContentService(node, loop, identity_freshness)
    submit_one_id = getattr(node, "submit_one_id_genesis", None)
    identity_registration = None
    if callable(submit_one_id):
        def submitter(document):
            future = asyncio.run_coroutine_threadsafe(submit_one_id(document), loop)
            return future.result(timeout=40)
        identity_registration = IdentityRegistrationService(submitter)
    submit_transition = getattr(node, "submit_one_id_transition", None)
    identity_transition = None
    if callable(submit_transition):
        def transition_submitter(document, request_id):
            future = asyncio.run_coroutine_threadsafe(
                submit_transition(document, request_id), loop)
            return future.result(timeout=40)
        identity_transition = IdentityTransitionService(transition_submitter)
    from .identity_email import IdentityEmailService, SMTPMailer
    mailer = SMTPMailer.from_env()
    identity_email = IdentityEmailService(mailer) if mailer is not None else None
    server = create_server(host, port, allowed_origins, monitor.snapshot,
                           identity_auth, identity_registration, identity_transition,
                           participant_search, messaging, identity_email, social)
    thread = threading.Thread(target=server.serve_forever, name="ocw-web-api", daemon=True)
    monitor_task = asyncio.create_task(monitor.run_forever(), name="ocw-web-status-monitor")
    thread.start()
    print(json.dumps({
        "event": "web_api_listening",
        "address": [server.server_address[0], server.server_address[1]],
        "allowed_origins": sorted(allowed_origins or set()),
        "transport": "plain-http-loopback-only" if host in {"127.0.0.1", "::1"} else "plain-http",
    }), flush=True)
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
        if session_store is not None:
            session_store.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the OCW read-only browser API")
    parser.add_argument("--host", default=os.environ.get("OCW_WEB_API_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("OCW_WEB_API_PORT", "8765")))
    parser.add_argument("--allow-origin", action="append", default=[])
    args = parser.parse_args(argv)
    server = create_server(args.host, args.port, set(args.allow_origin))
    print(f"OCW read-only health API listening on http://{args.host}:{server.server_port}")
    print("BFT status is unavailable in standalone mode; start the API through P2PNode lifecycle.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
