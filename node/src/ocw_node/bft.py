"""PBFT-style ONE ID consensus state machine with durable view-change safety.

This is a reference implementation. It assumes a fixed, authenticated validator set
per epoch and crash-safe SQLite storage. It is not a production deployment profile.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import raw_public_key_bytes
from .consensus import ConsensusError, ValidatorSet, PersistentVoteStore, _hash_text

DOMAIN = b"OCW-BFT-MESSAGE-V1\\n"
KINDS = {"PROPOSE", "PREPARE", "COMMIT", "VIEW_CHANGE", "NEW_VIEW"}


class BFTError(ValueError):
    """Invalid BFT message or illegal state transition."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, TypeError) as exc:
        raise BFTError("invalid signature encoding") from exc
    if _b64e(raw) != value:
        raise BFTError("non-canonical signature encoding")
    return raw


def value_digest(value: Any) -> str:
    try:
        encoded = rfc8785.dumps(value)
    except Exception as exc:
        raise BFTError("value is not canonical JSON data") from exc
    return hashlib.sha256(encoded).hexdigest()


def _unsigned(message: Mapping[str, Any]) -> dict[str, Any]:
    required = {"protocol", "protocol_version", "kind", "epoch", "height",
                "view", "sender", "payload", "signature"}
    if not isinstance(message, Mapping) or set(message) != required:
        raise BFTError("malformed BFT message")
    if message["protocol"] != "ocw-bft" or message["protocol_version"] != "0.1.0":
        raise BFTError("unsupported BFT protocol")
    if message["kind"] not in KINDS:
        raise BFTError("unsupported BFT message kind")
    for field in ("epoch", "height", "view"):
        value = message[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise BFTError(f"{field} must be a non-negative integer")
    if not isinstance(message["sender"], str) or not message["sender"]:
        raise BFTError("invalid sender")
    if not isinstance(message["payload"], Mapping):
        raise BFTError("payload must be an object")
    return {k: message[k] for k in sorted(required - {"signature"})}


def sign_message(private_key: Ed25519PrivateKey, kind: str, epoch: int,
                 height: int, view: int, payload: Mapping[str, Any],
                 sender: str) -> dict[str, Any]:
    unsigned = {
        "protocol": "ocw-bft", "protocol_version": "0.1.0",
        "kind": kind, "epoch": epoch, "height": height, "view": view,
        "sender": sender, "payload": dict(payload),
    }
    _unsigned({**unsigned, "signature": ""})
    signature = private_key.sign(DOMAIN + rfc8785.dumps(unsigned))
    return {**unsigned, "signature": _b64e(signature)}


def verify_message(message: Mapping[str, Any], members: ValidatorSet) -> bool:
    unsigned = _unsigned(message)
    if message["epoch"] != members.epoch:
        raise BFTError("message belongs to a different validator epoch")
    key = members.validators.get(message["sender"])
    if key is None:
        raise BFTError("message sender is not an active validator")
    signature = _b64d(message["signature"])
    if len(signature) != 64:
        raise BFTError("invalid Ed25519 signature length")
    try:
        key.verify(signature, DOMAIN + rfc8785.dumps(unsigned))
    except InvalidSignature as exc:
        raise BFTError("invalid BFT message signature") from exc
    return True


def _vote_qc(votes: list[Mapping[str, Any]], members: ValidatorSet,
             phase: str, height: int, view: int, digest: str) -> list[dict[str, Any]]:
    if len(votes) < members.quorum_size:
        raise BFTError("certificate below quorum")
    seen: set[str] = set()
    normalized = []
    for vote in votes:
        verify_message(vote, members)
        if vote["kind"] != phase or vote["height"] != height or vote["view"] != view:
            raise BFTError("certificate contains a vote for another slot")
        if vote["payload"].get("value_hash") != digest:
            raise BFTError("certificate contains conflicting values")
        if vote["sender"] in seen:
            raise BFTError("certificate contains duplicate validators")
        seen.add(vote["sender"])
        normalized.append(dict(vote))
    if len(seen) < members.quorum_size:
        raise BFTError("certificate below distinct-validator quorum")
    return normalized


class BFTObserverContext:
    """Verification-only BFT context for non-validator nodes.

    It verifies commit/checkpoint certificates and stores imported committed
    state, but it has no validator key and cannot propose, vote or create
    checkpoint signatures.
    """

    def __init__(self, members: ValidatorSet, database: str | Path):
        self.members = members
        self.database = str(database)
        self.is_validator = False
        self.active = False
        self.validator_id = None
        self.value_validator = None
        self.commit_handler = None
        self.admission_gate = None
        self.vote_store = PersistentVoteStore(database)
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS bft_state (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, view INTEGER NOT NULL,
                prepared_view INTEGER, prepared_hash TEXT, prepared_value BLOB, prepared_qc BLOB,
                committed_hash TEXT, committed_value BLOB,
                PRIMARY KEY(epoch,height))""")
            db.execute("""CREATE TABLE IF NOT EXISTS bft_messages (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, view INTEGER NOT NULL,
                kind TEXT NOT NULL, sender TEXT NOT NULL, message_json BLOB NOT NULL,
                PRIMARY KEY(epoch,height,view,kind,sender))""")
            db.execute("""CREATE TABLE IF NOT EXISTS bft_locks (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, view INTEGER NOT NULL,
                value_hash TEXT NOT NULL, PRIMARY KEY(epoch,height,view))""")

    def _state(self, height: int) -> dict[str, Any]:
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT view,prepared_view,prepared_hash,prepared_value,prepared_qc,committed_hash,committed_value "
                "FROM bft_state WHERE epoch=? AND height=?", (self.members.epoch, height)
            ).fetchone()
            if row is None:
                db.execute("INSERT INTO bft_state(epoch,height,view) VALUES(?,?,0)",
                           (self.members.epoch, height))
                return {"view": 0, "prepared_view": None, "prepared_hash": None,
                        "prepared_value": None, "prepared_qc": None,
                        "committed_hash": None, "committed_value": None}
        return {"view": row[0], "prepared_view": row[1], "prepared_hash": row[2],
                "prepared_value": json.loads(row[3]) if row[3] else None,
                "prepared_qc": json.loads(row[4]) if row[4] else None,
                "committed_hash": row[5],
                "committed_value": json.loads(row[6]) if row[6] else None}

    def leader(self, view: int) -> str:
        names = sorted(self.members.validators)
        if isinstance(view, bool) or not isinstance(view, int) or view < 0:
            raise BFTError("view must be a non-negative integer")
        return names[view % len(names)]

    def _save_state(self, height: int, **fields: Any) -> None:
        current = self._state(height)
        current.update(fields)
        with sqlite3.connect(self.database) as db:
            db.execute("""INSERT OR REPLACE INTO bft_state
                (epoch,height,view,prepared_view,prepared_hash,prepared_value,prepared_qc,committed_hash,committed_value)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (self.members.epoch, height, current["view"], current["prepared_view"],
                 current["prepared_hash"],
                 rfc8785.dumps(current["prepared_value"]).decode() if current["prepared_value"] is not None else None,
                 rfc8785.dumps(current["prepared_qc"]).decode() if current["prepared_qc"] is not None else None,
                 current["committed_hash"],
                 rfc8785.dumps(current["committed_value"]).decode() if current["committed_value"] is not None else None))


class BFTStateMachine:
    """Single-replica PBFT-style engine.

    receive() returns signed outbound messages; the transport is responsible for
    broadcasting them to the configured validator peers. Application values are
    exposed only after a COMMIT certificate is verified.
    """

    def __init__(self, validator_id: str, private_key: Ed25519PrivateKey,
                 members: ValidatorSet, database: str | Path, commit_handler=None):
        if validator_id not in members.validators:
            raise BFTError("local validator is not in the active set")
        if raw_public_key_bytes(private_key.public_key()) != raw_public_key_bytes(members.validators[validator_id]):
            raise BFTError("local key does not match validator membership")
        self.validator_id, self.private_key, self.members = validator_id, private_key, members
        self.is_validator = True
        self.active = True
        self.commit_handler = commit_handler
        self.value_validator = None
        self.value_validator_at = None
        self.admission_gate = None
        self.database = str(database)
        self.vote_store = PersistentVoteStore(database)
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS bft_state (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, view INTEGER NOT NULL,
                prepared_view INTEGER, prepared_hash TEXT, prepared_value BLOB, prepared_qc BLOB,
                committed_hash TEXT, committed_value BLOB,
                PRIMARY KEY(epoch,height))""")
            db.execute("""CREATE TABLE IF NOT EXISTS bft_messages (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, view INTEGER NOT NULL,
                kind TEXT NOT NULL, sender TEXT NOT NULL, message_json BLOB NOT NULL,
                PRIMARY KEY(epoch,height,view,kind,sender))""")
            db.execute("""CREATE TABLE IF NOT EXISTS bft_locks (
                epoch INTEGER NOT NULL, height INTEGER NOT NULL, view INTEGER NOT NULL,
                value_hash TEXT NOT NULL, PRIMARY KEY(epoch,height,view))""")

    def rotate_epoch(self, members: ValidatorSet, private_key: Ed25519PrivateKey | None = None) -> bool:
        """Activate a verified validator set; demote this node if its key is absent."""
        if not isinstance(members, ValidatorSet) or members.epoch != self.members.epoch + 1:
            raise BFTError("epoch rotation must advance exactly one verified validator epoch")
        candidate = private_key
        if candidate is None and getattr(self, "private_key", None) is not None:
            candidate = self.private_key
        selected_id = None
        if candidate is not None:
            public = raw_public_key_bytes(candidate.public_key())
            selected_id = next((name for name, key in members.validators.items()
                                if raw_public_key_bytes(key) == public), None)
        self.members = members
        if selected_id is None:
            self.active = False
            self.is_validator = False
            self.validator_id = None
            return False
        self.private_key = candidate
        self.validator_id = selected_id
        self.is_validator = True
        self.active = True
        return True

    def _state(self, height: int) -> dict[str, Any]:
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT view,prepared_view,prepared_hash,prepared_value,prepared_qc,committed_hash,committed_value "
                "FROM bft_state WHERE epoch=? AND height=?", (self.members.epoch, height)
            ).fetchone()
            if row is None:
                db.execute("INSERT INTO bft_state(epoch,height,view) VALUES(?,?,0)",
                           (self.members.epoch, height))
                return {"view": 0, "prepared_view": None, "prepared_hash": None,
                        "prepared_value": None, "prepared_qc": None,
                        "committed_hash": None, "committed_value": None}
        return {"view": row[0], "prepared_view": row[1], "prepared_hash": row[2],
                "prepared_value": json.loads(row[3]) if row[3] else None,
                "prepared_qc": json.loads(row[4]) if row[4] else None,
                "committed_hash": row[5],
                "committed_value": json.loads(row[6]) if row[6] else None}

    def _save_state(self, height: int, **fields: Any) -> None:
        current = self._state(height)
        current.update(fields)
        with sqlite3.connect(self.database) as db:
            db.execute("""INSERT OR REPLACE INTO bft_state
                (epoch,height,view,prepared_view,prepared_hash,prepared_value,prepared_qc,committed_hash,committed_value)
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (self.members.epoch, height, current["view"], current["prepared_view"],
                 current["prepared_hash"], rfc8785.dumps(current["prepared_value"]).decode() if current["prepared_value"] is not None else None,
                 rfc8785.dumps(current["prepared_qc"]).decode() if current["prepared_qc"] is not None else None,
                 current["committed_hash"], rfc8785.dumps(current["committed_value"]).decode() if current["committed_value"] is not None else None))

    def leader(self, view: int) -> str:
        names = sorted(self.members.validators)
        return names[view % len(names)]

    def activate_validator_set(self, new_members: ValidatorSet, activation_height: int,
                               transition_digest: str, expected_set_hash: str) -> bool:
        """Switch epochs only after the old BFT log commits the exact transition anchor."""
        if new_members.epoch != self.members.epoch + 1:
            raise BFTError("validator epoch must advance exactly one epoch")
        if isinstance(activation_height, bool) or not isinstance(activation_height, int) or activation_height < 1:
            raise BFTError("invalid validator epoch activation height")
        if not isinstance(transition_digest, str) or len(transition_digest) != 64:
            raise BFTError("invalid transition digest")
        from .epoch_transition import validator_set_hash
        if validator_set_hash(new_members) != expected_set_hash:
            raise BFTError("new validator set does not match the authorized transition hash")
        anchor_height = activation_height - 1
        anchor = self._state(anchor_height)
        expected = {"operation": "validator.epoch_transition", "transition_hash": transition_digest}
        if anchor["committed_hash"] is None or anchor["committed_value"] != expected:
            raise BFTError("old epoch has not committed the matching transition anchor")
        with sqlite3.connect(self.database) as db:
            later = db.execute(
                "SELECT 1 FROM bft_state WHERE epoch=? AND height>=? AND committed_hash IS NOT NULL LIMIT 1",
                (self.members.epoch, activation_height)).fetchone()
        if later is not None:
            raise BFTError("old epoch already committed beyond the activation boundary")
        if self.validator_id not in new_members.validators:
            self.members = new_members
            self.active = False
            return False
        if raw_public_key_bytes(self.private_key.public_key()) != raw_public_key_bytes(
                new_members.validators[self.validator_id]):
            raise BFTError("local validator key does not match the new epoch membership")
        self.members = new_members
        self.active = True
        return True

    def _persist_message(self, message: Mapping[str, Any]) -> bool:
        with sqlite3.connect(self.database) as db:
            try:
                db.execute("INSERT INTO bft_messages VALUES(?,?,?,?,?,?)",
                    (self.members.epoch, message["height"], message["view"], message["kind"],
                     message["sender"], rfc8785.dumps(dict(message)).decode()))
                return True
            except sqlite3.IntegrityError:
                row = db.execute("SELECT message_json FROM bft_messages WHERE epoch=? AND height=? AND view=? AND kind=? AND sender=?",
                    (self.members.epoch, message["height"], message["view"], message["kind"], message["sender"])).fetchone()
                if row and json.loads(row[0]) == dict(message):
                    return False
                raise BFTError("validator equivocated in the same BFT message slot")

    def _messages(self, height: int, view: int, kind: str) -> list[dict[str, Any]]:
        with sqlite3.connect(self.database) as db:
            rows = db.execute("SELECT message_json FROM bft_messages WHERE epoch=? AND height=? AND view=? AND kind=?",
                              (self.members.epoch, height, view, kind)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def _emit(self, kind: str, height: int, view: int, payload: Mapping[str, Any]) -> dict[str, Any]:
        return sign_message(self.private_key, kind, self.members.epoch, height, view, payload, self.validator_id)

    def _require_admission(self) -> None:
        if callable(self.admission_gate):
            self.admission_gate()

    def propose(self, height: int, value: Any) -> list[dict[str, Any]]:
        self._require_admission()
        if not self.active:
            raise BFTError("local node is not an active validator in this epoch")
        state = self._state(height)
        view = state["view"]
        if self.leader(view) != self.validator_id:
            raise BFTError("only the designated leader may propose in this view")
        digest = value_digest(value)
        if state["prepared_hash"] and state["prepared_hash"] != digest:
            raise BFTError("leader is locked on a different prepared value")
        msg = self._emit("PROPOSE", height, view, {"value": value, "value_hash": digest})
        return [msg, *self.receive(msg)]

    def _prepare(self, height: int, view: int, digest: str) -> dict[str, Any]:
        self._require_admission()
        vote = self.vote_store.cast_vote(self.private_key, self.validator_id, self.members,
                                         height, view, "PREPARE", digest)
        # Adapt the durable primitive vote to the network envelope.
        message = self._emit("PREPARE", height, view, {"value_hash": digest, "vote": vote})
        followups = self.receive(message)
        return [message, *followups]

    def _commit(self, height: int, view: int, digest: str) -> dict[str, Any]:
        self._require_admission()
        vote = self.vote_store.cast_vote(self.private_key, self.validator_id, self.members,
                                         height, view, "COMMIT", digest)
        message = self._emit("COMMIT", height, view, {"value_hash": digest, "vote": vote})
        followups = self.receive(message)
        return [message, *followups]

    def _view_change(self, height: int, target_view: int) -> dict[str, Any]:
        state = self._state(height)
        prepared = None
        if state["prepared_hash"] is not None:
            prepared = {"prepared_view": state["prepared_view"],
                        "value_hash": state["prepared_hash"],
                        "value": state["prepared_value"],
                        "prepare_qc": state["prepared_qc"]}
        return self._emit("VIEW_CHANGE", height, target_view, {"target_view": target_view, "prepared": prepared})

    def request_view_change(self, height: int, target_view: int | None = None) -> list[dict[str, Any]]:
        self._require_admission()
        state = self._state(height)
        target = target_view if target_view is not None else state["view"] + 1
        if target <= state["view"]:
            raise BFTError("target view must advance monotonically")
        message = self._view_change(height, target)
        return [message, *self.receive(message)]

    def _validate_view_change(self, message: Mapping[str, Any], height: int, target: int) -> tuple[int, str, Any] | None:
        if message["kind"] != "VIEW_CHANGE" or message["height"] != height or message["view"] != target:
            raise BFTError("invalid view-change message slot")
        if message["payload"].get("target_view") != target:
            raise BFTError("view-change target mismatch")
        prepared = message["payload"].get("prepared")
        if prepared is None:
            return None
        if not isinstance(prepared, Mapping):
            raise BFTError("malformed prepared proof")
        pview, digest, value = prepared.get("prepared_view"), prepared.get("value_hash"), prepared.get("value")
        if isinstance(pview, bool) or not isinstance(pview, int) or pview < 0 or pview >= target:
            raise BFTError("invalid prepared view in view-change proof")
        _hash_text(digest)
        if value_digest(value) != digest:
            raise BFTError("prepared value hash mismatch")
        verify_inner_qc(prepared.get("prepare_qc"), self.members, height, pview, "PREPARE", digest)
        return pview, digest, value, list(prepared.get("prepare_qc"))

    def _new_view(self, height: int, target: int) -> dict[str, Any]:
        changes = self._messages(height, target, "VIEW_CHANGE")
        if len(changes) < self.members.quorum_size:
            raise BFTError("not enough view-change messages")
        proofs = [self._validate_view_change(m, height, target) for m in changes]
        prepared = [p for p in proofs if p is not None]
        selected = max(prepared, key=lambda p: p[0]) if prepared else None
        if selected and any(p[0] == selected[0] and p[1] != selected[1] for p in prepared):
            raise BFTError("conflicting prepared certificates at the same view")
        return self._emit("NEW_VIEW", height, target, {
            "view_changes": changes,
            "value": selected[2] if selected else None,
            "value_hash": selected[1] if selected else None,
            "prepared_view": selected[0] if selected else None,
        })

    def receive(self, message: Mapping[str, Any]) -> list[dict[str, Any]]:
        self._require_admission()
        if not self.active:
            raise BFTError("local node is not an active validator in this epoch")
        verify_message(message, self.members)
        height, view, kind = message["height"], message["view"], message["kind"]
        state = self._state(height)
        if state["committed_hash"] is not None:
            if kind in {"PROPOSE", "PREPARE", "COMMIT"} and message["payload"].get("value_hash") != state["committed_hash"]:
                raise BFTError("height is already committed to another value")
            return []
        if view < state["view"] and kind in {"PROPOSE", "PREPARE", "COMMIT", "VIEW_CHANGE"}:
            return []
        if kind == "PROPOSE":
            if view != state["view"] or message["sender"] != self.leader(view):
                raise BFTError("proposal is not from the current view leader")
            value = message["payload"].get("value")
            digest = value_digest(value)
            if message["payload"].get("value_hash") != digest:
                raise BFTError("proposal value hash mismatch")
            try:
                if self.value_validator is not None:
                    self.value_validator(value)
                if self.value_validator_at is not None:
                    self.value_validator_at(height, value)
            except Exception as exc:
                raise BFTError("application value rejected before PREPARE: " + str(exc)) from exc
            if state["prepared_hash"] and state["prepared_hash"] != digest:
                raise BFTError("proposal conflicts with the local prepared lock")
            if not self._persist_message(message):
                return []
            return self._prepare(height, view, digest)
        if kind == "PREPARE":
            if view != state["view"]:
                raise BFTError("PREPARE belongs to a stale or future view")
            digest = message["payload"].get("value_hash")
            _hash_text(digest)
            inner_vote = message["payload"].get("vote")
            from .consensus import verify_vote
            verify_vote(inner_vote, self.members)
            if inner_vote["validator_id"] != message["sender"] or (
                inner_vote["height"], inner_vote["round"], inner_vote["phase"], inner_vote["value_hash"]
            ) != (height, view, "PREPARE", digest):
                raise BFTError("PREPARE envelope and inner validator vote do not match")
            if not self._persist_message(message):
                return []
            votes = [m["payload"]["vote"] for m in self._messages(height, view, "PREPARE")]
            # Each inner vote is independently bound to epoch/height/view/phase/value.
            if len(votes) >= self.members.quorum_size:
                verify_inner_qc(votes, self.members, height, view, "PREPARE", digest)
                self._save_state(height, prepared_view=view, prepared_hash=digest,
                                 prepared_value=self._proposal_value(height, view, digest),
                                 prepared_qc=votes)
                commit_out = self._commit(height, view, digest)
                pending = [m["payload"]["vote"] for m in self._messages(height, view, "COMMIT")]
                if len(pending) >= self.members.quorum_size:
                    verify_inner_qc(pending, self.members, height, view, "COMMIT", digest)
                    committed_value = self._state(height)["prepared_value"]
                    self._save_state(height, committed_hash=digest, committed_value=committed_value)
                    if self.commit_handler is not None:
                        self.commit_handler(height, committed_value, digest)
                return commit_out
            return []
        if kind == "COMMIT":
            if view != state["view"]:
                raise BFTError("COMMIT belongs to a stale or future view")
            digest = message["payload"].get("value_hash")
            _hash_text(digest)
            inner_vote = message["payload"].get("vote")
            from .consensus import verify_vote
            verify_vote(inner_vote, self.members)
            if inner_vote["validator_id"] != message["sender"] or (
                inner_vote["height"], inner_vote["round"], inner_vote["phase"], inner_vote["value_hash"]
            ) != (height, view, "COMMIT", digest):
                raise BFTError("COMMIT envelope and inner validator vote do not match")
            if state["prepared_hash"] is not None and state["prepared_hash"] != digest:
                raise BFTError("COMMIT conflicts with the local prepared lock")
            if not self._persist_message(message):
                return []
            votes = [m["payload"]["vote"] for m in self._messages(height, view, "COMMIT")]
            if state["prepared_hash"] == digest and len(votes) >= self.members.quorum_size:
                verify_inner_qc(votes, self.members, height, view, "COMMIT", digest)
                value = state["prepared_value"]
                self._save_state(height, committed_hash=digest, committed_value=value)
                if self.commit_handler is not None:
                    self.commit_handler(height, value, digest)
            return []
        if kind == "VIEW_CHANGE":
            target = message["payload"].get("target_view")
            if target != view:
                raise BFTError("view-change target does not match message view")
            if target <= state["view"]:
                return []
            self._validate_view_change(message, height, target)
            if not self._persist_message(message):
                return []
            changes = self._messages(height, target, "VIEW_CHANGE")
            if len(changes) >= self.members.quorum_size and self.leader(target) == self.validator_id:
                new_view = self._new_view(height, target)
                return [new_view, *self.receive(new_view)]
            return []
        if kind == "NEW_VIEW":
            if view <= state["view"] or message["sender"] != self.leader(view):
                raise BFTError("NEW_VIEW is not from the next designated leader")
            changes = message["payload"].get("view_changes")
            if not isinstance(changes, list) or len(changes) < self.members.quorum_size:
                raise BFTError("NEW_VIEW lacks a view-change quorum")
            proofs = []
            seen = set()
            for change in changes:
                verify_message(change, self.members)
                if change["kind"] != "VIEW_CHANGE" or change["height"] != height or change["view"] != view:
                    raise BFTError("NEW_VIEW contains an invalid view-change message")
                if change["sender"] in seen:
                    raise BFTError("NEW_VIEW contains duplicate view-change senders")
                seen.add(change["sender"])
                proofs.append(self._validate_view_change(change, height, view))
            if len(seen) < self.members.quorum_size:
                raise BFTError("NEW_VIEW lacks distinct validators")
            prepared = [p for p in proofs if p is not None]
            selected = max(prepared, key=lambda p: p[0]) if prepared else None
            if selected and any(p[0] == selected[0] and p[1] != selected[1] for p in prepared):
                raise BFTError("conflicting prepared proofs in NEW_VIEW")
            value, digest = message["payload"].get("value"), message["payload"].get("value_hash")
            if selected:
                if digest != selected[1] or value_digest(value) != digest:
                    raise BFTError("NEW_VIEW does not preserve the highest prepared value")
            elif value is not None or digest is not None:
                if value_digest(value) != digest:
                    raise BFTError("NEW_VIEW proposal hash mismatch")
            if not self._persist_message(message):
                return []
            self._save_state(height, view=view,
                prepared_view=selected[0] if selected else None,
                prepared_hash=selected[1] if selected else None,
                prepared_value=selected[2] if selected else None,
                prepared_qc=selected[3] if selected else None)
            if value is None or self.validator_id != self.leader(view):
                return []
            proposal = self._emit("PROPOSE", height, view, {"value": value, "value_hash": digest})
            return [proposal, *self.receive(proposal)]
        raise BFTError("unsupported BFT message")


    def _proposal_value(self, height: int, view: int, digest: str) -> Any:
        # Proposal messages are kept in the same durable inbox under their own kind.
        for proposal in self._messages(height, view, "PROPOSE"):
            value = proposal["payload"].get("value")
            if value_digest(value) == digest:
                return value
        # A view-change selected value may have originated in an older view.
        state = self._state(height)
        if state["prepared_hash"] == digest:
            return state["prepared_value"]
        raise BFTError("prepared value is unavailable locally")


def verify_inner_qc(votes: list[Mapping[str, Any]], members: ValidatorSet,
                    height: int, view: int, phase: str, digest: str) -> dict[str, Any]:
    if len(votes) < members.quorum_size:
        raise BFTError("inner vote certificate below quorum")
    signers = set()
    for vote in votes:
        # Existing vote primitive signatures bind round to view.
        from .consensus import verify_vote
        verify_vote(vote, members)
        if (vote["height"], vote["round"], vote["phase"], vote["value_hash"]) != (height, view, phase, digest):
            raise BFTError("inner vote certificate has conflicting statements")
        if vote["validator_id"] in signers:
            raise BFTError("inner vote certificate has duplicate signers")
        signers.add(vote["validator_id"])
    if len(signers) < members.quorum_size:
        raise BFTError("inner vote certificate below distinct quorum")
    return {"height": height, "view": view, "phase": phase, "value_hash": digest,
            "signers": sorted(signers)}
