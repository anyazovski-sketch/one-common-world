"""TLS-only public join gateway with durable replay protection and validator quorum."""
from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping, Callable

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import strict_json_loads, raw_public_key_bytes
from .public_network_bootstrap import (
    NetworkBootstrapError, verify_node_join_request, _b64d, _b64e,
)


APPROVAL_DOMAIN = b"OCW-PUBLIC-JOIN-APPROVAL-v1\0"


class PublicJoinGatewayError(ValueError):
    """Rejected public node join request or approval."""


def _request_digest(request: Mapping[str, Any]) -> str:
    return hashlib.sha256(rfc8785.dumps(dict(request))).hexdigest()


def create_join_approval(private_key: Ed25519PrivateKey, request: Mapping[str, Any],
                         decision: str = "approve", issued_at: int | None = None) -> dict[str, Any]:
    if decision not in {"approve", "reject"}:
        raise PublicJoinGatewayError("approval decision must be approve or reject")
    body = {
        "protocol": "ocw-public-join-approval", "version": "1",
        "validator_id": None, "request_digest": _request_digest(request),
        "decision": decision, "issued_at": int(time.time()) if issued_at is None else issued_at,
    }
    # The caller binds validator_id explicitly before signing through sign_join_approval.
    raise PublicJoinGatewayError("use sign_join_approval with an explicit validator_id")


def sign_join_approval(private_key: Ed25519PrivateKey, validator_id: str,
                       request: Mapping[str, Any], decision: str = "approve",
                       issued_at: int | None = None) -> dict[str, Any]:
    if not isinstance(validator_id, str) or not validator_id:
        raise PublicJoinGatewayError("validator_id is required")
    if decision not in {"approve", "reject"}:
        raise PublicJoinGatewayError("decision must be approve or reject")
    body = {"protocol": "ocw-public-join-approval", "version": "1",
            "validator_id": validator_id, "request_digest": _request_digest(request),
            "decision": decision, "issued_at": int(time.time()) if issued_at is None else issued_at}
    return {**body, "signature": _b64e(private_key.sign(APPROVAL_DOMAIN + rfc8785.dumps(body)))}


class PublicJoinStore:
    """Durable request/approval store. Nonces and request IDs are unique forever."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS join_requests (
                    request_id TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL,
                    nonce TEXT NOT NULL UNIQUE,
                    request_json BLOB NOT NULL,
                    request_digest TEXT NOT NULL,
                    status TEXT NOT NULL,
                    submitted_at INTEGER NOT NULL,
                    bft_result_json BLOB
                );
                CREATE TABLE IF NOT EXISTS join_approvals (
                    request_id TEXT NOT NULL,
                    validator_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    approval_json BLOB NOT NULL,
                    PRIMARY KEY(request_id, validator_id),
                    FOREIGN KEY(request_id) REFERENCES join_requests(request_id)
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=15000")
        return db

    def submit_request(self, request: Mapping[str, Any], manifest: Mapping[str, Any],
                       now: int | None = None) -> dict[str, Any]:
        try:
            checked = verify_node_join_request(request, manifest, now=now)
        except (NetworkBootstrapError, TypeError, ValueError) as exc:
            raise PublicJoinGatewayError("join request verification failed: " + str(exc)) from exc
        request_id = _request_digest(request)
        nonce = request["nonce"]
        encoded = rfc8785.dumps(dict(request))
        current = int(time.time()) if now is None else now
        with closing(self._connect()) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""INSERT INTO join_requests
                    (request_id,node_id,nonce,request_json,request_digest,status,submitted_at)
                    VALUES(?,?,?,?,?,'pending',?)""",
                    (request_id, checked["node_id"], nonce, encoded, request_id, current))
                db.execute("COMMIT")
            except sqlite3.IntegrityError as exc:
                db.execute("ROLLBACK")
                raise PublicJoinGatewayError("join request or nonce has already been submitted") from exc
        return {"request_id": request_id, "node_id": checked["node_id"],
                "status": "pending_review", "admitted": False}

    def get_request(self, request_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM join_requests WHERE request_id=?", (request_id,)).fetchone()
            if row is None:
                raise PublicJoinGatewayError("unknown join request")
            approvals = db.execute(
                "SELECT approval_json FROM join_approvals WHERE request_id=? ORDER BY validator_id",
                (request_id,)).fetchall()
        return {"request_id": row["request_id"], "node_id": row["node_id"],
                "status": row["status"], "submitted_at": row["submitted_at"],
                "approvals": [strict_json_loads(bytes(x["approval_json"])) for x in approvals],
                "bft_result": strict_json_loads(bytes(row["bft_result_json"])) if row["bft_result_json"] else None,
                "admitted": row["status"] == "bft_finalized"}

    def add_approval(self, request_id: str, approval: Mapping[str, Any],
                     trusted_validators: Mapping[str, Ed25519PublicKey],
                     approval_max_age: int = 86400, now: int | None = None) -> dict[str, Any]:
        fields = {"protocol", "version", "validator_id", "request_digest",
                  "decision", "issued_at", "signature"}
        if not isinstance(approval, Mapping) or set(approval) != fields:
            raise PublicJoinGatewayError("malformed validator approval")
        validator_id = approval["validator_id"]
        key = trusted_validators.get(validator_id)
        if key is None:
            raise PublicJoinGatewayError("approval signer is not a current pinned validator")
        if approval["protocol"] != "ocw-public-join-approval" or approval["version"] != "1":
            raise PublicJoinGatewayError("unsupported approval protocol")
        if approval["decision"] not in {"approve", "reject"}:
            raise PublicJoinGatewayError("invalid approval decision")
        current = int(time.time()) if now is None else now
        issued = approval["issued_at"]
        if isinstance(issued, bool) or not isinstance(issued, int) or issued > current + 30 or current - issued > approval_max_age:
            raise PublicJoinGatewayError("approval is expired or timestamp is invalid")
        with closing(self._connect()) as db:
            row = db.execute("SELECT request_digest,status FROM join_requests WHERE request_id=?",
                             (request_id,)).fetchone()
            if row is None:
                raise PublicJoinGatewayError("unknown join request")
            if row["status"] != "pending":
                raise PublicJoinGatewayError("request is no longer open for approvals")
            if approval["request_digest"] != row["request_digest"]:
                raise PublicJoinGatewayError("approval is bound to another request")
            body = {k: approval[k] for k in fields if k != "signature"}
            try:
                key.verify(_b64d(approval["signature"], "approval signature"),
                           APPROVAL_DOMAIN + rfc8785.dumps(body))
            except (InvalidSignature, ValueError) as exc:
                raise PublicJoinGatewayError("validator approval signature is invalid") from exc
            try:
                db.execute("INSERT INTO join_approvals VALUES(?,?,?,?)",
                           (request_id, validator_id, approval["decision"], rfc8785.dumps(dict(approval))))
            except sqlite3.IntegrityError as exc:
                raise PublicJoinGatewayError("validator has already reviewed this request") from exc
        return self.get_request(request_id)

    def build_bft_command(self, request_id: str,
                          trusted_validators: Mapping[str, Ed25519PublicKey],
                          quorum: int) -> dict[str, Any]:
        if quorum < (2 * len(trusted_validators)) // 3 + 1 or quorum > len(trusted_validators):
            raise PublicJoinGatewayError("approval quorum must be floor(2N/3)+1 or greater")
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM join_requests WHERE request_id=?", (request_id,)).fetchone()
            if row is None:
                raise PublicJoinGatewayError("unknown join request")
            if row["status"] != "pending":
                raise PublicJoinGatewayError("request is not pending")
            request = strict_json_loads(bytes(row["request_json"]))
            approvals = db.execute("SELECT approval_json FROM join_approvals WHERE request_id=? AND decision='approve'",
                                   (request_id,)).fetchall()
            rejects = db.execute("SELECT COUNT(*) AS n FROM join_approvals WHERE request_id=? AND decision='reject'",
                                 (request_id,)).fetchone()["n"]
        valid = []
        for item in approvals:
            approval = strict_json_loads(bytes(item["approval_json"]))
            validator_id = approval["validator_id"]
            key = trusted_validators.get(validator_id)
            if key is None:
                continue
            body = {k: approval[k] for k in approval if k != "signature"}
            try:
                key.verify(_b64d(approval["signature"], "approval signature"),
                           APPROVAL_DOMAIN + rfc8785.dumps(body))
            except (InvalidSignature, ValueError):
                continue
            valid.append(approval)
        if rejects:
            raise PublicJoinGatewayError("request has explicit validator rejection(s)")
        if len({x["validator_id"] for x in valid}) < quorum:
            raise PublicJoinGatewayError("validator approval quorum has not been reached")
        return {"operation": "network.node.admit", "request_id": request_id,
                "join_request": request, "approvals": sorted(valid, key=lambda x: x["validator_id"]),
                "assigned_role": "observer"}

    def mark_bft_result(self, request_id: str, result: Mapping[str, Any]) -> None:
        if not isinstance(result, Mapping) or result.get("status") not in {"submitted", "finalized"}:
            raise PublicJoinGatewayError("BFT result must explicitly report submitted or finalized")
        with closing(self._connect()) as db:
            row = db.execute("SELECT status FROM join_requests WHERE request_id=?", (request_id,)).fetchone()
            if row is None:
                raise PublicJoinGatewayError("unknown join request")
            target = "bft_submitted" if result["status"] == "submitted" else "bft_finalized"
            db.execute("UPDATE join_requests SET status=?,bft_result_json=? WHERE request_id=?",
                       (target, rfc8785.dumps(dict(result)), request_id))


class PublicJoinGateway:
    """TLS-only JSON/HTTP gateway. BFT submission is an explicit injected callback."""

    def __init__(self, store: PublicJoinStore, manifest: Mapping[str, Any],
                 trusted_validators: Mapping[str, Ed25519PublicKey], quorum: int,
                 bft_submitter: Callable[[Mapping[str, Any]], Any] | None = None,
                 max_body_bytes: int = 1_048_576):
        if not isinstance(manifest, Mapping) or not manifest.get("genesis_hash"):
            raise PublicJoinGatewayError("verified Genesis-pinned bootstrap manifest is required")
        if len(trusted_validators) < 4:
            raise PublicJoinGatewayError("at least four pinned validator keys are required")
        minimum = (2 * len(trusted_validators)) // 3 + 1
        if isinstance(quorum, bool) or not isinstance(quorum, int) or not minimum <= quorum <= len(trusted_validators):
            raise PublicJoinGatewayError("invalid validator approval quorum")
        if bft_submitter is not None and not callable(bft_submitter):
            raise PublicJoinGatewayError("bft_submitter must be callable")
        self.store, self.manifest = store, dict(manifest)
        self.trusted_validators, self.quorum = dict(trusted_validators), quorum
        self.bft_submitter = bft_submitter
        self.max_body_bytes = max_body_bytes

    async def submit_to_bft(self, request_id: str) -> dict[str, Any]:
        if self.bft_submitter is None:
            raise PublicJoinGatewayError("BFT submitter is not configured; request remains pending")
        command = self.store.build_bft_command(request_id, self.trusted_validators, self.quorum)
        result = self.bft_submitter(command)
        if asyncio.iscoroutine(result):
            result = await result
        if not isinstance(result, Mapping) or result.get("status") not in {"submitted", "finalized"}:
            raise PublicJoinGatewayError("BFT submitter did not confirm command submission/finality")
        self.store.mark_bft_result(request_id, result)
        return {"request_id": request_id, **dict(result), "admitted": result["status"] == "finalized"}

    async def handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if writer.get_extra_info("ssl_object") is None:
                raise PublicJoinGatewayError("TLS is required")
            header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
            if len(header) > 16384:
                raise PublicJoinGatewayError("HTTP headers too large")
            lines = header.decode("ascii").split("\r\n")
            method, path, _version = lines[0].split(" ", 2)
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            if headers.get("transfer-encoding", "").lower() not in {"", "identity"}:
                raise PublicJoinGatewayError("chunked transfer encoding is not supported")
            length = int(headers.get("content-length", "0"))
            if length < 0 or length > self.max_body_bytes:
                raise PublicJoinGatewayError("request body size is invalid")
            raw = await asyncio.wait_for(reader.readexactly(length), timeout=10) if length else b"{}"
            body = strict_json_loads(raw)
            status, response = 200, {}
            if method == "GET" and path == "/healthz":
                with closing(self.store._connect()) as db:
                    db.execute("SELECT 1").fetchone()
                response = {"status": "ok", "service": "public-join-gateway", "storage": "ok"}
            elif method == "POST" and path == "/v1/joins":
                response = self.store.submit_request(body, self.manifest)
                status = 202
            elif method == "GET" and path.startswith("/v1/joins/"):
                response = self.store.get_request(path.rsplit("/", 1)[1])
            elif method == "POST" and path.startswith("/v1/joins/") and path.endswith("/approvals"):
                request_id = path.split("/")[3]
                response = self.store.add_approval(request_id, body, self.trusted_validators)
            elif method == "POST" and path.startswith("/v1/joins/") and path.endswith("/submit"):
                request_id = path.split("/")[3]
                response = await self.submit_to_bft(request_id)
            else:
                status, response = 404, {"error": "not_found"}
        except (PublicJoinGatewayError, ValueError, KeyError, UnicodeError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, asyncio.TimeoutError) as exc:
            status, response = 400, {"error": str(exc)}
        except Exception:
            status, response = 500, {"error": "internal_error"}
        try:
            encoded = json.dumps(response, sort_keys=True, separators=(",", ":")).encode()
            reason = {200:"OK",202:"Accepted",400:"Bad Request",404:"Not Found",500:"Internal Server Error"}.get(status,"Error")
            writer.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {len(encoded)}\r\nConnection: close\r\n\r\n".encode() + encoded)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self, host: str, port: int, ssl_context):
        if ssl_context is None:
            raise PublicJoinGatewayError("TLS server SSLContext is mandatory")
        if ssl_context.minimum_version < __import__("ssl").TLSVersion.TLSv1_2:
            raise PublicJoinGatewayError("TLS 1.2 or newer is required")
        return await asyncio.start_server(self.handle_http, host, port, ssl=ssl_context,
                                           limit=self.max_body_bytes + 16384)


class BFTNodeAdmissionRegistry:
    """Replica-local node admission projection; writes only after a BFT commit callback."""

    def __init__(self, database: str | Path, manifest: Mapping[str, Any],
                 trusted_validators: Mapping[str, Ed25519PublicKey], quorum: int):
        if len(trusted_validators) < 4:
            raise PublicJoinGatewayError("at least four validator keys are required")
        minimum = (2 * len(trusted_validators)) // 3 + 1
        if isinstance(quorum, bool) or not isinstance(quorum, int) or not minimum <= quorum <= len(trusted_validators):
            raise PublicJoinGatewayError("invalid BFT node admission approval quorum")
        self.database = str(database)
        self.manifest = dict(manifest)
        self.trusted_validators = dict(trusted_validators)
        self.quorum = quorum
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS admitted_nodes (
                    node_id TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE,
                    public_key TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
                    role TEXT NOT NULL, bft_epoch INTEGER NOT NULL, bft_height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS node_admission_history (
                    bft_epoch INTEGER NOT NULL, bft_height INTEGER NOT NULL,
                    value_hash TEXT NOT NULL, command_json BLOB NOT NULL,
                    PRIMARY KEY(bft_epoch,bft_height)
                );
            """)

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=15000")
        return db

    def _validate(self, command: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        if not isinstance(command, Mapping) or set(command) != {
            "operation", "request_id", "join_request", "approvals", "assigned_role"
        }:
            raise PublicJoinGatewayError("malformed BFT node admission command")
        if command["operation"] != "network.node.admit" or command["assigned_role"] != "observer":
            raise PublicJoinGatewayError("new nodes may only be admitted as observers")
        request = command["join_request"]
        try:
            checked = verify_node_join_request(request, self.manifest,
                                               max_age_seconds=86400)
        except (NetworkBootstrapError, TypeError, ValueError) as exc:
            raise PublicJoinGatewayError("join request invalid at BFT validation: " + str(exc)) from exc
        request_id = _request_digest(request)
        if command["request_id"] != request_id:
            raise PublicJoinGatewayError("request ID does not match signed join request")
        approvals = command["approvals"]
        if not isinstance(approvals, list):
            raise PublicJoinGatewayError("approvals must be a list")
        seen = set()
        valid = []
        for approval in approvals:
            if not isinstance(approval, Mapping):
                raise PublicJoinGatewayError("malformed validator approval")
            validator_id = approval.get("validator_id")
            key = self.trusted_validators.get(validator_id)
            if key is None or validator_id in seen:
                raise PublicJoinGatewayError("unknown or duplicate validator approval")
            if approval.get("protocol") != "ocw-public-join-approval" or approval.get("version") != "1":
                raise PublicJoinGatewayError("unsupported validator approval")
            if approval.get("decision") != "approve" or approval.get("request_digest") != request_id:
                raise PublicJoinGatewayError("validator did not approve this exact request")
            issued = approval.get("issued_at")
            if isinstance(issued, bool) or not isinstance(issued, int) or abs(int(time.time()) - issued) > 86400:
                raise PublicJoinGatewayError("validator approval expired")
            body = {k: approval[k] for k in (
                "protocol", "version", "validator_id", "request_digest", "decision", "issued_at"
            )}
            try:
                key.verify(_b64d(approval.get("signature"), "approval signature"),
                           APPROVAL_DOMAIN + rfc8785.dumps(body))
            except (InvalidSignature, ValueError) as exc:
                raise PublicJoinGatewayError("validator approval signature invalid") from exc
            seen.add(validator_id)
            valid.append(dict(approval))
        if len(valid) < self.quorum:
            raise PublicJoinGatewayError("BFT node admission lacks validator approval quorum")
        return checked["node_id"], {"request_id": request_id, "join_request": dict(request),
                                     "approvals": valid, "assigned_role": "observer"}

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any], value_hash: str) -> bool:
        node_id, normalized = self._validate(command)
        if hashlib.sha256(rfc8785.dumps(dict(command))).hexdigest() != value_hash:
            raise PublicJoinGatewayError("BFT node admission value hash mismatch")
        with closing(self._connect()) as db:
            existing = db.execute("SELECT value_hash FROM node_admission_history WHERE bft_epoch=? AND bft_height=?",
                                  (epoch, height)).fetchone()
            if existing and existing["value_hash"] != value_hash:
                raise PublicJoinGatewayError("conflicting node admission at BFT position")
            admitted = db.execute("SELECT request_id FROM admitted_nodes WHERE node_id=?", (node_id,)).fetchone()
            if admitted and admitted["request_id"] != normalized["request_id"]:
                raise PublicJoinGatewayError("node ID has already been admitted by another request")
        return True

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], value_hash: str) -> bool:
        node_id, normalized = self._validate(command)
        if hashlib.sha256(rfc8785.dumps(dict(command))).hexdigest() != value_hash:
            raise PublicJoinGatewayError("BFT node admission value hash mismatch")
        request = normalized["join_request"]
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT value_hash FROM node_admission_history WHERE bft_epoch=? AND bft_height=?",
                               (epoch, height)).fetchone()
            if prior:
                if prior["value_hash"] != value_hash:
                    db.execute("ROLLBACK")
                    raise PublicJoinGatewayError("conflicting finalized node admission at BFT position")
                db.execute("COMMIT")
                return False
            existing = db.execute("SELECT request_id FROM admitted_nodes WHERE node_id=?", (node_id,)).fetchone()
            if existing and existing["request_id"] != normalized["request_id"]:
                db.execute("ROLLBACK")
                raise PublicJoinGatewayError("node ID already has a different finalized admission")
            db.execute("""INSERT OR IGNORE INTO admitted_nodes
                VALUES(?,?,?,?,?,?,?,?,?)""",
                (node_id, normalized["request_id"], request["public_key"], request["host"],
                 request["port"], "observer", epoch, height, value_hash))
            db.execute("INSERT INTO node_admission_history VALUES(?,?,?,?)",
                       (epoch, height, value_hash, rfc8785.dumps(dict(command))))
            db.execute("COMMIT")
        return True

    def status(self, node_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM admitted_nodes WHERE node_id=?", (node_id,)).fetchone()
        if row is None:
            return {"node_id": node_id, "status": "not_admitted", "admitted": False}
        return {"node_id": row["node_id"], "status": "active", "admitted": True,
                "role": row["role"], "bft_epoch": row["bft_epoch"],
                "bft_height": row["bft_height"], "request_id": row["request_id"]}
