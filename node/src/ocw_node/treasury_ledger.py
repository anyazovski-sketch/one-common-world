"""In-memory OCW Treasury Ledger reference core; not a production settlement system."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import threading
from typing import Any
import rfc8785
from pathlib import Path

from ocw_node.treasury_persistence import PersistenceError, TreasuryJournalStore
from ocw_node.treasury_snapshot import SnapshotError, read_snapshot, verify_snapshot_certificate, verify_journal_prefix, restore_snapshot_state

class LedgerError(ValueError):
    """Deterministic ledger validation failure."""

ACCOUNTS = {
    "TREASURY_AVAILABLE":"DEBIT", "TREASURY_RESERVED":"DEBIT",
    "TREASURY_DISBURSEMENT_CLEARING":"DEBIT", "TREASURY_REFUND_CLEARING":"DEBIT",
    "TREASURY_FEE_CLEARING":"DEBIT", "TREASURY_OPENING_EQUITY":"CREDIT",
    "TREASURY_FEE_INCOME":"CREDIT", "TREASURY_SETTLEMENT_OUTFLOW":"DEBIT",
    "REWARD_RESERVE_AVAILABLE":"DEBIT", "NETWORK_SETTLEMENT_CLEARING":"CREDIT",
    "TREASURY_RECOVERY_INCOME":"CREDIT", "TREASURY_CORRECTION_EQUITY":"CREDIT",
}
ASSETS = {"TREASURY_AVAILABLE","TREASURY_RESERVED","TREASURY_DISBURSEMENT_CLEARING",
          "TREASURY_REFUND_CLEARING","TREASURY_FEE_CLEARING","REWARD_RESERVE_AVAILABLE"}
AMOUNT = re.compile(r"^(0|[1-9][0-9]*)$")
WALLET_ACCOUNT = re.compile(r"^WALLET:[0-9a-f]{64}$")

def account_normal_side(account: str) -> str:
    if account in ACCOUNTS: return ACCOUNTS[account]
    if isinstance(account, str) and WALLET_ACCOUNT.fullmatch(account): return "DEBIT"
    raise LedgerError("ACCOUNT_NOT_FOUND")

def wallet_account_id(wallet_id: str) -> str:
    if not isinstance(wallet_id, str) or not wallet_id or len(wallet_id) > 256:
        raise LedgerError("WALLET_ID_INVALID")
    return "WALLET:" + sha256(wallet_id.encode("utf-8")).hexdigest()

def parse_atomic(value: str, positive: bool = False) -> int:
    if not isinstance(value, str) or not AMOUNT.fullmatch(value):
        raise LedgerError("AMOUNT_INVALID")
    result = int(value)
    if positive and result == 0:
        raise LedgerError("AMOUNT_INVALID")
    return result

def canonical_bytes(value: Any) -> bytes:
    def check(v):
        if isinstance(v, float): raise LedgerError("AMOUNT_INVALID")
        if isinstance(v, dict):
            for x in v.values(): check(x)
        elif isinstance(v, (list, tuple)):
            for x in v: check(x)
    check(value)
    return rfc8785.dumps(value)

@dataclass(frozen=True)
class Posting:
    account: str
    side: str
    amount_atomic: str

@dataclass(frozen=True)
class JournalEntry:
    sequence: int
    event_id: str
    event_type: str
    source: str
    idempotency_key: str
    postings: tuple[Posting, ...]
    previous_hash: str
    event_hash: str
    payload: dict[str, Any]

def _synchronized(method):
    """Serialize each state transition; RLock permits nested event dispatch."""
    from functools import wraps
    @wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper

class TreasuryLedger:
    """Append-only double-entry ledger with atomic reservations and replay guards."""
    def __init__(self, ledger_id: str = "ocw:treasury:one", storage_path: str | Path | None = None, snapshot_path: str | Path | None = None, snapshot_verifier=None, wallet_transfer_validator=None, wallet_deposit_validator=None, allocation_authorization_validator=None, reward_eligibility_validator=None):
        self.ledger_id = ledger_id
        self.wallet_transfer_validator = wallet_transfer_validator
        self.wallet_deposit_validator = wallet_deposit_validator
        self.allocation_authorization_validator = allocation_authorization_validator
        self.reward_eligibility_validator = reward_eligibility_validator
        self._lock = threading.RLock()
        self._balances = {k: 0 for k in ACCOUNTS}
        self._journal: list[JournalEntry] = []
        self._idempotency: dict[tuple[str,str], str] = {}
        self._event_ids: dict[str, str] = {}
        self._consensus_positions: dict[str, int] = {}
        self._reservations: dict[str, dict[str, Any]] = {}
        self._payments: dict[str, dict[str, Any]] = {}
        self._wallet_nonces: dict[str, int] = {}
        self._wallet_transactions: dict[str, str] = {}
        self._wallet_deposits: dict[str, str] = {}
        self._reward_claims: dict[str, str] = {}
        self._sequence_base = 0
        self._base_hash = "sha256:" + "0"*64
        self._last_hash = self._base_hash
        self._store = TreasuryJournalStore(storage_path) if storage_path is not None else None
        self._snapshot_path = Path(snapshot_path) if snapshot_path is not None else None
        self._compacted_journal = False
        self._loading = False
        if self._store is not None:
            self._recover_from_store(snapshot_path=snapshot_path, snapshot_verifier=snapshot_verifier)
        elif snapshot_path is not None:
            raise PersistenceError("SNAPSHOT_REQUIRES_JOURNAL_STORAGE")

    @property
    def journal(self): return tuple(self._journal)
    @property
    def last_hash(self): return self._last_hash
    @property
    def available_atomic(self): return self._balances["TREASURY_AVAILABLE"]
    @property
    def reserved_atomic(self): return self._balances["TREASURY_RESERVED"]
    def balance(self, account):
        account_normal_side(account)
        return self._balances.get(account, 0)
    def balances(self): return dict(self._balances)

    def _commit(self, event_id, event_type, source, idempotency_key, payload, postings):
        if not all((event_id, event_type, source, idempotency_key)):
            raise LedgerError("IDENTIFIER_INVALID")
        key = (source, idempotency_key)
        fingerprint = "sha256:" + sha256(canonical_bytes({
            "event_id":event_id, "event_type":event_type, "payload":payload,
            "postings":[p.__dict__ for p in postings]})).hexdigest()
        if key in self._idempotency:
            if self._idempotency[key] == fingerprint: return False
            raise LedgerError("IDEMPOTENCY_DUPLICATE")
        event_fingerprint = "sha256:" + sha256(canonical_bytes({
            "source": source, "idempotency_key": idempotency_key,
            "fingerprint": fingerprint,
        })).hexdigest()
        if event_id in self._event_ids:
            if self._event_ids[event_id] == event_fingerprint:
                return False
            raise LedgerError("EVENT_ID_CONFLICT")
        consensus_parts = event_id.split(":")
        consensus_epoch = consensus_height = None
        if (len(consensus_parts) == 3 and consensus_parts[0] == "bft"
                and consensus_parts[1].isdigit() and consensus_parts[2].isdigit()):
            consensus_epoch, consensus_height = consensus_parts[1], int(consensus_parts[2])
            previous_height = self._consensus_positions.get(consensus_epoch, -1)
            if consensus_height <= previous_height:
                raise LedgerError("CONSENSUS_POSITION_NOT_MONOTONIC")
        metadata_only = event_type == "treasury.payment.authorized.v1" and len(postings) == 0
        if not event_type.endswith(".v1") or (len(postings) < 2 and not metadata_only):
            raise LedgerError("SCHEMA_INVALID")
        debit = credit = 0
        delta = {k:0 for k in self._balances}
        for p in postings:
            normal_side = account_normal_side(p.account)
            if p.account not in delta: delta[p.account] = 0
            if p.side not in ("DEBIT","CREDIT"): raise LedgerError("SCHEMA_INVALID")
            n = parse_atomic(p.amount_atomic, True)
            if p.side == "DEBIT": debit += n
            else: credit += n
            delta[p.account] += n if p.side == normal_side else -n
        if debit != credit: raise LedgerError("JOURNAL_UNBALANCED")
        projected = dict(self._balances)
        for account, change in delta.items(): projected[account] = projected.get(account, 0) + change
        if any(projected[k] < 0 for k in ASSETS) or any(v < 0 for k, v in projected.items() if WALLET_ACCOUNT.fullmatch(k)):
            raise LedgerError("INSUFFICIENT_AVAILABLE_BALANCE")
        if any(v < 0 for v in projected.values()): raise LedgerError("STATE_CONFLICT")
        body = {"ledger_id":self.ledger_id,"sequence":self._sequence_base+len(self._journal)+1,
                "event_id":event_id,"event_type":event_type,"source":source,
                "idempotency_key":idempotency_key,"payload":payload,
                "postings":[p.__dict__ for p in postings],"previous_hash":self._last_hash}
        digest = "sha256:" + sha256(canonical_bytes(body)).hexdigest()
        entry = JournalEntry(self._sequence_base+len(self._journal)+1,event_id,event_type,source,
                             idempotency_key,tuple(postings),self._last_hash,digest,dict(payload))
        if self._store is not None and not self._loading:
            self._store.append({
                "ledger_id": self.ledger_id, "sequence": entry.sequence,
                "event_id": entry.event_id, "event_type": entry.event_type,
                "source": entry.source, "idempotency_key": entry.idempotency_key,
                "payload": entry.payload,
                "postings": [p.__dict__ for p in entry.postings],
                "previous_hash": entry.previous_hash, "event_hash": entry.event_hash,
            })
        self._balances = projected
        self._journal.append(entry)
        self._idempotency[key] = fingerprint
        self._event_ids[event_id] = event_fingerprint
        if consensus_epoch is not None:
            self._consensus_positions[consensus_epoch] = consensus_height
        self._last_hash = digest
        return True


    def verify_persistence_integrity(self):
        """Verify the complete durable journal, including any snapshotted prefix."""
        with self._lock:
            if self._store is None:
                return True
            try:
                records = self._store.read_all()
            except PersistenceError:
                return False
            anchor_path = self._store.path.with_name(self._store.path.name + ".snapshot-anchor")
            if anchor_path.exists():
                if self._snapshot_path is None or not self._snapshot_path.is_file():
                    return False
                try:
                    anchor = json.loads(anchor_path.read_text("utf-8"))
                    snapshot = read_snapshot(self._snapshot_path)
                    expected_anchor = {
                        "format": "ocw.treasury.snapshot-anchor.v1",
                        "ledger_id": self.ledger_id,
                        "sequence": snapshot["sequence"],
                        "last_hash": snapshot["last_hash"],
                        "snapshot_hash": snapshot["snapshot_hash"],
                    }
                    if anchor != expected_anchor:
                        return False
                except Exception:
                    return False
            elif self._compacted_journal:
                return False
            base_sequence = self._sequence_base
            previous = self._base_hash if base_sequence else "sha256:" + "0" * 64
            required = {"ledger_id", "sequence", "event_id", "event_type", "source",
                        "idempotency_key", "payload", "postings", "previous_hash", "event_hash"}
            # A compacted journal contains only the suffix after the trusted snapshot.
            # A legacy full journal may still contain the complete prefix.
            compacted = bool(base_sequence and (
                not records or records[0].get("sequence") == base_sequence + 1))
            expected_start = base_sequence + 1 if compacted else 1
            if base_sequence and not compacted and len(records) < base_sequence:
                return False
            for sequence, record in enumerate(records, start=expected_start):
                if (not isinstance(record, dict) or set(record) != required
                        or record.get("ledger_id") != self.ledger_id
                        or record.get("sequence") != sequence
                        or record.get("previous_hash") != previous
                        or not isinstance(record.get("payload"), dict)
                        or not isinstance(record.get("postings"), list)):
                    return False
                body = {key: record[key] for key in (
                    "ledger_id", "sequence", "event_id", "event_type", "source",
                    "idempotency_key", "payload", "postings", "previous_hash")}
                expected = "sha256:" + sha256(canonical_bytes(body)).hexdigest()
                if record.get("event_hash") != expected:
                    return False
                previous = expected
            expected_total = (len(self._journal) if compacted
                              else self._sequence_base + len(self._journal))
            return (len(records) == expected_total and previous == self._last_hash)

    def export_snapshot_state(self):
        """Return deterministic, JSON-safe state for a signed checkpoint."""
        return {
            "balances": {key: str(value) for key, value in sorted(self._balances.items())},
            "reservations": {
                key: {"payload": value["payload"], "event_id": value["event_id"],
                      "original": str(value["original"]), "settled": str(value["settled"]),
                      "released": str(value["released"])}
                for key, value in sorted(self._reservations.items())
            },
            "payments": {
                key: {name: (str(value) if name == "amount" else value)
                      for name, value in sorted(item.items())}
                for key, item in sorted(self._payments.items())
            },
            "idempotency": [
                {"source": source, "idempotency_key": key, "fingerprint": fingerprint}
                for (source, key), fingerprint in sorted(self._idempotency.items())
            ],
            "event_ids": dict(sorted(self._event_ids.items())),
            "wallet_nonces": dict(sorted(self._wallet_nonces.items())),
            "wallet_transactions": dict(sorted(self._wallet_transactions.items())),
            "wallet_deposits": dict(sorted(self._wallet_deposits.items())),
            "reward_claims": dict(sorted(self._reward_claims.items())),
            "consensus_positions": dict(sorted(self._consensus_positions.items())),
        }

    def create_snapshot(self, snapshot_path, certificate):
        from ocw_node.treasury_snapshot import write_snapshot
        with self._lock:
            if not self.verify_hash_chain():
                raise SnapshotError("SNAPSHOT_SOURCE_LEDGER_INVALID")
            return write_snapshot(snapshot_path, self, certificate)

    def _recover_from_store(self, snapshot_path=None, snapshot_verifier=None):
        """Rebuild state from a verified snapshot and journal suffix, or full journal."""
        try:
            records = self._store.read_all()
            start_sequence = 0
            replay_records = records
            anchor_path = self._store.path.with_name(self._store.path.name + ".snapshot-anchor")
            anchor_manifest = None
            if anchor_path.exists():
                try:
                    anchor_manifest = json.loads(anchor_path.read_text("utf-8"))
                except Exception as exc:
                    raise PersistenceError("SNAPSHOT_ANCHOR_MANIFEST_INVALID") from exc
                if snapshot_path is None or not Path(snapshot_path).is_file():
                    raise PersistenceError("COMPACTED_JOURNAL_SNAPSHOT_MISSING")
            if snapshot_path is not None and Path(snapshot_path).exists():
                document = read_snapshot(snapshot_path)
                if anchor_manifest is not None:
                    expected_anchor = {
                        "format": "ocw.treasury.snapshot-anchor.v1",
                        "ledger_id": self.ledger_id,
                        "sequence": document["sequence"],
                        "last_hash": document["last_hash"],
                        "snapshot_hash": document["snapshot_hash"],
                    }
                    if anchor_manifest != expected_anchor:
                        raise SnapshotError("SNAPSHOT_ANCHOR_MANIFEST_MISMATCH")
                verify_snapshot_certificate(document, snapshot_verifier)
                snapshot_sequence = document["sequence"]
                if records and records[0].get("sequence") == 1:
                    # Backward-compatible full journal: verify its hash prefix.
                    verify_journal_prefix(records, document, self.ledger_id)
                    replay_records = records[snapshot_sequence:]
                else:
                    # Fast-recovery journal: only the suffix is retained. The
                    # first suffix record must chain directly from the snapshot.
                    self._compacted_journal = True
                    if anchor_manifest is None:
                        raise SnapshotError("SNAPSHOT_ANCHOR_MANIFEST_REQUIRED")
                    if document["ledger_id"] != self.ledger_id:
                        raise SnapshotError("SNAPSHOT_LEDGER_ID_MISMATCH")
                    if records:
                        first = records[0]
                        if (first.get("sequence") != snapshot_sequence + 1
                                or first.get("previous_hash") != document["last_hash"]):
                            raise SnapshotError("SNAPSHOT_SUFFIX_ANCHOR_MISMATCH")
                    restore_snapshot_state(self, document)
                    replay_records = records
                if self._sequence_base == 0:
                    restore_snapshot_state(self, document)
                start_sequence = snapshot_sequence
            elif records and records[0].get("sequence") != 1:
                raise PersistenceError("COMPACTED_JOURNAL_REQUIRES_TRUSTED_SNAPSHOT")
            self._loading = True
            for index, record in enumerate(replay_records, start=start_sequence + 1):
                required = {"ledger_id", "sequence", "event_id", "event_type", "source",
                            "idempotency_key", "payload", "postings", "previous_hash", "event_hash"}
                if set(record) != required or record.get("ledger_id") != self.ledger_id:
                    raise PersistenceError("JOURNAL_RECORD_SCHEMA_INVALID")
                if record.get("sequence") != index or not isinstance(record.get("payload"), dict):
                    raise PersistenceError("JOURNAL_SEQUENCE_INVALID")
                raw_postings = record.get("postings")
                if not isinstance(raw_postings, list):
                    raise PersistenceError("JOURNAL_POSTINGS_INVALID")
                try:
                    postings = [Posting(**item) for item in raw_postings]
                except (TypeError, KeyError) as exc:
                    raise PersistenceError("JOURNAL_POSTINGS_INVALID") from exc
                before_hash = self._last_hash
                try:
                    appended = self._commit(
                        event_id=record["event_id"], event_type=record["event_type"],
                        source=record["source"], idempotency_key=record["idempotency_key"],
                        payload=record["payload"], postings=postings,
                    )
                except LedgerError as exc:
                    raise PersistenceError("JOURNAL_FINANCIAL_INVARIANT_FAILED") from exc
                if not appended:
                    raise PersistenceError("JOURNAL_DUPLICATE_EVENT")
                entry = self._journal[-1]
                if (entry.previous_hash != record["previous_hash"]
                        or entry.event_hash != record["event_hash"]
                        or before_hash != record["previous_hash"]):
                    raise PersistenceError("JOURNAL_HASH_MISMATCH")
                self._restore_derived_state(entry)
            if not self.verify_hash_chain():
                raise PersistenceError("JOURNAL_HASH_CHAIN_INVALID")
        except (PersistenceError, SnapshotError):
            raise
        except Exception as exc:
            raise PersistenceError("JOURNAL_RECOVERY_FAILED") from exc
        finally:
            self._loading = False

    def _restore_derived_state(self, entry):
        payload = entry.payload
        if entry.event_type == "treasury.autonomous.reservation.created.v1":
            if self.allocation_authorization_validator is None:
                raise PersistenceError("JOURNAL_ALLOCATION_VERIFIER_REQUIRED")
            try:
                accepted = self.allocation_authorization_validator(dict(payload))
            except Exception as exc:
                raise PersistenceError("JOURNAL_ALLOCATION_AUTHORIZATION_INVALID") from exc
            if accepted is not True:
                raise PersistenceError("JOURNAL_ALLOCATION_AUTHORIZATION_INVALID")
        if entry.event_type == "economy.reward.claimed.v1":
            required = {
                "claim_id", "reward_type", "source_id", "beneficiary_one_id",
                "destination_wallet", "beneficiary_role", "amount_atomic",
                "eligibility_proof_digest", "identity_binding_digest",
                "authorization_proof", "registered_coauthor_one_ids",
            }
            if not isinstance(payload, dict) or set(payload) != required:
                raise PersistenceError("JOURNAL_REWARD_CLAIM_SCHEMA_INVALID")
            if not all(isinstance(payload[key], str) and payload[key]
                       for key in required - {"registered_coauthor_one_ids"}):
                raise PersistenceError("JOURNAL_REWARD_CLAIM_SCHEMA_INVALID")
            coauthors = payload["registered_coauthor_one_ids"]
            if (not isinstance(coauthors, list)
                    or any(not isinstance(item, str) or not item for item in coauthors)
                    or len(coauthors) != len(set(coauthors))):
                raise PersistenceError("JOURNAL_REWARD_CLAIM_SCHEMA_INVALID")
            if (not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["eligibility_proof_digest"])
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["identity_binding_digest"])):
                raise PersistenceError("JOURNAL_REWARD_CLAIM_PROOF_DIGEST_INVALID")
            rules = {
                "REFERENDUM_VOTE": ("VOTER", "100"),
                "ACCEPTED_INITIATIVE": ("ORIGINAL_AUTHOR", "10000"),
                "ORIGINAL_CREATOR_MAINNET": ("ORIGINAL_CREATOR", "10000000000000"),
            }
            if rules.get(payload["reward_type"]) != (
                    payload["beneficiary_role"], payload["amount_atomic"]):
                raise PersistenceError("JOURNAL_REWARD_CLAIM_RULE_INVALID")
            if payload["reward_type"] == "REFERENDUM_VOTE" and coauthors:
                raise PersistenceError("JOURNAL_REWARD_CLAIM_SCHEMA_INVALID")
            if payload["reward_type"] == "ACCEPTED_INITIATIVE" and coauthors:
                raise PersistenceError("JOURNAL_INITIATIVE_COAUTHOR_POLICY_REQUIRED")
            claim_scope = {
                "reward_type": payload["reward_type"],
                "source_id": payload["source_id"],
            }
            if payload["reward_type"] != "ORIGINAL_CREATOR_MAINNET":
                claim_scope["beneficiary_one_id"] = payload["beneficiary_one_id"]
            expected_claim_id = "reward:" + sha256(canonical_bytes(claim_scope)).hexdigest()
            expected_postings = (
                Posting(wallet_account_id(payload["destination_wallet"]),
                        "DEBIT", payload["amount_atomic"]),
                Posting("REWARD_RESERVE_AVAILABLE", "CREDIT", payload["amount_atomic"]),
            )
            if (payload["claim_id"] != expected_claim_id
                    or entry.idempotency_key != expected_claim_id
                    or not re.fullmatch(r"bft:[0-9]+:[0-9]+", entry.event_id)
                    or entry.postings != expected_postings):
                raise PersistenceError("JOURNAL_REWARD_CLAIM_BINDING_INVALID")
            if self.reward_eligibility_validator is None:
                raise PersistenceError("JOURNAL_REWARD_ELIGIBILITY_VERIFIER_REQUIRED")
            try:
                accepted = self.reward_eligibility_validator(dict(payload))
            except Exception as exc:
                raise PersistenceError("JOURNAL_REWARD_ELIGIBILITY_INVALID") from exc
            if accepted is not True:
                raise PersistenceError("JOURNAL_REWARD_ELIGIBILITY_INVALID")
            scope_key = self._reward_scope_key(payload)
            fingerprint = "sha256:" + sha256(canonical_bytes(payload)).hexdigest()
            if scope_key in self._reward_claims:
                raise PersistenceError("JOURNAL_DUPLICATE_REWARD_CLAIM")
            self._reward_claims[scope_key] = fingerprint
        if entry.event_type == "economy.wallet.deposit.settled.v1":
            if self.wallet_deposit_validator is None:
                raise PersistenceError("JOURNAL_WALLET_DEPOSIT_VERIFIER_REQUIRED")
            try:
                accepted = self.wallet_deposit_validator(dict(payload))
            except Exception as exc:
                raise PersistenceError("JOURNAL_WALLET_DEPOSIT_PROOF_INVALID") from exc
            if accepted is not True:
                raise PersistenceError("JOURNAL_WALLET_DEPOSIT_PROOF_INVALID")
            deposit_id = payload.get("deposit_id")
            fingerprint = "sha256:" + sha256(canonical_bytes(payload)).hexdigest()
            if deposit_id in self._wallet_deposits:
                raise PersistenceError("JOURNAL_DUPLICATE_WALLET_DEPOSIT")
            self._wallet_deposits[deposit_id] = fingerprint
        elif entry.event_type == "economy.wallet.transfer.settled.v1":
            if self.wallet_transfer_validator is None:
                raise PersistenceError("JOURNAL_WALLET_TRANSFER_VERIFIER_REQUIRED")
            try:
                accepted = self.wallet_transfer_validator(dict(payload))
            except Exception as exc:
                raise PersistenceError("JOURNAL_WALLET_TRANSFER_SIGNATURE_INVALID") from exc
            if accepted is not True:
                raise PersistenceError("JOURNAL_WALLET_TRANSFER_SIGNATURE_INVALID")
            sender = payload.get("sender_wallet")
            nonce = payload.get("nonce")
            if (not isinstance(sender, str) or not sender or type(nonce) is not int
                    or nonce <= self._wallet_nonces.get(sender, 0)):
                raise PersistenceError("JOURNAL_WALLET_NONCE_INVALID")
            self._wallet_nonces[sender] = nonce
            transaction_id = payload.get("transaction_id")
            fingerprint = "sha256:" + sha256(canonical_bytes(payload)).hexdigest()
            if transaction_id in self._wallet_transactions:
                raise PersistenceError("JOURNAL_DUPLICATE_WALLET_TRANSACTION")
            self._wallet_transactions[transaction_id] = fingerprint
        elif entry.event_type in {"treasury.reservation.created.v1", "treasury.autonomous.reservation.created.v1"}:
            amount = parse_atomic(payload["amount_atomic"], True)
            reservation_id = payload["reservation_id"]
            if reservation_id in self._reservations:
                raise PersistenceError("JOURNAL_DUPLICATE_RESERVATION")
            self._reservations[reservation_id] = {
                "payload": dict(payload), "event_id": entry.event_id,
                "original": amount, "settled": 0, "released": 0,
            }
        elif entry.event_type == "treasury.reservation.released.v1":
            reservation = self._reservations.get(payload["reservation_id"])
            amount = parse_atomic(payload["amount_atomic"], True)
            if reservation is None:
                raise PersistenceError("JOURNAL_RESERVATION_NOT_FOUND")
            remaining = reservation["original"] - reservation["settled"] - reservation["released"]
            if amount > remaining:
                raise PersistenceError("JOURNAL_RESERVATION_EXCEEDED")
            reservation["released"] += amount
        elif entry.event_type == "treasury.payment.settled.v1":
            reservation = self._reservations.get(payload["reservation_id"])
            amount = parse_atomic(payload["amount_atomic"], True)
            if reservation is None:
                raise PersistenceError("JOURNAL_RESERVATION_NOT_FOUND")
            if payload["destination_wallet"] != reservation["payload"]["destination_wallet"]:
                raise PersistenceError("JOURNAL_RECIPIENT_MISMATCH")
            remaining = reservation["original"] - reservation["settled"] - reservation["released"]
            if amount > remaining:
                raise PersistenceError("JOURNAL_RESERVATION_EXCEEDED")
            payment_id = payload["payment_id"]
            existing = self._payments.get(payment_id)
            expected = {"reservation_id": payload["reservation_id"], "amount": amount,
                        "destination_wallet": payload["destination_wallet"],
                        "authorization_digest": payload["authorization_digest"]}
            if existing is not None and any(existing.get(key) != value for key, value in expected.items()):
                raise PersistenceError("JOURNAL_PAYMENT_AUTHORIZATION_MISMATCH")
            reservation["settled"] += amount
            self._payments[payment_id] = {**expected, "status": "SETTLED"}
        elif entry.event_type == "treasury.payment.authorized.v1":
            payment_id = payload["payment_id"]
            reservation = self._reservations.get(payload["reservation_id"])
            amount = parse_atomic(payload["amount_atomic"], True)
            if reservation is None or payload["destination_wallet"] != reservation["payload"]["destination_wallet"]:
                raise PersistenceError("JOURNAL_AUTHORIZATION_INVALID")
            if amount > reservation["original"] - reservation["settled"] - reservation["released"]:
                raise PersistenceError("JOURNAL_AUTHORIZATION_EXCEEDS_RESERVATION")
            expected = {"reservation_id": payload["reservation_id"], "amount": amount,
                        "destination_wallet": payload["destination_wallet"],
                        "authorization_digest": payload["authorization_digest"], "status": "AUTHORIZED"}
            if payment_id in self._payments:
                raise PersistenceError("JOURNAL_DUPLICATE_PAYMENT")
            self._payments[payment_id] = expected

    @_synchronized
    def _create_autonomous_reservation(self, payload, event_id, idempotency_key):
        required = {"reservation_id", "award_id", "application_id",
                    "beneficiary_one_id", "destination_wallet", "amount_atomic",
                    "allocation_epoch", "policy_version", "policy_digest",
                    "evidence_digest", "authorization_proof"}
        if not isinstance(payload, dict) or set(payload) != required:
            raise LedgerError("AUTONOMOUS_ALLOCATION_SCHEMA_INVALID")
        if (not all(isinstance(payload[key], str) and payload[key]
                    for key in required if key != "allocation_epoch")
                or type(payload["allocation_epoch"]) is not int
                or payload["allocation_epoch"] < 0
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["policy_digest"])
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["evidence_digest"])):
            raise LedgerError("AUTONOMOUS_ALLOCATION_SCHEMA_INVALID")
        if not re.fullmatch(r"bft:[0-9]+:[0-9]+", event_id):
            raise LedgerError("AUTONOMOUS_ALLOCATION_REQUIRES_BFT_FINALITY")
        amount = parse_atomic(payload["amount_atomic"], True)
        if self.allocation_authorization_validator is None:
            raise LedgerError("ALLOCATION_AUTHORIZATION_VERIFIER_REQUIRED")
        try:
            accepted = self.allocation_authorization_validator(dict(payload))
        except Exception as exc:
            raise LedgerError("ALLOCATION_AUTHORIZATION_INVALID") from exc
        if accepted is not True:
            raise LedgerError("ALLOCATION_AUTHORIZATION_INVALID")
        reservation_id = payload["reservation_id"]
        if reservation_id in self._reservations:
            old = self._reservations[reservation_id]
            if old["payload"] == payload:
                return False
            raise LedgerError("STATE_CONFLICT")
        committed = self._commit(
            event_id, "treasury.autonomous.reservation.created.v1", "allocation",
            idempotency_key, payload, [
                Posting("TREASURY_RESERVED", "DEBIT", payload["amount_atomic"]),
                Posting("TREASURY_AVAILABLE", "CREDIT", payload["amount_atomic"]),
            ])
        if committed:
            self._reservations[reservation_id] = {
                "payload": dict(payload), "event_id": event_id,
                "original": amount, "settled": 0, "released": 0,
            }
        return committed

    @staticmethod
    def _reward_scope_key(payload):
        scope = {
            "reward_type": payload["reward_type"],
            "source_id": payload["source_id"],
        }
        # The creator reward is a single network-wide entitlement, not one
        # entitlement per claimant. The verifier pins the sole genesis creator.
        if payload["reward_type"] != "ORIGINAL_CREATOR_MAINNET":
            scope["beneficiary_one_id"] = payload["beneficiary_one_id"]
        return sha256(canonical_bytes(scope)).hexdigest()

    @_synchronized
    def _settle_reward_claim(self, payload, event_id, idempotency_key):
        required = {
            "claim_id", "reward_type", "source_id", "beneficiary_one_id",
            "destination_wallet", "beneficiary_role", "amount_atomic",
            "eligibility_proof_digest", "identity_binding_digest",
            "authorization_proof", "registered_coauthor_one_ids",
        }
        if not isinstance(payload, dict) or set(payload) != required:
            raise LedgerError("REWARD_CLAIM_SCHEMA_INVALID")
        string_fields = required - {"registered_coauthor_one_ids"}
        if not all(isinstance(payload[key], str) and payload[key]
                   for key in string_fields):
            raise LedgerError("REWARD_CLAIM_SCHEMA_INVALID")
        coauthors = payload["registered_coauthor_one_ids"]
        if (not isinstance(coauthors, list)
                or any(not isinstance(item, str) or not item for item in coauthors)
                or len(coauthors) != len(set(coauthors))):
            raise LedgerError("REWARD_CLAIM_SCHEMA_INVALID")
        if (not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["eligibility_proof_digest"])
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["identity_binding_digest"])):
            raise LedgerError("REWARD_CLAIM_PROOF_DIGEST_INVALID")
        reward_rules = {
            "REFERENDUM_VOTE": ("VOTER", "100"),
            "ACCEPTED_INITIATIVE": ("ORIGINAL_AUTHOR", "10000"),
            "ORIGINAL_CREATOR_MAINNET": ("ORIGINAL_CREATOR", "10000000000000"),
        }
        rule = reward_rules.get(payload["reward_type"])
        if rule is None or (payload["beneficiary_role"], payload["amount_atomic"]) != rule:
            raise LedgerError("REWARD_CLAIM_RULE_INVALID")
        if payload["reward_type"] == "REFERENDUM_VOTE" and coauthors:
            raise LedgerError("REWARD_CLAIM_SCHEMA_INVALID")
        if payload["reward_type"] == "ACCEPTED_INITIATIVE" and coauthors:
            raise LedgerError("INITIATIVE_COAUTHOR_ALLOCATION_POLICY_REQUIRED")
        claim_scope = {
            "reward_type": payload["reward_type"],
            "source_id": payload["source_id"],
        }
        if payload["reward_type"] != "ORIGINAL_CREATOR_MAINNET":
            claim_scope["beneficiary_one_id"] = payload["beneficiary_one_id"]
        expected_claim_id = "reward:" + sha256(canonical_bytes(claim_scope)).hexdigest()
        if (payload["claim_id"] != expected_claim_id
                or idempotency_key != expected_claim_id
                or not re.fullmatch(r"bft:[0-9]+:[0-9]+", event_id)):
            raise LedgerError("REWARD_CLAIM_REQUIRES_BFT_FINALITY")
        scope_key = self._reward_scope_key(payload)
        fingerprint = "sha256:" + sha256(canonical_bytes(payload)).hexdigest()
        prior = self._reward_claims.get(scope_key)
        if prior is not None:
            if prior == fingerprint:
                return False
            raise LedgerError("REWARD_CLAIM_CONFLICT")
        if self.reward_eligibility_validator is None:
            raise LedgerError("REWARD_ELIGIBILITY_VERIFIER_REQUIRED")
        try:
            accepted = self.reward_eligibility_validator(dict(payload))
        except Exception as exc:
            raise LedgerError("REWARD_ELIGIBILITY_INVALID") from exc
        if accepted is not True:
            raise LedgerError("REWARD_ELIGIBILITY_INVALID")
        committed = self._commit(
            event_id, "economy.reward.claimed.v1", "reward", idempotency_key,
            payload, [
                Posting(wallet_account_id(payload["destination_wallet"]),
                        "DEBIT", payload["amount_atomic"]),
                Posting("REWARD_RESERVE_AVAILABLE", "CREDIT", payload["amount_atomic"]),
            ])
        if committed:
            self._reward_claims[scope_key] = fingerprint
        return committed

    @_synchronized
    def _settle_wallet_deposit(self, payload, event_id, idempotency_key):
        required = {"deposit_id", "wallet_id", "one_id", "amount_atomic",
                    "settlement_reference", "proof_digest"}
        if not isinstance(payload, dict) or set(payload) != required:
            raise LedgerError("WALLET_DEPOSIT_SCHEMA_INVALID")
        if not all(isinstance(payload[k], str) and payload[k] for k in required):
            raise LedgerError("WALLET_DEPOSIT_SCHEMA_INVALID")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", payload["proof_digest"]):
            raise LedgerError("WALLET_DEPOSIT_SCHEMA_INVALID")
        parse_atomic(payload["amount_atomic"], True)
        if (not re.fullmatch(r"bft:[0-9]+:[0-9]+", event_id)
                or idempotency_key != payload["deposit_id"]):
            raise LedgerError("WALLET_DEPOSIT_REQUIRES_BFT_FINALITY")
        deposit_fingerprint = "sha256:" + sha256(canonical_bytes(payload)).hexdigest()
        prior_deposit = self._wallet_deposits.get(payload["deposit_id"])
        if prior_deposit is not None:
            if prior_deposit == deposit_fingerprint:
                return False
            raise LedgerError("WALLET_DEPOSIT_ID_CONFLICT")
        if self.wallet_deposit_validator is None:
            raise LedgerError("WALLET_DEPOSIT_VERIFIER_REQUIRED")
        try:
            accepted = self.wallet_deposit_validator(dict(payload))
        except Exception as exc:
            raise LedgerError("WALLET_DEPOSIT_PROOF_INVALID") from exc
        if accepted is not True:
            raise LedgerError("WALLET_DEPOSIT_PROOF_INVALID")
        committed = self._commit(event_id, "economy.wallet.deposit.settled.v1", "wallet-deposit",
                                 idempotency_key, payload, [
            Posting(wallet_account_id(payload["wallet_id"]), "DEBIT", payload["amount_atomic"]),
            Posting("NETWORK_SETTLEMENT_CLEARING", "CREDIT", payload["amount_atomic"]),
        ])
        if committed:
            self._wallet_deposits[payload["deposit_id"]] = deposit_fingerprint
        return committed

    @_synchronized
    def _settle_wallet_transfer(self, payload, event_id, idempotency_key):
        required = {"transaction_id", "sender_wallet", "recipient_wallet",
                    "sender_one_id", "recipient_one_id", "amount_atomic",
                    "fixed_fee_atomic", "percentage_fee_atomic", "total_fee_atomic",
                    "treasury_share_atomic", "reward_reserve_share_atomic",
                    "nonce", "fee_parameter_version", "authorization_signature"}
        if not isinstance(payload, dict) or set(payload) != required:
            raise LedgerError("WALLET_TRANSFER_SCHEMA_INVALID")
        if not all(isinstance(payload[k], str) and payload[k] for k in
                   ("transaction_id", "sender_wallet", "recipient_wallet",
                    "sender_one_id", "recipient_one_id", "fee_parameter_version",
                    "authorization_signature")):
            raise LedgerError("WALLET_TRANSFER_IDENTITY_INVALID")
        if payload["sender_wallet"] == payload["recipient_wallet"]:
            raise LedgerError("WALLET_TRANSFER_SELF_NOT_ALLOWED")
        if isinstance(payload["nonce"], bool) or not isinstance(payload["nonce"], int) or payload["nonce"] < 1:
            raise LedgerError("WALLET_NONCE_INVALID")
        amount = parse_atomic(payload["amount_atomic"], True)
        fixed_fee = parse_atomic(payload["fixed_fee_atomic"], True)
        percentage_fee = parse_atomic(payload["percentage_fee_atomic"])
        total_fee = parse_atomic(payload["total_fee_atomic"], True)
        treasury_share = parse_atomic(payload["treasury_share_atomic"])
        reward_share = parse_atomic(payload["reward_reserve_share_atomic"])
        expected_percentage = (amount * 50 + 9999) // 10000
        expected_total = 1 + expected_percentage
        expected_reward = expected_total // 2
        expected_treasury = expected_total - expected_reward
        if (fixed_fee != 1 or percentage_fee != expected_percentage
                or total_fee != expected_total or reward_share != expected_reward
                or treasury_share != expected_treasury
                or treasury_share + reward_share != total_fee
                or payload["fee_parameter_version"] != "ONE-FEE-0.1.2"):
            raise LedgerError("WALLET_FEE_PARAMETERS_INVALID")
        if (not re.fullmatch(r"bft:[0-9]+:[0-9]+", event_id)
                or idempotency_key != payload["transaction_id"]):
            raise LedgerError("WALLET_TRANSFER_REQUIRES_BFT_FINALITY")
        # Persisted payload fingerprints keep retries idempotent after snapshot compaction.
        transaction_fingerprint = "sha256:" + sha256(canonical_bytes(payload)).hexdigest()
        prior_transaction = self._wallet_transactions.get(payload["transaction_id"])
        if prior_transaction is not None:
            if prior_transaction == transaction_fingerprint:
                return False
            raise LedgerError("WALLET_TRANSACTION_ID_CONFLICT")
        if event_id not in self._event_ids:
            previous_nonce = self._wallet_nonces.get(payload["sender_wallet"], 0)
            if payload["nonce"] <= previous_nonce:
                raise LedgerError("WALLET_NONCE_REPLAY")
            if self.wallet_transfer_validator is None:
                raise LedgerError("WALLET_AUTHORIZATION_VERIFIER_REQUIRED")
            try:
                accepted = self.wallet_transfer_validator(dict(payload))
            except Exception as exc:
                raise LedgerError("WALLET_SIGNATURE_INVALID") from exc
            if accepted is not True:
                raise LedgerError("WALLET_SIGNATURE_INVALID")
        sender_account = wallet_account_id(payload["sender_wallet"])
        recipient_account = wallet_account_id(payload["recipient_wallet"])
        postings = [
            Posting(sender_account, "CREDIT", str(amount + total_fee)),
            Posting(recipient_account, "DEBIT", payload["amount_atomic"]),
            Posting("TREASURY_AVAILABLE", "DEBIT", payload["treasury_share_atomic"]),
        ]
        if reward_share:
            postings.append(Posting("REWARD_RESERVE_AVAILABLE", "DEBIT",
                                    payload["reward_reserve_share_atomic"]))
        committed = self._commit(event_id, "economy.wallet.transfer.settled.v1", "wallet",
                                 idempotency_key, payload, postings)
        if committed:
            self._wallet_nonces[payload["sender_wallet"]] = payload["nonce"]
            self._wallet_transactions[payload["transaction_id"]] = transaction_fingerprint
        return committed

    @_synchronized
    def fund_genesis(self, amount_atomic, event_id, idempotency_key="genesis:opening"):
        parse_atomic(amount_atomic, True)
        if self._sequence_base + len(self._journal) > 0 and ("genesis", idempotency_key) not in self._idempotency:
            raise LedgerError("STATE_CONFLICT")
        return self._commit(event_id,"treasury.genesis.funded.v1","genesis",idempotency_key,
            {"amount_atomic":amount_atomic},[
            Posting("TREASURY_AVAILABLE","DEBIT",amount_atomic),
            Posting("TREASURY_OPENING_EQUITY","CREDIT",amount_atomic)])

    @_synchronized
    def reserve(self, reservation_id, award_id, beneficiary_one_id, destination_wallet,
                amount_atomic, event_id, idempotency_key):
        amount = parse_atomic(amount_atomic, True)
        if not all((reservation_id,award_id,beneficiary_one_id,destination_wallet)):
            raise LedgerError("IDENTIFIER_INVALID")
        payload = {"reservation_id":reservation_id,"award_id":award_id,
                   "beneficiary_one_id":beneficiary_one_id,"destination_wallet":destination_wallet,
                   "amount_atomic":amount_atomic}
        if reservation_id in self._reservations:
            old = self._reservations[reservation_id]
            if old["payload"] == payload and old["event_id"] == event_id: return False
            raise LedgerError("STATE_CONFLICT")
        ok = self._commit(event_id,"treasury.reservation.created.v1","allocation",
            idempotency_key,payload,[
            Posting("TREASURY_RESERVED","DEBIT",amount_atomic),
            Posting("TREASURY_AVAILABLE","CREDIT",amount_atomic)])
        if ok: self._reservations[reservation_id] = {
            "payload":payload,"event_id":event_id,"original":amount,"settled":0,"released":0}
        return ok

    @_synchronized
    def release(self, reservation_id, amount_atomic, reason, event_id, idempotency_key):
        amount = parse_atomic(amount_atomic, True)
        r = self._reservations.get(reservation_id)
        if not r or not reason: raise LedgerError("ACCOUNT_NOT_FOUND")
        remaining = r["original"]-r["settled"]-r["released"]
        if amount > remaining: raise LedgerError("RESERVATION_EXCEEDED")
        ok = self._commit(event_id,"treasury.reservation.released.v1","allocation",
            idempotency_key,{"reservation_id":reservation_id,"amount_atomic":amount_atomic,
            "reason":reason},[
            Posting("TREASURY_AVAILABLE","DEBIT",amount_atomic),
            Posting("TREASURY_RESERVED","CREDIT",amount_atomic)])
        if ok: r["released"] += amount
        return ok

    @_synchronized
    def authorize_payment(self, payment_id, reservation_id, amount_atomic,
                          destination_wallet, authorization_digest, event_id=None, idempotency_key=None):
        amount = parse_atomic(amount_atomic, True)
        r = self._reservations.get(reservation_id)
        if not r: raise LedgerError("ACCOUNT_NOT_FOUND")
        if destination_wallet != r["payload"]["destination_wallet"]:
            raise LedgerError("RECIPIENT_MISMATCH")
        if amount > r["original"]-r["settled"]-r["released"]:
            raise LedgerError("RESERVATION_EXCEEDED")
        binding = {"reservation_id":reservation_id,"amount":amount,
                   "destination_wallet":destination_wallet,"authorization_digest":authorization_digest}
        if payment_id in self._payments:
            existing = self._payments[payment_id]
            if any(existing.get(key) != value for key, value in binding.items()):
                raise LedgerError("STATE_CONFLICT")
            if existing.get("status") != "AUTHORIZED":
                raise LedgerError("PAYMENT_ALREADY_SETTLED")
            return
        authorization_event_id = event_id or "payment-authorization:" + payment_id
        authorization_key = idempotency_key or payment_id
        payload = {"payment_id": payment_id, "reservation_id": reservation_id,
                   "amount_atomic": amount_atomic, "destination_wallet": destination_wallet,
                   "authorization_digest": authorization_digest}
        self._commit(authorization_event_id, "treasury.payment.authorized.v1",
                     "authorization", authorization_key, payload, [])
        self._payments[payment_id] = {**binding,"status":"AUTHORIZED"}

    @_synchronized
    def settle_payment(self, payment_id, amount_atomic, destination_wallet, event_id,
                       idempotency_key, settlement_tx_id):
        amount = parse_atomic(amount_atomic, True)
        p = self._payments.get(payment_id)
        if not p: raise LedgerError("AUTHORIZATION_INVALID")
        if p["status"] == "SETTLED":
            if p["amount"] == amount and p["destination_wallet"] == destination_wallet: return False
            raise LedgerError("PAYMENT_ALREADY_SETTLED")
        if amount != p["amount"]: raise LedgerError("AUTHORIZATION_INVALID")
        if destination_wallet != p["destination_wallet"]: raise LedgerError("RECIPIENT_MISMATCH")
        r = self._reservations[p["reservation_id"]]
        ok = self._commit(event_id,"treasury.payment.settled.v1","settlement",
            idempotency_key,{"payment_id":payment_id,"reservation_id":p["reservation_id"],
            "settlement_tx_id":settlement_tx_id,"amount_atomic":amount_atomic,
            "destination_wallet":destination_wallet,"authorization_digest":p["authorization_digest"]},[
            Posting("TREASURY_SETTLEMENT_OUTFLOW","DEBIT",amount_atomic),
            Posting("TREASURY_RESERVED","CREDIT",amount_atomic)])
        if ok: r["settled"] += amount; p["status"] = "SETTLED"
        return ok

    def _consensus_event(self, epoch, height, value, digest):
        from ocw_node.bft import value_digest
        if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                or isinstance(height, bool) or not isinstance(height, int) or height < 0):
            raise LedgerError("CONSENSUS_POSITION_INVALID")
        if not isinstance(value, dict) or value.get("operation") != "treasury.ledger_event":
            raise LedgerError("CONSENSUS_COMMAND_INVALID")
        if value_digest(value) != digest:
            raise LedgerError("CONSENSUS_COMMAND_HASH_MISMATCH")
        required = {"operation", "event_type", "payload", "idempotency_key"}
        if set(value) != required or not isinstance(value["payload"], dict):
            raise LedgerError("CONSENSUS_COMMAND_SCHEMA_INVALID")
        event = {
            "event_id": f"bft:{epoch}:{height}",
            "event_type": value["event_type"],
            "idempotency_key": value["idempotency_key"],
            "payload": value["payload"],
        }
        if not isinstance(event["idempotency_key"], str) or not event["idempotency_key"]:
            raise LedgerError("CONSENSUS_IDEMPOTENCY_KEY_INVALID")
        return event

    @_synchronized
    def validate_consensus_command(self, epoch, height, value, digest):
        event = self._consensus_event(epoch, height, value, digest)
        shadow = TreasuryLedger(
            self.ledger_id,
            wallet_transfer_validator=self.wallet_transfer_validator,
            wallet_deposit_validator=self.wallet_deposit_validator,
            allocation_authorization_validator=self.allocation_authorization_validator,
            reward_eligibility_validator=self.reward_eligibility_validator,
        )
        shadow._balances = dict(self._balances)
        shadow._journal = list(self._journal)
        shadow._idempotency = dict(self._idempotency)
        shadow._event_ids = dict(self._event_ids)
        shadow._consensus_positions = dict(self._consensus_positions)
        shadow._reservations = {key: dict(item) for key, item in self._reservations.items()}
        shadow._payments = {key: dict(item) for key, item in self._payments.items()}
        shadow._wallet_nonces = dict(self._wallet_nonces)
        shadow._wallet_transactions = dict(self._wallet_transactions)
        shadow._wallet_deposits = dict(self._wallet_deposits)
        shadow._reward_claims = dict(self._reward_claims)
        shadow._sequence_base = self._sequence_base
        shadow._base_hash = self._base_hash
        shadow._last_hash = self._last_hash
        shadow.process_event(event)
        return True

    @_synchronized
    def validate_snapshot_checkpoint(self, epoch, height, value, digest):
        from ocw_node.bft import value_digest
        from ocw_node.treasury_snapshot import _digest
        if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                or isinstance(height, bool) or not isinstance(height, int) or height < 0):
            raise LedgerError("CONSENSUS_POSITION_INVALID")
        required = {"operation", "ledger_id", "sequence", "last_hash",
                    "state_hash", "snapshot_hash"}
        if not isinstance(value, dict) or set(value) != required:
            raise LedgerError("SNAPSHOT_CHECKPOINT_SCHEMA_INVALID")
        if value["operation"] != "treasury.snapshot.checkpoint":
            raise LedgerError("SNAPSHOT_CHECKPOINT_OPERATION_INVALID")
        if value_digest(value) != digest:
            raise LedgerError("CONSENSUS_COMMAND_HASH_MISMATCH")
        sequence = self._sequence_base + len(self._journal)
        state = self.export_snapshot_state()
        state_hash = _digest(state)
        unsigned = {
            "format": "ocw.treasury.snapshot.v1",
            "ledger_id": self.ledger_id,
            "sequence": sequence,
            "last_hash": self.last_hash,
            "state": state,
            "state_hash": state_hash,
        }
        expected_snapshot_hash = _digest(unsigned)
        if (value["ledger_id"] != self.ledger_id or value["sequence"] != sequence
                or value["last_hash"] != self.last_hash or value["state_hash"] != state_hash
                or value["snapshot_hash"] != expected_snapshot_hash):
            raise LedgerError("SNAPSHOT_CHECKPOINT_STATE_MISMATCH")
        return True

    @_synchronized
    def apply_consensus_command(self, epoch, height, value, digest):
        event = self._consensus_event(epoch, height, value, digest)
        self.validate_consensus_command(epoch, height, value, digest)
        return self.process_event(event)

    @_synchronized
    def process_event(self, event):
        if not isinstance(event,dict) or not isinstance(event.get("payload"),dict):
            raise LedgerError("SCHEMA_INVALID")
        try:
            eid, key, kind, p = (event["event_id"],event["idempotency_key"],
                                 event["event_type"],event["payload"])
        except KeyError as exc: raise LedgerError("SCHEMA_INVALID") from exc
        if kind == "treasury.genesis.funded.v1":
            return self.fund_genesis(p["amount_atomic"],eid,key)
        if kind == "treasury.reservation.created.v1":
            return self.reserve(**p,event_id=eid,idempotency_key=key)
        if kind == "treasury.autonomous.reservation.created.v1":
            return self._create_autonomous_reservation(p, eid, key)
        if kind == "treasury.reservation.released.v1":
            return self.release(**p,event_id=eid,idempotency_key=key)
        if kind == "treasury.payment.authorized.v1":
            return self.authorize_payment(**p,event_id=eid,idempotency_key=key)
        if kind == "treasury.payment.settled.v1":
            return self.settle_payment(**p,event_id=eid,idempotency_key=key)
        if kind == "economy.reward.claimed.v1":
            return self._settle_reward_claim(p, eid, key)
        if kind == "economy.wallet.transfer.settled.v1":
            return self._settle_wallet_transfer(p, eid, key)
        if kind == "economy.wallet.deposit.settled.v1":
            return self._settle_wallet_deposit(p, eid, key)
        raise LedgerError("SCHEMA_VERSION_UNSUPPORTED")

    def verify_hash_chain(self):
        previous = self._base_hash
        for offset, e in enumerate(self._journal, start=1):
            body = {"ledger_id":self.ledger_id,"sequence":self._sequence_base+offset,"event_id":e.event_id,
                    "event_type":e.event_type,"source":e.source,
                    "idempotency_key":e.idempotency_key,"payload":e.payload,
                    "postings":[p.__dict__ for p in e.postings],"previous_hash":previous}
            expected = "sha256:" + sha256(canonical_bytes(body)).hexdigest()
            if e.previous_hash != previous or e.event_hash != expected: return False
            previous = e.event_hash
        return previous == self._last_hash
