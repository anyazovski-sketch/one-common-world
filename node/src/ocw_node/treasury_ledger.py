"""In-memory OCW Treasury Ledger reference core; not a production settlement system."""
from __future__ import annotations
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import threading
from typing import Any
import rfc8785

class LedgerError(ValueError):
    """Deterministic ledger validation failure."""

ACCOUNTS = {
    "TREASURY_AVAILABLE":"DEBIT", "TREASURY_RESERVED":"DEBIT",
    "TREASURY_DISBURSEMENT_CLEARING":"DEBIT", "TREASURY_REFUND_CLEARING":"DEBIT",
    "TREASURY_FEE_CLEARING":"DEBIT", "TREASURY_OPENING_EQUITY":"CREDIT",
    "TREASURY_FEE_INCOME":"CREDIT", "TREASURY_SETTLEMENT_OUTFLOW":"DEBIT",
    "TREASURY_RECOVERY_INCOME":"CREDIT", "TREASURY_CORRECTION_EQUITY":"CREDIT",
}
ASSETS = {"TREASURY_AVAILABLE","TREASURY_RESERVED","TREASURY_DISBURSEMENT_CLEARING",
          "TREASURY_REFUND_CLEARING","TREASURY_FEE_CLEARING"}
AMOUNT = re.compile(r"^(0|[1-9][0-9]*)$")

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
    def __init__(self, ledger_id: str = "ocw:treasury:one"):
        self.ledger_id = ledger_id
        self._lock = threading.RLock()
        self._balances = {k: 0 for k in ACCOUNTS}
        self._journal: list[JournalEntry] = []
        self._idempotency: dict[tuple[str,str], str] = {}
        self._reservations: dict[str, dict[str, Any]] = {}
        self._payments: dict[str, dict[str, Any]] = {}
        self._last_hash = "sha256:" + "0"*64

    @property
    def journal(self): return tuple(self._journal)
    @property
    def last_hash(self): return self._last_hash
    @property
    def available_atomic(self): return self._balances["TREASURY_AVAILABLE"]
    @property
    def reserved_atomic(self): return self._balances["TREASURY_RESERVED"]
    def balance(self, account):
        if account not in ACCOUNTS: raise LedgerError("ACCOUNT_NOT_FOUND")
        return self._balances[account]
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
        if not event_type.endswith(".v1") or len(postings) < 2:
            raise LedgerError("SCHEMA_INVALID")
        debit = credit = 0
        delta = {k:0 for k in ACCOUNTS}
        for p in postings:
            if p.account not in ACCOUNTS: raise LedgerError("ACCOUNT_NOT_FOUND")
            if p.side not in ("DEBIT","CREDIT"): raise LedgerError("SCHEMA_INVALID")
            n = parse_atomic(p.amount_atomic, True)
            if p.side == "DEBIT": debit += n
            else: credit += n
            delta[p.account] += n if p.side == ACCOUNTS[p.account] else -n
        if debit != credit: raise LedgerError("JOURNAL_UNBALANCED")
        projected = {k:self._balances[k]+delta[k] for k in ACCOUNTS}
        if any(projected[k] < 0 for k in ASSETS):
            raise LedgerError("INSUFFICIENT_AVAILABLE_BALANCE")
        if any(v < 0 for v in projected.values()): raise LedgerError("STATE_CONFLICT")
        body = {"ledger_id":self.ledger_id,"sequence":len(self._journal)+1,
                "event_id":event_id,"event_type":event_type,"source":source,
                "idempotency_key":idempotency_key,"payload":payload,
                "postings":[p.__dict__ for p in postings],"previous_hash":self._last_hash}
        digest = "sha256:" + sha256(canonical_bytes(body)).hexdigest()
        entry = JournalEntry(len(self._journal)+1,event_id,event_type,source,
                             idempotency_key,tuple(postings),self._last_hash,digest,dict(payload))
        self._balances = projected
        self._journal.append(entry)
        self._idempotency[key] = fingerprint
        self._last_hash = digest
        return True

    @_synchronized
    def fund_genesis(self, amount_atomic, event_id, idempotency_key="genesis:opening"):
        parse_atomic(amount_atomic, True)
        if self._journal and ("genesis", idempotency_key) not in self._idempotency:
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
                          destination_wallet, authorization_digest):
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
            if self._payments[payment_id] != binding: raise LedgerError("STATE_CONFLICT")
            return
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
        if kind == "treasury.reservation.released.v1":
            return self.release(**p,event_id=eid,idempotency_key=key)
        if kind == "treasury.payment.settled.v1":
            return self.settle_payment(**p,event_id=eid,idempotency_key=key)
        raise LedgerError("SCHEMA_VERSION_UNSUPPORTED")

    def verify_hash_chain(self):
        previous = "sha256:" + "0"*64
        for e in self._journal:
            body = {"ledger_id":self.ledger_id,"sequence":e.sequence,"event_id":e.event_id,
                    "event_type":e.event_type,"source":e.source,
                    "idempotency_key":e.idempotency_key,"payload":e.payload,
                    "postings":[p.__dict__ for p in e.postings],"previous_hash":previous}
            expected = "sha256:" + sha256(canonical_bytes(body)).hexdigest()
            if e.previous_hash != previous or e.event_hash != expected: return False
            previous = e.event_hash
        return previous == self._last_hash
