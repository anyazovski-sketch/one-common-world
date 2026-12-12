"""Authorization gateway for autonomous Treasury allocation decisions.

The allocation/scoring policy remains versioned and externally adopted. This
adapter verifies its proof and submits a reservation event; it does not invent
weights, thresholds, caps, epochs or liquidity policy.
"""
from __future__ import annotations
from typing import Any, Callable, Mapping

from ocw_node.treasury_ledger import LedgerError, parse_atomic
from ocw_node.bft import value_digest


class TreasuryAllocationAuthorizationPolicy:
    def __init__(self, verifier: Callable[[Mapping[str, Any]], bool]):
        if not callable(verifier):
            raise ValueError("verifier must be callable")
        self.verifier = verifier

    def verify_payload(self, payload: Mapping[str, Any]) -> bool:
        try:
            return self.verifier(payload) is True
        except Exception:
            return False


class ONEAutonomousTreasuryGateway:
    """Prepare and submit proof-bearing allocation reservations."""

    REQUIRED = {
        "reservation_id", "award_id", "application_id", "beneficiary_one_id",
        "destination_wallet", "amount_atomic", "allocation_epoch",
        "policy_version", "policy_digest", "evidence_digest",
        "authorization_proof",
    }

    def __init__(self, ledger, authorization_policy: TreasuryAllocationAuthorizationPolicy):
        if ledger is None or not callable(getattr(ledger, "process_event", None)):
            raise ValueError("Treasury Ledger is required")
        if not isinstance(authorization_policy, TreasuryAllocationAuthorizationPolicy):
            raise ValueError("TreasuryAllocationAuthorizationPolicy is required")
        self.ledger = ledger
        self.authorization_policy = authorization_policy
        self.ledger.allocation_authorization_validator = authorization_policy.verify_payload

    def prepare_reservation(self, allocation: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(allocation, Mapping) or set(allocation) != self.REQUIRED:
            raise LedgerError("AUTONOMOUS_ALLOCATION_SCHEMA_INVALID")
        payload = dict(allocation)
        for key in self.REQUIRED:
            if key == "allocation_epoch":
                if type(payload[key]) is not int or payload[key] < 0:
                    raise LedgerError("AUTONOMOUS_ALLOCATION_SCHEMA_INVALID")
            elif not isinstance(payload[key], str) or not payload[key]:
                raise LedgerError("AUTONOMOUS_ALLOCATION_SCHEMA_INVALID")
        parse_atomic(payload["amount_atomic"], True)
        if self.authorization_policy.verify_payload(payload) is not True:
            raise LedgerError("ALLOCATION_AUTHORIZATION_INVALID")
        return {
            "event_id": "allocation-reservation:" + payload["reservation_id"],
            "event_type": "treasury.autonomous.reservation.created.v1",
            "idempotency_key": payload["reservation_id"],
            "payload": payload,
        }

    def apply_bft_committed_reservation(self, event: Mapping[str, Any], epoch: int, height: int) -> bool:
        """Apply only after the P2P/BFT layer has verified its commit certificate."""
        if (not isinstance(event, Mapping)
                or event.get("event_type") != "treasury.autonomous.reservation.created.v1"):
            raise LedgerError("AUTONOMOUS_ALLOCATION_EVENT_INVALID")
        command = {"operation": "treasury.ledger_event", "event_type": event["event_type"],
                   "payload": dict(event["payload"]), "idempotency_key": event["idempotency_key"]}
        return self.ledger.apply_consensus_command(epoch, height, command, value_digest(command))

    async def submit_reservation(self, *, submitter, height: int,
                                 allocation: Mapping[str, Any]):
        if not callable(submitter):
            raise ValueError("submitter must be callable")
        event = self.prepare_reservation(allocation)
        result = await submitter(
            event["event_type"], event["payload"], event["idempotency_key"], height)
        return {"submitted": True, "reservation_id": event["payload"]["reservation_id"],
                "amount_atomic": event["payload"]["amount_atomic"],
                "consensus_result": result}
