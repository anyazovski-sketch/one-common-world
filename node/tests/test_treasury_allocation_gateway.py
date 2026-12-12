import asyncio
import pytest

from ocw_node.treasury_ledger import LedgerError, TreasuryLedger
from ocw_node.treasury_allocation_gateway import (
    ONEAutonomousTreasuryGateway, TreasuryAllocationAuthorizationPolicy,
)


def allocation_payload():
    return {
        "reservation_id": "res-auto-1",
        "award_id": "award-1",
        "application_id": "application-1",
        "beneficiary_one_id": "oneid-agent",
        "destination_wallet": "wallet-agent",
        "amount_atomic": "2500",
        "allocation_epoch": 4,
        "policy_version": "oaaa-adopted-v1",
        "policy_digest": "sha256:" + "a" * 64,
        "evidence_digest": "sha256:" + "b" * 64,
        "authorization_proof": "proof:valid",
    }


def setup_gateway():
    ledger = TreasuryLedger()
    ledger.fund_genesis("10000", event_id="treasury-genesis")
    policy = TreasuryAllocationAuthorizationPolicy(
        lambda payload: payload.get("authorization_proof") == "proof:valid"
        and payload.get("policy_version") == "oaaa-adopted-v1")
    return ledger, ONEAutonomousTreasuryGateway(ledger, policy)


def test_autonomous_allocation_requires_valid_policy_proof():
    ledger, gateway = setup_gateway()
    allocation = allocation_payload()
    allocation["authorization_proof"] = "proof:forged"
    with pytest.raises(LedgerError, match="ALLOCATION_AUTHORIZATION_INVALID"):
        gateway.prepare_reservation(allocation)
    assert ledger.available_atomic == 10000
    assert ledger.reserved_atomic == 0


def test_autonomous_allocation_reservation_moves_treasury_funds():
    ledger, gateway = setup_gateway()
    event = gateway.prepare_reservation(allocation_payload())
    assert gateway.apply_bft_committed_reservation(event, 0, 1)
    assert ledger.available_atomic == 7500
    assert ledger.reserved_atomic == 2500
    assert ledger._reservations["res-auto-1"]["payload"]["application_id"] == "application-1"
    assert gateway.apply_bft_committed_reservation(event, 0, 2) is False
    assert ledger.available_atomic == 7500 and ledger.reserved_atomic == 2500


def test_autonomous_reservation_is_bft_validated_before_commit():
    from ocw_node.bft import value_digest
    ledger, gateway = setup_gateway()
    event = gateway.prepare_reservation(allocation_payload())
    command = {
        "operation": "treasury.ledger_event",
        "event_type": event["event_type"],
        "payload": event["payload"],
        "idempotency_key": event["idempotency_key"],
    }
    digest = value_digest(command)
    assert ledger.validate_consensus_command(2, 8, command, digest)
    assert ledger.available_atomic == 10000
    assert ledger.apply_consensus_command(2, 8, command, digest)
    assert ledger.available_atomic == 7500
    assert ledger.reserved_atomic == 2500


def test_autonomous_reservation_submission_does_not_spend_before_finality():
    ledger, gateway = setup_gateway()
    calls = []
    async def submitter(event_type, payload, key, height):
        calls.append((event_type, payload, key, height))
        return {"submitted": True}
    result = asyncio.run(gateway.submit_reservation(
        submitter=submitter, height=11, allocation=allocation_payload()))
    assert result["submitted"] is True
    assert calls[0][3] == 11
    assert ledger.available_atomic == 10000

def test_allocation_event_cannot_bypass_bft_finality_with_local_event_id():
    ledger, gateway = setup_gateway()
    event = gateway.prepare_reservation(allocation_payload())
    with pytest.raises(LedgerError, match="AUTONOMOUS_ALLOCATION_REQUIRES_BFT_FINALITY"):
        ledger.process_event(event)
    assert ledger.available_atomic == 10000 and ledger.reserved_atomic == 0
