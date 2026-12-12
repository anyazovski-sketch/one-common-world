"""ONE wallet transaction reference engine with deterministic fee routing.

Wallet identity and signature verification are supplied by the active ONE ID
registry. Finalized transfers are applied through the existing BFT Treasury
Ledger event path; this module does not custody private keys.
"""
from __future__ import annotations

import base64
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ocw_node.treasury_ledger import (
    LedgerError, canonical_bytes, parse_atomic, wallet_account_id,
)
from ocw_node.bft import value_digest


FEE_PARAMETER_VERSION = "ONE-FEE-0.1.2"
FIXED_FEE_ATOMIC = 1
FEE_RATE_BPS = 50
BPS_DENOMINATOR = 10_000


def calculate_transfer_fee(amount_atomic: str) -> dict[str, str]:
    amount = parse_atomic(amount_atomic, True)
    percentage = (amount * FEE_RATE_BPS + BPS_DENOMINATOR - 1) // BPS_DENOMINATOR
    total = FIXED_FEE_ATOMIC + percentage
    reward_share = total // 2
    treasury_share = total - reward_share
    return {
        "fixed_fee_atomic": str(FIXED_FEE_ATOMIC),
        "percentage_fee_atomic": str(percentage),
        "total_fee_atomic": str(total),
        "treasury_share_atomic": str(treasury_share),
        "reward_reserve_share_atomic": str(reward_share),
    }


class WalletAuthorizationPolicy:
    """Resolve wallet ownership and verify Ed25519 transfer authorization.

    record_resolver(wallet_id) must return {"one_id": str, "public_key": bytes}.
    The resolver is expected to read the current authenticated ONE ID registry.
    """

    def __init__(self, record_resolver: Callable[[str], Mapping[str, Any]]):
        if not callable(record_resolver):
            raise ValueError("record_resolver must be callable")
        self.record_resolver = record_resolver

    @staticmethod
    def signing_message(payload: Mapping[str, Any]) -> bytes:
        fields = (
            "transaction_id", "sender_wallet", "recipient_wallet",
            "sender_one_id", "recipient_one_id", "amount_atomic", "nonce",
            "fee_parameter_version",
        )
        return canonical_bytes({key: payload[key] for key in fields})

    def verify_payload(self, payload: Mapping[str, Any]) -> bool:
        try:
            sender = self.record_resolver(payload["sender_wallet"])
            recipient = self.record_resolver(payload["recipient_wallet"])
            if (not isinstance(sender, Mapping) or not isinstance(recipient, Mapping)
                    or sender.get("one_id") != payload["sender_one_id"]
                    or recipient.get("one_id") != payload["recipient_one_id"]):
                return False
            public_key = sender.get("public_key")
            if not isinstance(public_key, bytes) or len(public_key) != 32:
                return False
            signature_text = payload["authorization_signature"]
            if not isinstance(signature_text, str):
                return False
            signature = base64.urlsafe_b64decode(signature_text + "=" * (-len(signature_text) % 4))
            if (len(signature) != 64
                    or base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != signature_text):
                return False
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                signature, self.signing_message(payload))
            return True
        except (KeyError, TypeError, ValueError, InvalidSignature):
            return False
        except Exception:
            return False


class ONEWalletEngine:
    """Prepare, submit and inspect ONE wallet transfers.

    Configure the same WalletAuthorizationPolicy on every validator's
    TreasuryLedger before journal recovery and before accepting BFT commands.
    """

    def __init__(self, ledger, authorization_policy: WalletAuthorizationPolicy):
        if ledger is None or not callable(getattr(ledger, "process_event", None)):
            raise ValueError("Treasury Ledger is required")
        if not isinstance(authorization_policy, WalletAuthorizationPolicy):
            raise ValueError("WalletAuthorizationPolicy is required")
        self.ledger = ledger
        self.authorization_policy = authorization_policy
        self.ledger.wallet_transfer_validator = authorization_policy.verify_payload

    def prepare_transfer(self, *, transaction_id: str, sender_wallet: str,
                         recipient_wallet: str, sender_one_id: str,
                         recipient_one_id: str, amount_atomic: str, nonce: int,
                         signature: bytes) -> dict[str, Any]:
        parse_atomic(amount_atomic, True)
        if not all(isinstance(value, str) and value for value in
                   (transaction_id, sender_wallet, recipient_wallet, sender_one_id, recipient_one_id)):
            raise LedgerError("WALLET_TRANSFER_IDENTITY_INVALID")
        if sender_wallet == recipient_wallet:
            raise LedgerError("WALLET_TRANSFER_SELF_NOT_ALLOWED")
        if isinstance(nonce, bool) or not isinstance(nonce, int) or nonce < 1:
            raise LedgerError("WALLET_NONCE_INVALID")
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise LedgerError("WALLET_SIGNATURE_INVALID")
        payload = {
            "transaction_id": transaction_id,
            "sender_wallet": sender_wallet,
            "recipient_wallet": recipient_wallet,
            "sender_one_id": sender_one_id,
            "recipient_one_id": recipient_one_id,
            "amount_atomic": amount_atomic,
            "nonce": nonce,
            "fee_parameter_version": FEE_PARAMETER_VERSION,
            **calculate_transfer_fee(amount_atomic),
            "authorization_signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
        }
        if self.authorization_policy.verify_payload(payload) is not True:
            raise LedgerError("WALLET_SIGNATURE_INVALID")
        return {
            "event_id": "wallet-transfer:" + transaction_id,
            "event_type": "economy.wallet.transfer.settled.v1",
            "idempotency_key": transaction_id,
            "payload": payload,
        }

    def apply_bft_committed_transfer(self, event: Mapping[str, Any], epoch: int, height: int) -> bool:
        """Apply only after the P2P/BFT layer has verified its commit certificate."""
        if not isinstance(event, Mapping) or event.get("event_type") != "economy.wallet.transfer.settled.v1":
            raise LedgerError("WALLET_EVENT_INVALID")
        command = {"operation": "treasury.ledger_event", "event_type": event["event_type"],
                   "payload": dict(event["payload"]), "idempotency_key": event["idempotency_key"]}
        return self.ledger.apply_consensus_command(epoch, height, command, value_digest(command))

    async def submit_transfer(self, *, submitter, height: int, **transfer_args):
        """Submit to P2PNode.submit_treasury_event; balance changes only at BFT commit."""
        if not callable(submitter):
            raise ValueError("submitter must be callable")
        event = self.prepare_transfer(**transfer_args)
        result = await submitter(
            event["event_type"], event["payload"], event["idempotency_key"], height)
        return {"submitted": True, "transaction_id": event["payload"]["transaction_id"],
                "fee": {key: event["payload"][key] for key in (
                    "fixed_fee_atomic", "percentage_fee_atomic", "total_fee_atomic",
                    "treasury_share_atomic", "reward_reserve_share_atomic")},
                "consensus_result": result}

    def apply_bft_committed_deposit(self, event: Mapping[str, Any], epoch: int, height: int) -> bool:
        """Apply only after BFT finality and external settlement proof validation."""
        if not isinstance(event, Mapping) or event.get("event_type") != "economy.wallet.deposit.settled.v1":
            raise LedgerError("WALLET_EVENT_INVALID")
        command = {"operation": "treasury.ledger_event", "event_type": event["event_type"],
                   "payload": dict(event["payload"]), "idempotency_key": event["idempotency_key"]}
        return self.ledger.apply_consensus_command(epoch, height, command, value_digest(command))

    def balance_atomic(self, wallet_id: str) -> int:
        return self.ledger.balance(wallet_account_id(wallet_id))
