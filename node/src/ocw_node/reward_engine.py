"""ONE Reward Engine: proof-gated claims paid only from Reward Reserve."""
from __future__ import annotations
from hashlib import sha256
import re
from typing import Any, Callable, Mapping, Sequence
from ocw_node.bft import value_digest
from ocw_node.treasury_ledger import LedgerError, canonical_bytes

VOTE_REWARD_ATOMIC = "100"
INITIATIVE_REWARD_ATOMIC = "10000"
CREATOR_REWARD_ATOMIC = "10000000000000"
CREATOR_REWARD_SOURCE_ID = "one-common-world:mainnet-creator-reward:v1"


class RewardEligibilityPolicy:
    def __init__(self, verifier: Callable[[Mapping[str, Any]], bool],
                 creator_verifier: Callable[[Mapping[str, Any]], bool] | None = None):
        if not callable(verifier):
            raise ValueError("verifier must be callable")
        if creator_verifier is not None and not callable(creator_verifier):
            raise ValueError("creator_verifier must be callable")
        self.verifier = verifier
        self.creator_verifier = creator_verifier

    def verify_payload(self, payload: Mapping[str, Any]) -> bool:
        try:
            if payload.get("reward_type") == "ORIGINAL_CREATOR_MAINNET":
                return (self.creator_verifier is not None
                        and self.creator_verifier(payload) is True)
            return self.verifier(payload) is True
        except Exception:
            return False


class ONERewardEngine:
    def __init__(self, ledger, eligibility_policy: RewardEligibilityPolicy):
        if ledger is None or not callable(getattr(ledger, "process_event", None)):
            raise ValueError("Treasury Ledger is required")
        if not isinstance(eligibility_policy, RewardEligibilityPolicy):
            raise ValueError("RewardEligibilityPolicy is required")
        self.ledger = ledger
        self.eligibility_policy = eligibility_policy
        self.ledger.reward_eligibility_validator = eligibility_policy.verify_payload

    @staticmethod
    def _claim_id(reward_type: str, source_id: str, beneficiary_one_id: str) -> str:
        scope = {"reward_type": reward_type, "source_id": source_id}
        if reward_type != "ORIGINAL_CREATOR_MAINNET":
            scope["beneficiary_one_id"] = beneficiary_one_id
        return "reward:" + sha256(canonical_bytes(scope)).hexdigest()

    def _prepare_claim(self, *, reward_type: str, source_id: str,
                       beneficiary_one_id: str, destination_wallet: str,
                       beneficiary_role: str, amount_atomic: str,
                       eligibility_proof_digest: str, identity_binding_digest: str,
                       authorization_proof: str,
                       registered_coauthor_one_ids: Sequence[str] = ()) -> dict[str, Any]:
        strings = (source_id, beneficiary_one_id, destination_wallet,
                   eligibility_proof_digest, identity_binding_digest, authorization_proof)
        if not all(isinstance(value, str) and value for value in strings):
            raise LedgerError("REWARD_CLAIM_SCHEMA_INVALID")
        if (not re.fullmatch(r"sha256:[0-9a-f]{64}", eligibility_proof_digest)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", identity_binding_digest)):
            raise LedgerError("REWARD_CLAIM_PROOF_DIGEST_INVALID")
        if not isinstance(registered_coauthor_one_ids, (list, tuple)):
            raise LedgerError("REWARD_CLAIM_SCHEMA_INVALID")
        coauthors = list(registered_coauthor_one_ids)
        if (any(not isinstance(item, str) or not item for item in coauthors)
                or len(coauthors) != len(set(coauthors)) or coauthors != sorted(coauthors)):
            raise LedgerError("REWARD_CLAIM_SCHEMA_INVALID")
        if reward_type == "ACCEPTED_INITIATIVE" and coauthors:
            raise LedgerError("INITIATIVE_COAUTHOR_ALLOCATION_POLICY_REQUIRED")
        claim_id = self._claim_id(reward_type, source_id, beneficiary_one_id)
        payload = {
            "claim_id": claim_id, "reward_type": reward_type, "source_id": source_id,
            "beneficiary_one_id": beneficiary_one_id, "destination_wallet": destination_wallet,
            "beneficiary_role": beneficiary_role, "amount_atomic": amount_atomic,
            "eligibility_proof_digest": eligibility_proof_digest,
            "identity_binding_digest": identity_binding_digest,
            "authorization_proof": authorization_proof,
            "registered_coauthor_one_ids": coauthors,
        }
        if self.eligibility_policy.verify_payload(payload) is not True:
            raise LedgerError("REWARD_ELIGIBILITY_INVALID")
        return {"event_id": "reward-claim:" + claim_id,
                "event_type": "economy.reward.claimed.v1",
                "idempotency_key": claim_id, "payload": payload}

    def prepare_vote_reward(self, *, referendum_id: str, voter_one_id: str,
                            destination_wallet: str, eligibility_proof_digest: str,
                            identity_binding_digest: str, authorization_proof: str) -> dict[str, Any]:
        return self._prepare_claim(
            reward_type="REFERENDUM_VOTE", source_id=referendum_id,
            beneficiary_one_id=voter_one_id, destination_wallet=destination_wallet,
            beneficiary_role="VOTER", amount_atomic=VOTE_REWARD_ATOMIC,
            eligibility_proof_digest=eligibility_proof_digest,
            identity_binding_digest=identity_binding_digest,
            authorization_proof=authorization_proof)

    def prepare_initiative_reward(self, *, initiative_id: str, original_author_one_id: str,
                                  destination_wallet: str, eligibility_proof_digest: str,
                                  identity_binding_digest: str, authorization_proof: str,
                                  registered_coauthor_one_ids: Sequence[str] = ()) -> dict[str, Any]:
        return self._prepare_claim(
            reward_type="ACCEPTED_INITIATIVE", source_id=initiative_id,
            beneficiary_one_id=original_author_one_id, destination_wallet=destination_wallet,
            beneficiary_role="ORIGINAL_AUTHOR", amount_atomic=INITIATIVE_REWARD_ATOMIC,
            eligibility_proof_digest=eligibility_proof_digest,
            identity_binding_digest=identity_binding_digest,
            authorization_proof=authorization_proof,
            registered_coauthor_one_ids=registered_coauthor_one_ids)

    def prepare_creator_reward(self, *, original_creator_one_id: str,
                               destination_wallet: str,
                               mainnet_activation_certificate_digest: str,
                               identity_binding_digest: str,
                               authorization_proof: str) -> dict[str, Any]:
        """Prepare the one-time original-creator reward after Mainnet activation.

        The configured creator verifier must independently verify the finalized
        Mainnet activation certificate, genesis-bound creator ONE ID, and
        wallet-binding authorization on every validator.
        """
        if not isinstance(mainnet_activation_certificate_digest, str) or not re.fullmatch(
                r"sha256:[0-9a-f]{64}", mainnet_activation_certificate_digest):
            raise LedgerError("CREATOR_REWARD_ACTIVATION_CERTIFICATE_DIGEST_INVALID")
        return self._prepare_claim(
            reward_type="ORIGINAL_CREATOR_MAINNET",
            source_id=CREATOR_REWARD_SOURCE_ID,
            beneficiary_one_id=original_creator_one_id,
            destination_wallet=destination_wallet,
            beneficiary_role="ORIGINAL_CREATOR",
            amount_atomic=CREATOR_REWARD_ATOMIC,
            eligibility_proof_digest=mainnet_activation_certificate_digest,
            identity_binding_digest=identity_binding_digest,
            authorization_proof=authorization_proof,
        )

    def apply_bft_committed_claim(self, event: Mapping[str, Any], epoch: int, height: int) -> bool:
        if not isinstance(event, Mapping) or event.get("event_type") != "economy.reward.claimed.v1":
            raise LedgerError("REWARD_CLAIM_EVENT_INVALID")
        command = {"operation": "treasury.ledger_event", "event_type": event["event_type"],
                   "payload": dict(event["payload"]), "idempotency_key": event["idempotency_key"]}
        return self.ledger.apply_consensus_command(epoch, height, command, value_digest(command))

    async def submit_claim(self, *, submitter, height: int, event: Mapping[str, Any]):
        if not callable(submitter):
            raise ValueError("submitter must be callable")
        if not isinstance(event, Mapping) or event.get("event_type") != "economy.reward.claimed.v1":
            raise LedgerError("REWARD_CLAIM_EVENT_INVALID")
        result = await submitter(event["event_type"], event["payload"],
                                 event["idempotency_key"], height)
        return {"submitted": True, "claim_id": event["payload"]["claim_id"],
                "amount_atomic": event["payload"]["amount_atomic"],
                "consensus_result": result}
