"""Automatic BFT-finalized Governance -> ONE Reward Engine bridge.

Wallet binding is supplied by the deployment's trusted ONE ID wallet registry.
The bridge only emits rewards for finalized referendum ballots and accepted
initiatives. It never pays from Treasury funds.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .reward_engine import ONERewardEngine, RewardEligibilityPolicy
from .treasury_ledger import canonical_bytes


class GovernanceRewardBridgeError(ValueError):
    pass


class GovernanceRewardBridge:
    def __init__(self, database: str | Path, wallet_binding_provider,
                 wallet_binding_verifier, interval_seconds: float = 2.0,
                 decision_ledger=None, certificate_store=None,
                 validator_set_resolver=None, creator_reward_verifier=None, trusted_genesis=None,
                 epoch_store=None):
        if not callable(wallet_binding_provider) or not callable(wallet_binding_verifier):
            raise ValueError("trusted wallet binding provider and verifier are required")
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float))
                or interval_seconds <= 0):
            raise ValueError("interval_seconds must be positive")
        self.database = str(database)
        self.wallet_binding_provider = wallet_binding_provider
        self.wallet_binding_verifier = wallet_binding_verifier
        self.interval_seconds = float(interval_seconds)
        self.decision_ledger = decision_ledger
        self.certificate_store = certificate_store
        self.epoch_store = epoch_store
        self.validator_set_resolver = validator_set_resolver
        if creator_reward_verifier is not None and not callable(creator_reward_verifier):
            raise ValueError("creator_reward_verifier must be callable")
        self.creator_reward_verifier = creator_reward_verifier
        if trusted_genesis is not None and not isinstance(trusted_genesis, Mapping):
            raise ValueError("trusted_genesis must be a locally pinned mapping")
        self.trusted_genesis = dict(trusted_genesis) if trusted_genesis is not None else None
        if self.trusted_genesis is not None and self.creator_reward_verifier is None:
            if self.certificate_store is None or self.epoch_store is None:
                raise ValueError("trusted creator genesis requires certificate_store and epoch_store before Treasury recovery")
            from .creator_reward_verifier import MainnetCreatorRewardVerifier
            self.creator_reward_verifier = MainnetCreatorRewardVerifier(
                self.certificate_store, self.epoch_store, self.trusted_genesis)
        self.governance_store = None
        self.treasury_ledger = None
        self.node = None
        self.reward_engine = None
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_reward_outbox (
                claim_id TEXT PRIMARY KEY,
                proposal_id TEXT NOT NULL,
                event_json BLOB NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                submitted_epoch INTEGER,
                submitted_height INTEGER,
                last_error TEXT,
                created_at INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_reward_blocked (
                proposal_id TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                recorded_at INTEGER NOT NULL
            )""")

    def bind(self, *, node, decision_ledger, governance_store, treasury_ledger):
        if any(value is None for value in (node, decision_ledger, governance_store, treasury_ledger)):
            raise ValueError("P2P node, Decision Ledger, Governance Store and Treasury Ledger are required")
        configured = getattr(treasury_ledger, "reward_eligibility_validator", None)
        if getattr(configured, "__self__", None) is not self:
            raise ValueError("TreasuryLedger must be constructed with bridge.verify_payload before journal recovery")
        if self.decision_ledger is not None and self.decision_ledger is not decision_ledger:
            raise ValueError("bridge is bound to another Constitutional Decision Ledger")
        if self.certificate_store is not None and self.certificate_store is not node.certificate_store:
            raise ValueError("bridge is bound to another BFT certificate archive")
        if self.creator_reward_verifier is not None:
            if (getattr(self.creator_reward_verifier, "certificate_store", node.certificate_store)
                    is not node.certificate_store
                    or getattr(self.creator_reward_verifier, "epoch_store", node.epoch_store)
                    is not node.epoch_store):
                raise ValueError("creator verifier must use this node's certificate archive and anchored epoch store")
        if self.trusted_genesis is not None and self.creator_reward_verifier is None:
            raise ValueError("creator verifier must be initialized before Treasury journal recovery")
        self.node = node
        self.decision_ledger = decision_ledger
        self.certificate_store = node.certificate_store
        if self.validator_set_resolver is None:
            resolver = getattr(node, "_verified_validator_set_for_epoch", None)
            if callable(resolver):
                self.validator_set_resolver = resolver
        self.governance_store = governance_store
        self.treasury_ledger = treasury_ledger
        self.reward_engine = ONERewardEngine(
            treasury_ledger, RewardEligibilityPolicy(self.verify_payload))

    def _certificate_for(self, finalized: Mapping[str, Any]) -> Mapping[str, Any] | None:
        store = self.certificate_store
        if store is None:
            return None
        epoch, height = finalized["epoch"], finalized["height"]
        try:
            if epoch == store.engine.members.epoch:
                certificates = store.export_range(height, 1)
                if len(certificates) != 1:
                    return None
                certificate = certificates[0]
                if not store.verify(certificate):
                    return None
            else:
                if not callable(self.validator_set_resolver):
                    return None
                members = self.validator_set_resolver(epoch)
                certificates = store.export_epoch_range(epoch, height, 1, members)
                if len(certificates) != 1:
                    return None
                from .commit_sync import verify_commit_certificate_for_members
                certificate = certificates[0]
                verify_commit_certificate_for_members(certificate, members)
            if (certificate.get("epoch") != epoch or certificate.get("height") != height
                    or certificate.get("value_hash") != finalized["command_hash"]):
                return None
            command = certificate.get("value")
            if (not isinstance(command, Mapping)
                    or command.get("operation") != "governance.decision"
                    or command.get("proposal_bundle") != finalized["bundle"]):
                return None
            return certificate
        except Exception:
            return None

    @staticmethod
    def _eligibility_digest(bundle: Mapping[str, Any], ballot: Mapping[str, Any] | None) -> str:
        value = {"proposal_bundle": dict(bundle)}
        if ballot is not None:
            value["ballot"] = dict(ballot)
        return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()

    def validate_network_genesis_command(self, command: Mapping[str, Any], epoch: int, height: int) -> bool:
        verifier = self.creator_reward_verifier
        return bool(verifier is not None and callable(getattr(verifier, "validate_genesis_command", None))
                    and verifier.validate_genesis_command(command, epoch, height))

    def validate_mainnet_activation_command(self, command: Mapping[str, Any]) -> bool:
        verifier = self.creator_reward_verifier
        return bool(verifier is not None and callable(getattr(verifier, "validate_activation_command", None))
                    and verifier.validate_activation_command(command))
    def verify_payload(self, payload: Mapping[str, Any]) -> bool:
        """Verify finalized governance provenance and ONE ID -> wallet binding."""
        try:
            if not isinstance(payload, Mapping):
                return False
            reward_type = payload.get("reward_type")
            if reward_type == "ORIGINAL_CREATOR_MAINNET":
                if (self.creator_reward_verifier is None
                        or payload.get("source_id") != "one-common-world:mainnet-creator-reward:v1"
                        or payload.get("beneficiary_role") != "ORIGINAL_CREATOR"
                        or payload.get("amount_atomic") != "100000000"
                        or payload.get("registered_coauthor_one_ids") != []
                        or self.creator_reward_verifier(dict(payload)) is not True):
                    return False
                binding = {
                    "one_id": payload.get("beneficiary_one_id"),
                    "wallet_id": payload.get("destination_wallet"),
                    "identity_binding_digest": payload.get("identity_binding_digest"),
                    "authorization_proof": payload.get("authorization_proof"),
                }
                if not all(isinstance(binding[key], str) and binding[key] for key in binding):
                    return False
                return self.wallet_binding_verifier(binding) is True
            if self.decision_ledger is None:
                return False
            source_id = payload.get("source_id")
            beneficiary = payload.get("beneficiary_one_id")
            finalized = self.decision_ledger.get(source_id)
            if finalized is None:
                return False
            bundle = finalized["bundle"]
            if self._certificate_for(finalized) is None:
                return False
            proposal = bundle["proposal"]
            decision = bundle["decision"]
            if reward_type == "REFERENDUM_VOTE":
                if proposal.get("kind") != "referendum" or payload.get("beneficiary_role") != "VOTER":
                    return False
                ballots = [item for item in bundle.get("ballots", [])
                           if item.get("signer_one_id") == beneficiary
                           and item.get("proposal_id") == source_id]
                if len(ballots) != 1:
                    return False
                if payload.get("eligibility_proof_digest") != self._eligibility_digest(bundle, ballots[0]):
                    return False
                expected_coauthors = []
            elif reward_type == "ACCEPTED_INITIATIVE":
                if (proposal.get("kind") != "initiative" or decision.get("state") != "accepted"
                        or proposal.get("signer_one_id") != beneficiary
                        or payload.get("beneficiary_role") != "ORIGINAL_AUTHOR"):
                    return False
                expected_coauthors = proposal.get("payload", {}).get("registered_coauthor_one_ids", [])
                if payload.get("eligibility_proof_digest") != self._eligibility_digest(bundle, None):
                    return False
                if expected_coauthors:
                    return False
            else:
                return False
            if payload.get("registered_coauthor_one_ids") != expected_coauthors:
                return False
            binding = {
                "one_id": beneficiary,
                "wallet_id": payload.get("destination_wallet"),
                "identity_binding_digest": payload.get("identity_binding_digest"),
                "authorization_proof": payload.get("authorization_proof"),
            }
            if not all(isinstance(binding[key], str) and binding[key] for key in binding):
                return False
            return self.wallet_binding_verifier(binding) is True
        except Exception:
            return False

    async def _wallet_binding(self, one_id: str) -> Mapping[str, Any]:
        result = self.wallet_binding_provider(one_id)
        if hasattr(result, "__await__"):
            result = await result
        if (not isinstance(result, Mapping)
                or set(result) != {"wallet_id", "identity_binding_digest", "authorization_proof"}
                or any(not isinstance(result[key], str) or not result[key]
                       for key in result)):
            raise GovernanceRewardBridgeError("wallet binding provider returned invalid proof")
        return result

    async def _build_event(self, finalized: Mapping[str, Any], reward_type: str,
                           beneficiary: str, ballot: Mapping[str, Any] | None):
        bundle = finalized["bundle"]
        binding = await self._wallet_binding(beneficiary)
        proof_digest = self._eligibility_digest(bundle, ballot)
        common = {
            "destination_wallet": binding["wallet_id"],
            "eligibility_proof_digest": proof_digest,
            "identity_binding_digest": binding["identity_binding_digest"],
            "authorization_proof": binding["authorization_proof"],
        }
        if reward_type == "REFERENDUM_VOTE":
            return self.reward_engine.prepare_vote_reward(
                referendum_id=finalized["proposal_id"], voter_one_id=beneficiary,
                **common)
        proposal = bundle["proposal"]
        return self.reward_engine.prepare_initiative_reward(
            initiative_id=finalized["proposal_id"],
            original_author_one_id=beneficiary,
            registered_coauthor_one_ids=proposal["payload"].get("registered_coauthor_one_ids", []),
            **common)

    async def prepare_creator_reward(self) -> Mapping[str, Any]:
        """Build the creator claim from locally archived, independently verified BFT evidence."""
        if self.reward_engine is None or self.creator_reward_verifier is None:
            raise GovernanceRewardBridgeError("trusted creator genesis manifest and BFT verifier are required")
        verifier = self.creator_reward_verifier
        digest_provider = getattr(verifier, "activation_certificate_digest", None)
        if not callable(digest_provider):
            raise GovernanceRewardBridgeError("creator verifier cannot resolve a finalized Mainnet activation")
        creator_one_id = getattr(verifier, "trusted_genesis", {}).get("original_creator_one_id")
        if not isinstance(creator_one_id, str) or not creator_one_id:
            raise GovernanceRewardBridgeError("trusted original creator ONE ID is not configured")
        binding = await self._wallet_binding(creator_one_id)
        try:
            activation_digest = digest_provider()
        except Exception as exc:
            raise GovernanceRewardBridgeError("Mainnet activation proof is not finalized or verifiable") from exc
        return self.reward_engine.prepare_creator_reward(
            original_creator_one_id=creator_one_id,
            destination_wallet=binding["wallet_id"],
            mainnet_activation_certificate_digest=activation_digest,
            identity_binding_digest=binding["identity_binding_digest"],
            authorization_proof=binding["authorization_proof"],
        )

    async def submit_creator_reward(self, height: int) -> Mapping[str, Any]:
        """Submit the globally idempotent creator claim to the node's BFT Treasury path."""
        if self.node is None:
            raise GovernanceRewardBridgeError("bridge is not bound to a P2P node")
        event = await self.prepare_creator_reward()
        result = await self.node.submit_treasury_event(
            event["event_type"], event["payload"], event["idempotency_key"], height)
        return {"submitted": True, "claim_id": event["payload"]["claim_id"],
                "amount_atomic": event["payload"]["amount_atomic"],
                "consensus_result": result}
    def _store_event(self, proposal_id: str, event: Mapping[str, Any]) -> None:
        claim_id = event["payload"]["claim_id"]
        with sqlite3.connect(self.database) as db:
            db.execute(
                "INSERT OR IGNORE INTO governance_reward_outbox "
                "(claim_id,proposal_id,event_json,status,created_at) VALUES(?,?,?,'pending',?)",
                (claim_id, proposal_id, rfc8785.dumps(dict(event)), int(time.time())))

    async def _refresh_outbox(self) -> None:
        offset = 0
        while True:
            finalized_items = self.decision_ledger.export_finalized(limit=100, offset=offset)
            if not finalized_items:
                break
            for finalized in finalized_items:
                bundle = finalized["bundle"]
                proposal = bundle["proposal"]
                kind = proposal.get("kind")
                if kind == "referendum":
                    for ballot in bundle.get("ballots", []):
                        beneficiary = ballot.get("signer_one_id")
                        try:
                            event = await self._build_event(
                                finalized, "REFERENDUM_VOTE", beneficiary, ballot)
                            self._store_event(finalized["proposal_id"], event)
                        except Exception:
                            # Retry on the next scheduler pass; never create a payment
                            # when wallet binding or eligibility proof is unavailable.
                            continue
                elif kind == "initiative" and bundle.get("decision", {}).get("state") == "accepted":
                    coauthors = proposal.get("payload", {}).get("registered_coauthor_one_ids", [])
                    if coauthors:
                        with sqlite3.connect(self.database) as db:
                            db.execute(
                                "INSERT OR REPLACE INTO governance_reward_blocked VALUES(?,?,?)",
                                (finalized["proposal_id"],
                                 "INITIATIVE_COAUTHOR_ALLOCATION_POLICY_REQUIRED", int(time.time())))
                        continue
                    try:
                        event = await self._build_event(
                            finalized, "ACCEPTED_INITIATIVE",
                            proposal["signer_one_id"], None)
                        self._store_event(finalized["proposal_id"], event)
                    except Exception:
                        continue
            if len(finalized_items) < 100:
                break
            offset += len(finalized_items)

    async def _submit_closed_decision(self) -> bool:
        offset = 0
        while True:
            bundles = self.governance_store.export_proposals(limit=100, offset=offset)
            if not bundles:
                return False
            for bundle in bundles:
                if bundle is None or bundle.get("state") not in {"accepted", "rejected"}:
                    continue
                proposal_id = bundle["proposal"]["proposal_id"]
                if self.decision_ledger.get(proposal_id) is not None:
                    continue
                height = self.node.certificate_store.next_missing_height()
                try:
                    await self.node.submit_governance_decision(proposal_id, height)
                    return True
                except Exception:
                    # A competing command may already own this height. Retry after
                    # the next finalized height; deterministic ordering is preserved
                    # by the local GovernanceStore export order.
                    return False
            if len(bundles) < 100:
                return False
            offset += len(bundles)

    async def run_once(self) -> bool:
        if self.node is None or self.node.consensus_engine is None or self.node.certificate_store is None:
            return False
        if not getattr(self.node.consensus_engine, "is_validator", True) or self.node.validator_retired:
            return False
        if not self.node.bootstrap_ready:
            return False
        if await self._submit_closed_decision():
            return True
        await self._refresh_outbox()
        with sqlite3.connect(self.database) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT claim_id,event_json FROM governance_reward_outbox "
                "WHERE status='pending' ORDER BY created_at,claim_id LIMIT 1").fetchall()
        if not rows:
            return False
        row = rows[0]
        event = json.loads(row["event_json"])
        payload = event["payload"]
        scope_key = self.treasury_ledger._reward_scope_key(payload)
        if scope_key in self.treasury_ledger._reward_claims:
            with sqlite3.connect(self.database) as db:
                db.execute("UPDATE governance_reward_outbox SET status='paid',last_error=NULL WHERE claim_id=?",
                           (row["claim_id"],))
            return True
        height = self.node.certificate_store.next_missing_height()
        leader = self.node.consensus_engine.leader(
            self.node.consensus_engine._state(height)["view"])
        if leader != self.node.consensus_engine.validator_id:
            return False
        try:
            await self.node.submit_treasury_event(
                event["event_type"], payload, event["idempotency_key"], height)
            with sqlite3.connect(self.database) as db:
                db.execute(
                    "UPDATE governance_reward_outbox SET submitted_epoch=?,submitted_height=?,last_error=NULL "
                    "WHERE claim_id=?",
                    (self.node.consensus_engine.members.epoch, height, row["claim_id"]))
            return True
        except Exception as exc:
            with sqlite3.connect(self.database) as db:
                db.execute("UPDATE governance_reward_outbox SET last_error=? WHERE claim_id=?",
                           (str(exc)[:1000], row["claim_id"]))
            return False

    async def run_forever(self) -> None:
        while True:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(self.interval_seconds)
