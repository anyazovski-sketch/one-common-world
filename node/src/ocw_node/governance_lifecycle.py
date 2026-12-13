"""Deterministic automatic lifecycle scheduler for constitutional proposals."""
from __future__ import annotations

import asyncio
import time
from typing import Any, Mapping

from .bft import value_digest


class GovernanceLifecycleError(ValueError):
    """Invalid or unavailable governance lifecycle configuration."""


class GovernanceLifecycleScheduler:
    """Advance discussion/voting from verified policy and certified rules.

    Policy supplies an approved discussion duration and certified electorate
    evidence. Vote duration is pinned to the census ruleset. Scheduled timestamps
    derive from proposal creation, not local polling jitter.
    """
    def __init__(self, governance_store, policy_provider, policy_verifier,
                 interval_seconds: float = 2.0, consensus_integration=None):
        if (governance_store is None or not callable(policy_provider)
                or not callable(policy_verifier)):
            raise GovernanceLifecycleError(
                "Governance Store, policy provider and policy verifier are required")
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float))
                or interval_seconds <= 0):
            raise GovernanceLifecycleError("interval_seconds must be positive")
        self.governance_store = governance_store
        self.consensus = consensus_integration
        if self.consensus is not None and getattr(self.consensus, "store", None) is not governance_store:
            raise GovernanceLifecycleError("Consensus Integration must use the scheduler Governance Store")
        self.policy_provider = policy_provider
        self.policy_verifier = policy_verifier
        self.interval_seconds = float(interval_seconds)
        self.node = None
        self._stopped = False
        self.last_errors: dict[str, str] = {}

    def bind(self, node) -> None:
        if node is None or getattr(node, "governance_store", None) is not self.governance_store:
            raise GovernanceLifecycleError("scheduler must use the P2P node's Governance Store")
        if getattr(node, "consensus_engine", None) is None or getattr(node, "rules_engine", None) is None:
            raise GovernanceLifecycleError("automatic lifecycle requires BFT and Constitutional Rules Engine")
        self.node = node

    def validate_consensus_command(self, command, epoch, height):
        if self.consensus is None:
            raise GovernanceLifecycleError("BFT Governance Consensus Integration is not configured")
        try:
            return self.consensus.validate_lifecycle_command(epoch, height, command)
        except Exception as exc:
            raise GovernanceLifecycleError(str(exc)) from exc

    def apply_consensus_command(self, epoch, height, command, digest):
        if self.consensus is None:
            raise GovernanceLifecycleError("BFT Governance Consensus Integration is not configured")
        try:
            return self.consensus.apply_lifecycle_command(epoch, height, command, digest)
        except Exception as exc:
            raise GovernanceLifecycleError(str(exc)) from exc

    @staticmethod
    def _positive_duration(value: Any, label: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise GovernanceLifecycleError(label + " must be an explicitly configured positive integer")
        return value

    def _policy(self, proposal: Mapping[str, Any]) -> Mapping[str, Any]:
        policy = self.policy_provider(dict(proposal))
        if not isinstance(policy, Mapping):
            raise GovernanceLifecycleError("lifecycle policy provider must return an object")
        self._positive_duration(policy.get("discussion_duration_seconds"), "discussion_duration_seconds")
        if self.policy_verifier(dict(proposal), dict(policy)) is not True:
            raise GovernanceLifecycleError("discussion policy proof is not approved/valid")
        return policy

    def _voting_duration(self, proposal_id: str) -> int:
        bundle = self.governance_store.get_proposal(proposal_id)
        census = bundle.get("census") if bundle else None
        if not isinstance(census, Mapping):
            raise GovernanceLifecycleError("certified census evidence is required for scheduled voting")
        rules_hash = census["certificate"]["statement"]["ruleset_hash"]
        rules = self.node.rules_engine.get_by_hash(rules_hash)["rules"]["governance"]
        return self._positive_duration(rules.get("vote_duration_seconds"), "vote_duration_seconds")

    def _transition_command(self, bundle: Mapping[str, Any], current: int) -> dict[str, Any] | None:
        proposal = bundle["proposal"]
        proposal_id = proposal["proposal_id"]
        state = bundle["state"]
        if state == "discussion":
            policy = dict(self._policy(proposal))
            scheduled_at = proposal["created_at"] + policy["discussion_duration_seconds"]
            if current < scheduled_at:
                return None
            return {
                "operation": "governance.lifecycle.transition",
                "transition": "discussion_to_voting",
                "proposal_id": proposal_id,
                "proposal_hash": value_digest(dict(proposal)),
                "scheduled_at": scheduled_at,
                "policy": policy,
            }
        if state == "voting":
            duration = self._voting_duration(proposal_id)
            with self.governance_store._connect() as db:
                row = db.execute(
                    "SELECT voting_started_at FROM governance_proposals WHERE proposal_id=?",
                    (proposal_id,)).fetchone()
            if row is None or row["voting_started_at"] is None:
                raise GovernanceLifecycleError("voting start timestamp is missing")
            deadline = row["voting_started_at"] + duration
            if current < deadline:
                return None
            return {
                "operation": "governance.lifecycle.transition",
                "transition": "voting_to_closed",
                "proposal_id": proposal_id,
                "proposal_hash": value_digest(dict(proposal)),
                "scheduled_at": deadline,
                "ballots_hash": value_digest(bundle["ballots"]),
            }
        return None

    def validate_command(self, command: Mapping[str, Any], *, enforce_due: bool = True) -> bool:
        if self.node is None or not isinstance(command, Mapping):
            raise GovernanceLifecycleError("lifecycle scheduler is not bound or command is malformed")
        common = {"operation", "transition", "proposal_id", "proposal_hash", "scheduled_at"}
        transition = command.get("transition")
        required = common | ({"policy"} if transition == "discussion_to_voting"
                             else {"ballots_hash"} if transition == "voting_to_closed" else set())
        if set(command) != required or command.get("operation") != "governance.lifecycle.transition":
            raise GovernanceLifecycleError("malformed lifecycle transition command")
        proposal_id = command.get("proposal_id")
        if not isinstance(proposal_id, str) or not proposal_id:
            raise GovernanceLifecycleError("invalid proposal id in lifecycle command")
        scheduled_at = command.get("scheduled_at")
        if isinstance(scheduled_at, bool) or not isinstance(scheduled_at, int) or scheduled_at < 0:
            raise GovernanceLifecycleError("invalid scheduled lifecycle timestamp")
        if enforce_due and int(time.time()) < scheduled_at:
            raise GovernanceLifecycleError("lifecycle transition is not yet due on this validator")
        bundle = self.governance_store.get_proposal(proposal_id)
        if bundle is None:
            raise GovernanceLifecycleError("lifecycle command references an unknown proposal")
        if value_digest(bundle["proposal"]) != command["proposal_hash"]:
            raise GovernanceLifecycleError("lifecycle command proposal hash mismatch")
        if transition == "discussion_to_voting":
            if bundle["state"] != "discussion":
                if bundle["state"] in {"voting", "accepted", "rejected"}:
                    with self.governance_store._connect() as db:
                        row = db.execute("SELECT voting_started_at FROM governance_proposals WHERE proposal_id=?",
                                         (proposal_id,)).fetchone()
                    if row and row["voting_started_at"] == scheduled_at:
                        return True
                raise GovernanceLifecycleError("proposal is not in the expected discussion state")
            policy = command["policy"]
            if not isinstance(policy, Mapping):
                raise GovernanceLifecycleError("lifecycle policy must be an object")
            discussion_duration = self._positive_duration(
                policy.get("discussion_duration_seconds"), "discussion_duration_seconds")
            if scheduled_at != bundle["proposal"]["created_at"] + discussion_duration:
                raise GovernanceLifecycleError("discussion transition deadline is not deterministic")
            if self.policy_verifier(dict(bundle["proposal"]), dict(policy)) is not True:
                raise GovernanceLifecycleError("discussion policy proof is not approved/valid")
            if self.governance_store.census_manager is not None:
                manager = self.governance_store.census_manager
                census_certificate = policy.get("census_certificate")
                checkpoint_certificate = policy.get("checkpoint_certificate")
                manager.verify_certificate(census_certificate, checkpoint_certificate)
                statement = census_certificate["statement"]
                self.node.rules_engine.verify_checkpoint_ruleset(
                    statement["epoch"], statement["height"], statement["ruleset_hash"])
                if statement["ruleset_hash"] != self.node.rules_engine.active_hash:
                    raise GovernanceLifecycleError("Census uses stale constitutional rules")
                active = self.node.rules_engine.get_by_hash(
                    statement["ruleset_hash"])["rules"]["governance"]
                if (self.governance_store.quorum_numerator, self.governance_store.quorum_denominator) != (
                    active["quorum"]["numerator"], active["quorum"]["denominator"]):
                    raise GovernanceLifecycleError("Governance quorum differs from certified rules")
                if (self.governance_store.approval_numerator, self.governance_store.approval_denominator) != (
                    active["approval"]["numerator"], active["approval"]["denominator"]):
                    raise GovernanceLifecycleError("Governance approval threshold differs from certified rules")
                entries = manager.entries_for(statement["census_id"])
                if len(entries) != statement["entry_count"]:
                    raise GovernanceLifecycleError("certified Census roster size mismatch")
                from .constitutional_census import census_root
                if census_root(entries) != statement["census_root"]:
                    raise GovernanceLifecycleError("certified Census roster root mismatch")
            elif not self.governance_store.allow_legacy_electorate:
                raise GovernanceLifecycleError("certified Census is required for governance transition")
            return True
        if transition == "voting_to_closed":
            if bundle["state"] in {"accepted", "rejected"}:
                decision = bundle.get("decision", {})
                if decision.get("closed_at") == scheduled_at:
                    return True
                raise GovernanceLifecycleError("proposal already closed at a different timestamp")
            if bundle["state"] != "voting":
                raise GovernanceLifecycleError("proposal is not in the expected voting state")
            duration = self._voting_duration(proposal_id)
            with self.governance_store._connect() as db:
                row = db.execute("SELECT voting_started_at FROM governance_proposals WHERE proposal_id=?",
                                 (proposal_id,)).fetchone()
            if row is None or row["voting_started_at"] is None:
                raise GovernanceLifecycleError("voting start timestamp is missing")
            if scheduled_at != row["voting_started_at"] + duration:
                raise GovernanceLifecycleError("voting transition deadline is not deterministic")
            if value_digest(bundle["ballots"]) != command["ballots_hash"]:
                raise GovernanceLifecycleError("validator ballot sets differ from lifecycle command")
            return True
        raise GovernanceLifecycleError("unsupported governance lifecycle transition")

    def apply_command(self, epoch: int, height: int, command: Mapping[str, Any], digest: str) -> bool:
        if value_digest(dict(command)) != digest:
            raise GovernanceLifecycleError("lifecycle command digest mismatch")
        # BFT finality is authoritative during apply/recovery; do not re-check
        # a historical deadline against the node's current wall clock.
        self.validate_command(command, enforce_due=False)
        proposal_id = command["proposal_id"]
        bundle = self.governance_store.get_proposal(proposal_id)
        if command["transition"] == "discussion_to_voting":
            if bundle["state"] in {"voting", "accepted", "rejected"}:
                return False
            policy = command["policy"]
            self.governance_store.start_voting(
                proposal_id, now=command["scheduled_at"],
                census_certificate=policy.get("census_certificate"),
                checkpoint_certificate=policy.get("checkpoint_certificate"),
                electorate_snapshot=policy.get("electorate_snapshot"))
            return True
        if bundle["state"] in {"accepted", "rejected"}:
            return False
        self.governance_store.close_voting(proposal_id, now=command["scheduled_at"])
        return True

    async def run_once(self, now: int | None = None) -> int:
        if self.node is None:
            raise GovernanceLifecycleError("scheduler is not bound to a P2P node")
        engine = self.node.consensus_engine
        if (not getattr(engine, "is_validator", True) or self.node.validator_retired
                or not self.node.bootstrap_ready):
            return 0
        if self.node.certificate_store is None:
            raise GovernanceLifecycleError("BFT commit certificate archive is required")
        if self.consensus is not None:
            self.node.rules_engine.require_bootstrap_verified()
            epoch = engine.members.epoch
            height = self.node.certificate_store.next_missing_height()
            changed = 0
            offset = 0
            while True:
                page = self.governance_store.export_proposals(limit=100, offset=offset)
                if not page:
                    break
                for bundle in page:
                    if not bundle:
                        continue
                    proposal_id = bundle["proposal"]["proposal_id"]
                    try:
                        command = self.consensus.lifecycle_command(bundle, epoch, height)
                        if command is None:
                            self.last_errors.pop(proposal_id, None)
                            continue
                        await self.node.submit_governance_lifecycle_transition(command, height)
                        return 1
                    except Exception as exc:
                        self.last_errors[proposal_id] = str(exc)[:500]
                if len(page) < 100:
                    break
                offset += len(page)
            return changed
        current = int(time.time()) if now is None else now
        if isinstance(current, bool) or not isinstance(current, int) or current < 0:
            raise GovernanceLifecycleError("scheduler time must be a non-negative integer")
        self.node.rules_engine.require_bootstrap_verified()
        changed = 0
        offset = 0
        while True:
            page = self.governance_store.export_proposals(limit=100, offset=offset)
            if not page:
                break
            for bundle in page:
                if not bundle:
                    continue
                proposal_id = bundle["proposal"]["proposal_id"]
                try:
                    command = self._transition_command(bundle, current)
                    if command is None:
                        self.last_errors.pop(proposal_id, None)
                        continue
                    height = self.node.certificate_store.next_missing_height()
                    await self.node.submit_governance_lifecycle_transition(command, height)
                    changed += 1
                    return changed
                except Exception as exc:
                    self.last_errors[proposal_id] = str(exc)[:500]
            if len(page) < 100:
                break
            offset += len(page)
        return changed

    async def run_forever(self) -> None:
        self._stopped = False
        while not self._stopped:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(self.interval_seconds)

    def stop(self) -> None:
        self._stopped = True
