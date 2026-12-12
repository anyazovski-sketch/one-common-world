"""Deterministic automatic lifecycle scheduler for constitutional proposals."""
from __future__ import annotations

import asyncio
import time
from typing import Any, Mapping


class GovernanceLifecycleError(ValueError):
    """Invalid or unavailable governance lifecycle configuration."""


class GovernanceLifecycleScheduler:
    """Advance discussion/voting from verified policy and certified rules.

    Policy supplies an approved discussion duration and certified electorate
    evidence. Vote duration is pinned to the census ruleset. Scheduled timestamps
    derive from proposal creation, not local polling jitter.
    """
    def __init__(self, governance_store, policy_provider, policy_verifier,
                 interval_seconds: float = 2.0):
        if (governance_store is None or not callable(policy_provider)
                or not callable(policy_verifier)):
            raise GovernanceLifecycleError(
                "Governance Store, policy provider and policy verifier are required")
        if (isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float))
                or interval_seconds <= 0):
            raise GovernanceLifecycleError("interval_seconds must be positive")
        self.governance_store = governance_store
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

    async def run_once(self, now: int | None = None) -> int:
        if self.node is None:
            raise GovernanceLifecycleError("scheduler is not bound to a P2P node")
        engine = self.node.consensus_engine
        if (not getattr(engine, "is_validator", True) or self.node.validator_retired
                or not self.node.bootstrap_ready):
            return 0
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
                proposal = bundle["proposal"]
                proposal_id = proposal["proposal_id"]
                state = bundle["state"]
                try:
                    if state == "discussion":
                        policy = self._policy(proposal)
                        start_at = proposal["created_at"] + policy["discussion_duration_seconds"]
                        if current < start_at:
                            continue
                        kwargs = {
                            "now": start_at,
                            "census_certificate": policy.get("census_certificate"),
                            "checkpoint_certificate": policy.get("checkpoint_certificate"),
                        }
                        if "electorate_snapshot" in policy:
                            kwargs["electorate_snapshot"] = policy["electorate_snapshot"]
                        self.governance_store.start_voting(proposal_id, **kwargs)
                        changed += 1
                        state = "voting"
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
                            continue
                        self.governance_store.close_voting(proposal_id, now=deadline)
                        changed += 1
                    self.last_errors.pop(proposal_id, None)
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
