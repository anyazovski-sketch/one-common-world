"""BFT application integration for logical-time governance and certified ballots."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .bft import value_digest
from .consensus_time import (
    ConsensusTime, ConsensusTimeError, ballot_set_commitment,
)
from .governance import GovernanceError


class GovernanceConsensusError(ValueError):
    """Invalid or unavailable BFT-governed application state."""


PROPOSAL_SUBMIT = "governance.proposal.submit"
BALLOT_SUBMIT = "governance.ballot.submit"
LIFECYCLE_TRANSITION = "governance.lifecycle.transition"


class GovernanceConsensusIntegration:
    """Bind proposal/ballot admission and lifecycle deadlines to BFT finality.

    epoch_offsets must be derived from the verified validator-epoch transition
    chain and supplied identically by every validator. The class never reads
    local wall-clock time.
    """

    def __init__(self, governance_store, epoch_offsets: Mapping[int, int],
                 discussion_policy_provider, discussion_policy_verifier):
        if governance_store is None:
            raise GovernanceConsensusError("Governance Store is required")
        if not callable(discussion_policy_provider) or not callable(discussion_policy_verifier):
            raise GovernanceConsensusError("approved discussion policy provider/verifier are required")
        try:
            self.clock = ConsensusTime(epoch_offsets)
        except ConsensusTimeError as exc:
            raise GovernanceConsensusError(str(exc)) from exc
        self.store = governance_store
        self.policy_provider = discussion_policy_provider
        self.policy_verifier = discussion_policy_verifier
        with sqlite3.connect(self.store.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS governance_bft_anchors (
                proposal_id TEXT PRIMARY KEY,
                created_epoch INTEGER NOT NULL, created_height INTEGER NOT NULL,
                created_tick INTEGER NOT NULL, discussion_deadline_tick INTEGER NOT NULL,
                voting_epoch INTEGER, voting_height INTEGER, voting_tick INTEGER,
                voting_deadline_tick INTEGER, closed_epoch INTEGER, closed_height INTEGER,
                ballot_root TEXT, ballot_count INTEGER
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS governance_bft_ballots (
                proposal_id TEXT NOT NULL, one_id TEXT NOT NULL,
                ballot_json BLOB NOT NULL, epoch INTEGER NOT NULL, height INTEGER NOT NULL,
                command_hash TEXT NOT NULL,
                PRIMARY KEY(proposal_id, one_id), UNIQUE(epoch, height)
            )""")

    def tick(self, epoch: int, height: int) -> int:
        try:
            return self.clock.tick(epoch, height)
        except ConsensusTimeError as exc:
            raise GovernanceConsensusError(str(exc)) from exc

    def proposal_command(self, proposal: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(proposal, Mapping):
            raise GovernanceConsensusError("signed proposal object is required")
        self.store._verify_action(proposal)
        if proposal.get("protocol") != "ocw-governance-proposal":
            raise GovernanceConsensusError("invalid proposal protocol")
        policy = self.policy_provider(dict(proposal))
        if not isinstance(policy, Mapping) or self.policy_verifier(dict(proposal), dict(policy)) is not True:
            raise GovernanceConsensusError("discussion policy is missing or not approved")
        return {"operation": PROPOSAL_SUBMIT, "proposal": dict(proposal), "policy": dict(policy)}

    def validate_proposal_command(self, command: Mapping[str, Any]) -> bool:
        if (not isinstance(command, Mapping) or set(command) != {"operation", "proposal", "policy"}
                or command.get("operation") != PROPOSAL_SUBMIT):
            raise GovernanceConsensusError("malformed proposal submission command")
        proposal = command["proposal"]
        self.store._verify_action(proposal)
        if proposal.get("protocol") != "ocw-governance-proposal":
            raise GovernanceConsensusError("invalid signed proposal")
        if proposal.get("kind") not in {"validator_set", "constitution_amendment", "general", "referendum", "initiative"}:
            raise GovernanceConsensusError("unknown proposal kind")
        if self.store.get_proposal(proposal.get("proposal_id")) is not None:
            existing = self.store.get_proposal(proposal["proposal_id"])
            if existing["proposal"] != dict(proposal):
                raise GovernanceConsensusError("proposal ID conflicts with existing content")
        policy = command["policy"]
        if not isinstance(policy, Mapping) or self.policy_verifier(dict(proposal), dict(policy)) is not True:
            raise GovernanceConsensusError("discussion policy is missing or not approved")
        duration = policy.get("discussion_duration_ticks")
        if isinstance(duration, bool) or not isinstance(duration, int) or duration <= 0:
            raise GovernanceConsensusError("discussion_duration_ticks must be ratified and positive")
        return True

    def apply_proposal_command(self, epoch: int, height: int,
                               command: Mapping[str, Any], digest: str) -> bool:
        self.validate_proposal_command(command)
        if value_digest(dict(command)) != digest:
            raise GovernanceConsensusError("proposal BFT command hash mismatch")
        proposal = dict(command["proposal"])
        proposal_id = proposal["proposal_id"]
        tick = self.tick(epoch, height)
        policy = command["policy"]
        deadline = tick + policy["discussion_duration_ticks"]
        self.store.import_proposal_bundle({
            "proposal": proposal, "state": "discussion", "electorate_snapshot": [],
            "comments": [], "ballots": [],
        })
        with sqlite3.connect(self.store.database) as db:
            row = db.execute("SELECT created_epoch,created_height,created_tick,discussion_deadline_tick "
                             "FROM governance_bft_anchors WHERE proposal_id=?", (proposal_id,)).fetchone()
            expected = (epoch, height, tick, deadline)
            if row is not None:
                if tuple(row) != expected:
                    raise GovernanceConsensusError("proposal already has a conflicting BFT creation anchor")
                return False
            db.execute("""INSERT INTO governance_bft_anchors
                (proposal_id,created_epoch,created_height,created_tick,discussion_deadline_tick)
                VALUES(?,?,?,?,?)""", (proposal_id, epoch, height, tick, deadline))
        return True

    def validate_ballot_command(self, command: Mapping[str, Any], *,
                                 epoch: int | None = None, height: int | None = None) -> bool:
        if (not isinstance(command, Mapping) or set(command) != {"operation", "ballot"}
                or command.get("operation") != BALLOT_SUBMIT):
            raise GovernanceConsensusError("malformed ballot submission command")
        ballot = command["ballot"]
        self.store._verify_action(ballot)
        if ballot.get("protocol") != "ocw-governance-ballot" or ballot.get("choice") not in {"yes", "no", "abstain"}:
            raise GovernanceConsensusError("invalid signed ballot")
        proposal_id, one_id = ballot.get("proposal_id"), ballot.get("signer_one_id")
        bundle = self.store.get_proposal(proposal_id)
        if bundle is None or bundle["state"] != "voting":
            raise GovernanceConsensusError("proposal is not accepting consensus ballots")
        if one_id not in bundle["electorate_snapshot"]:
            raise GovernanceConsensusError("ballot signer is outside the frozen electorate")
        if (epoch is None) != (height is None):
            raise GovernanceConsensusError("ballot validation requires both BFT epoch and height")
        if epoch is not None:
            with sqlite3.connect(self.store.database) as db:
                anchor = db.execute(
                    "SELECT voting_tick,voting_deadline_tick FROM governance_bft_anchors WHERE proposal_id=?",
                    (proposal_id,)).fetchone()
            if anchor is None or anchor["voting_tick"] is None or anchor["voting_deadline_tick"] is None:
                raise GovernanceConsensusError("proposal has no finalized voting time anchor")
            at_tick = self.tick(epoch, height)
            if at_tick < anchor["voting_tick"] or at_tick >= anchor["voting_deadline_tick"]:
                raise GovernanceConsensusError("ballot is outside the consensus voting interval")
        if self.store.census_manager is not None:
            census = bundle.get("census")
            if not isinstance(census, Mapping) or not isinstance(ballot.get("census_proof"), Mapping):
                raise GovernanceConsensusError("certified Census membership proof is required")
            try:
                self.store.census_manager.verify_member(
                    ballot["census_proof"]["entry"], ballot["census_proof"]["proof"],
                    census["certificate"], census["checkpoint_certificate"])
            except Exception as exc:
                raise GovernanceConsensusError("invalid ballot Census membership proof: " + str(exc)) from exc
        with sqlite3.connect(self.store.database) as db:
            existing = db.execute("SELECT ballot_json FROM governance_bft_ballots WHERE proposal_id=? AND one_id=?",
                                  (proposal_id, one_id)).fetchone()
        if existing and json.loads(existing[0]) != dict(ballot):
            raise GovernanceConsensusError("ONE ID already has a different BFT-finalized ballot")
        return True

    def apply_ballot_command(self, epoch: int, height: int,
                             command: Mapping[str, Any], digest: str) -> bool:
        self.validate_ballot_command(command, epoch=epoch, height=height)
        if value_digest(dict(command)) != digest:
            raise GovernanceConsensusError("ballot BFT command hash mismatch")
        ballot = dict(command["ballot"])
        proposal_id, one_id = ballot["proposal_id"], ballot["signer_one_id"]
        with sqlite3.connect(self.store.database) as db:
            row = db.execute("SELECT ballot_json FROM governance_bft_ballots WHERE proposal_id=? AND one_id=?",
                             (proposal_id, one_id)).fetchone()
            if row:
                if json.loads(row[0]) != ballot:
                    raise GovernanceConsensusError("conflicting ballot replay")
                return False
            db.execute("INSERT INTO governance_bft_ballots VALUES(?,?,?,?,?,?)",
                       (proposal_id, one_id, rfc8785.dumps(ballot), epoch, height, digest))
            existing = db.execute("SELECT ballot_json FROM governance_ballots WHERE proposal_id=? AND one_id=?",
                                  (proposal_id, one_id)).fetchone()
            if existing and json.loads(existing[0]) != ballot:
                raise GovernanceConsensusError("local unfinalized ballot conflicts with BFT ballot")
            db.execute("INSERT OR IGNORE INTO governance_ballots VALUES(?,?,?,?)",
                       (proposal_id, one_id, rfc8785.dumps(ballot), ballot.get("cast_at", 0)))
            db.execute("INSERT INTO governance_events VALUES(?,?,?,?,?)",
                       (f"bft-ballot:{epoch}:{height}", proposal_id, "ballot",
                        rfc8785.dumps(ballot), ballot.get("cast_at", 0)))
        return True

    def certified_ballots(self, proposal_id: str) -> list[dict[str, Any]]:
        with sqlite3.connect(self.store.database) as db:
            rows = db.execute("SELECT ballot_json FROM governance_bft_ballots WHERE proposal_id=? ORDER BY one_id",
                              (proposal_id,)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def lifecycle_command(self, bundle: Mapping[str, Any], epoch: int,
                          next_height: int) -> dict[str, Any] | None:
        proposal = bundle["proposal"]
        proposal_id = proposal["proposal_id"]
        current_tick = self.tick(epoch, next_height)
        with sqlite3.connect(self.store.database) as db:
            anchor = db.execute("SELECT * FROM governance_bft_anchors WHERE proposal_id=?",
                                (proposal_id,)).fetchone()
        if anchor is None:
            return None
        if bundle["state"] == "discussion":
            if current_tick < anchor["discussion_deadline_tick"]:
                return None
            policy = dict(self.policy_provider(dict(proposal)))
            if self.policy_verifier(dict(proposal), policy) is not True:
                raise GovernanceConsensusError("discussion policy proof is no longer valid")
            return {
                "operation": LIFECYCLE_TRANSITION, "transition": "discussion_to_voting",
                "proposal_id": proposal_id, "proposal_hash": value_digest(dict(proposal)),
                "deadline_tick": anchor["discussion_deadline_tick"], "policy": policy,
            }
        if bundle["state"] == "voting":
            if anchor["voting_deadline_tick"] is None:
                raise GovernanceConsensusError("voting deadline is not anchored")
            if current_tick < anchor["voting_deadline_tick"]:
                return None
            ballots = self.certified_ballots(proposal_id)
            commitment = ballot_set_commitment(proposal_id, ballots)
            return {
                "operation": LIFECYCLE_TRANSITION, "transition": "voting_to_closed",
                "proposal_id": proposal_id, "proposal_hash": value_digest(dict(proposal)),
                "deadline_tick": anchor["voting_deadline_tick"],
                "ballot_root": commitment["ballots_root"],
                "ballot_count": commitment["ballot_count"],
            }
        return None

    def validate_lifecycle_command(self, epoch: int, height: int,
                                   command: Mapping[str, Any]) -> bool:
        common = {"operation", "transition", "proposal_id", "proposal_hash", "deadline_tick"}
        transition = command.get("transition") if isinstance(command, Mapping) else None
        required = common | ({"policy"} if transition == "discussion_to_voting"
                             else {"ballot_root", "ballot_count"} if transition == "voting_to_closed" else set())
        if set(command) != required or command.get("operation") != LIFECYCLE_TRANSITION:
            raise GovernanceConsensusError("malformed consensus lifecycle command")
        bundle = self.store.get_proposal(command["proposal_id"])
        if bundle is None or value_digest(bundle["proposal"]) != command["proposal_hash"]:
            raise GovernanceConsensusError("lifecycle proposal is missing or changed")
        with sqlite3.connect(self.store.database) as db:
            anchor = db.execute("SELECT * FROM governance_bft_anchors WHERE proposal_id=?",
                                (command["proposal_id"],)).fetchone()
        if anchor is None:
            raise GovernanceConsensusError("proposal has no BFT creation anchor")
        current_tick = self.tick(epoch, height)
        if current_tick < command["deadline_tick"]:
            raise GovernanceConsensusError("logical deadline has not been reached")
        if transition == "discussion_to_voting":
            if bundle["state"] != "discussion" or command["deadline_tick"] != anchor["discussion_deadline_tick"]:
                raise GovernanceConsensusError("proposal is not due for voting")
            policy = command["policy"]
            if self.policy_verifier(dict(bundle["proposal"]), dict(policy)) is not True:
                raise GovernanceConsensusError("discussion policy proof rejected")
            duration = policy.get("discussion_duration_ticks")
            if (isinstance(duration, bool) or not isinstance(duration, int) or duration <= 0
                    or anchor["discussion_deadline_tick"] - anchor["created_tick"] != duration):
                raise GovernanceConsensusError("discussion policy does not match the BFT-anchored deadline")
            vote_duration = policy.get("vote_duration_ticks")
            if isinstance(vote_duration, bool) or not isinstance(vote_duration, int) or vote_duration <= 0:
                raise GovernanceConsensusError("vote_duration_ticks must be ratified and positive")
            if self.store.census_manager is not None:
                self.store.census_manager.verify_certificate(
                    policy.get("census_certificate"), policy.get("checkpoint_certificate"))
            elif not self.store.allow_legacy_electorate:
                raise GovernanceConsensusError("certified Census evidence is required")
            return True
        if bundle["state"] != "voting" or anchor["voting_deadline_tick"] != command["deadline_tick"]:
            raise GovernanceConsensusError("proposal is not due for closure")
        ballots = self.certified_ballots(command["proposal_id"])
        commitment = ballot_set_commitment(command["proposal_id"], ballots)
        if (commitment["ballots_root"], commitment["ballot_count"]) != (
            command["ballot_root"], command["ballot_count"]):
            raise GovernanceConsensusError("certified ballot root/count mismatch")
        return True

    def apply_lifecycle_command(self, epoch: int, height: int,
                                command: Mapping[str, Any], digest: str) -> bool:
        if value_digest(dict(command)) != digest:
            raise GovernanceConsensusError("lifecycle BFT command hash mismatch")
        self.validate_lifecycle_command(epoch, height, command)
        proposal_id = command["proposal_id"]
        tick = self.tick(epoch, height)
        if command["transition"] == "discussion_to_voting":
            policy = command["policy"]
            self.store.start_voting(
                proposal_id, now=tick,
                census_certificate=policy.get("census_certificate"),
                checkpoint_certificate=policy.get("checkpoint_certificate"),
                electorate_snapshot=policy.get("electorate_snapshot"))
            duration = policy.get("vote_duration_ticks")
            if isinstance(duration, bool) or not isinstance(duration, int) or duration <= 0:
                raise GovernanceConsensusError("vote_duration_ticks must be ratified and positive")
            with sqlite3.connect(self.store.database) as db:
                db.execute("""UPDATE governance_bft_anchors SET voting_epoch=?,voting_height=?,
                    voting_tick=?,voting_deadline_tick=? WHERE proposal_id=?""",
                    (epoch, height, tick, tick + duration, proposal_id))
            return True
        # The certified set is the only set allowed into the final tally.
        ballots = self.certified_ballots(proposal_id)
        with sqlite3.connect(self.store.database) as db:
            db.execute("DELETE FROM governance_ballots WHERE proposal_id=?", (proposal_id,))
            for ballot in ballots:
                db.execute("INSERT INTO governance_ballots VALUES(?,?,?,?)",
                           (proposal_id, ballot["signer_one_id"], rfc8785.dumps(ballot),
                            ballot.get("cast_at", tick)))
        self.store.close_voting(proposal_id, now=tick, consensus_finalized=True)
        with sqlite3.connect(self.store.database) as db:
            db.execute("""UPDATE governance_bft_anchors SET closed_epoch=?,closed_height=?,
                ballot_root=?,ballot_count=? WHERE proposal_id=?""",
                (epoch, height, command["ballot_root"], command["ballot_count"], proposal_id))
        return True
