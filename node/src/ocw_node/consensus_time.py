"""Deterministic consensus-time and governance-state commitment primitives.

Consensus time is a logical position in the finalized BFT log, never a wall-clock
reading. Epoch offsets must come from the verified validator-epoch chain.
"""
from __future__ import annotations

import hashlib
from typing import Any, Mapping, Sequence

import rfc8785


class ConsensusTimeError(ValueError):
    """Invalid logical-time position or governance synchronization commitment."""


def _uint(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConsensusTimeError(label + " must be a non-negative integer")
    return value


def _hex_digest(value: Any, label: str) -> str:
    if (not isinstance(value, str) or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)):
        raise ConsensusTimeError(label + " must be a lowercase SHA-256 digest")
    return value


def canonical_digest(value: Any) -> str:
    try:
        return hashlib.sha256(rfc8785.dumps(value)).hexdigest()
    except Exception as exc:
        raise ConsensusTimeError("value is not canonical JSON data") from exc


class ConsensusTime:
    """Map finalized BFT positions to a monotonic logical tick sequence.

    epoch_offsets maps each verified epoch to the cumulative number of BFT
    heights preceding that epoch. It must be derived from the anchored epoch
    transition chain, not from peer-provided timestamps. No wall clock is read.
    """

    def __init__(self, epoch_offsets: Mapping[int, int]):
        if not isinstance(epoch_offsets, Mapping) or not epoch_offsets:
            raise ConsensusTimeError("verified epoch offsets are required")
        normalized = {}
        for epoch, offset in epoch_offsets.items():
            _uint(epoch, "epoch")
            _uint(offset, "epoch offset")
            normalized[epoch] = offset
        ordered = sorted(normalized.items())
        if len({offset for _, offset in ordered}) != len(ordered):
            raise ConsensusTimeError("epoch offsets must be unique")
        if any(ordered[i][1] >= ordered[i + 1][1] for i in range(len(ordered) - 1)):
            raise ConsensusTimeError("epoch offsets must increase with epoch")
        self.epoch_offsets = normalized

    def tick(self, epoch: int, height: int) -> int:
        _uint(epoch, "epoch")
        _uint(height, "height")
        if epoch not in self.epoch_offsets:
            raise ConsensusTimeError("BFT epoch is not in the verified epoch chain")
        return self.epoch_offsets[epoch] + height

    def deadline(self, start_epoch: int, start_height: int, duration_ticks: int) -> int:
        _uint(duration_ticks, "duration_ticks")
        if duration_ticks == 0:
            raise ConsensusTimeError("duration_ticks must be positive")
        return self.tick(start_epoch, start_height) + duration_ticks

    def is_due(self, epoch: int, height: int, deadline_tick: int) -> bool:
        _uint(deadline_tick, "deadline_tick")
        return self.tick(epoch, height) >= deadline_tick


def ballot_set_commitment(proposal_id: str, ballots: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Build an order-independent, duplicate-resistant ballot-set commitment."""
    if not isinstance(proposal_id, str) or not proposal_id:
        raise ConsensusTimeError("proposal_id must be non-empty")
    if not isinstance(ballots, (list, tuple)):
        raise ConsensusTimeError("ballots must be a list or tuple")
    normalized = []
    seen = set()
    for ballot in ballots:
        if not isinstance(ballot, Mapping):
            raise ConsensusTimeError("ballot must be an object")
        one_id = ballot.get("signer_one_id")
        if not isinstance(one_id, str) or not one_id:
            raise ConsensusTimeError("ballot signer ONE ID is required")
        if one_id in seen:
            raise ConsensusTimeError("duplicate ballot signer ONE ID")
        seen.add(one_id)
        normalized.append(dict(ballot))
    normalized.sort(key=lambda item: item["signer_one_id"])
    body = {"protocol": "ocw-governance-ballot-set", "version": "1",
            "proposal_id": proposal_id, "ballot_count": len(normalized),
            "ballots": normalized}
    return {**{k: body[k] for k in ("protocol", "version", "proposal_id", "ballot_count")},
            "ballots_root": canonical_digest(body)}


def verify_ballot_set_commitment(proposal_id: str, ballots: Sequence[Mapping[str, Any]],
                                 commitment: Mapping[str, Any]) -> bool:
    expected = ballot_set_commitment(proposal_id, ballots)
    if not isinstance(commitment, Mapping) or dict(commitment) != expected:
        raise ConsensusTimeError("local ballot set does not match certified commitment")
    return True


def governance_state_commitment(bundles: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Commit a complete canonical Governance snapshot independent of page order."""
    if not isinstance(bundles, (list, tuple)):
        raise ConsensusTimeError("governance bundles must be a list or tuple")
    normalized = []
    seen = set()
    for bundle in bundles:
        if not isinstance(bundle, Mapping):
            raise ConsensusTimeError("governance bundle must be an object")
        proposal = bundle.get("proposal")
        proposal_id = proposal.get("proposal_id") if isinstance(proposal, Mapping) else None
        if not isinstance(proposal_id, str) or not proposal_id or proposal_id in seen:
            raise ConsensusTimeError("missing or duplicate proposal ID in Governance snapshot")
        seen.add(proposal_id)
        normalized.append(dict(bundle))
    normalized.sort(key=lambda item: item["proposal"]["proposal_id"])
    return {"protocol": "ocw-governance-state", "version": "1",
            "proposal_count": len(normalized),
            "state_root": canonical_digest(normalized)}


def verify_governance_state_commitment(bundles: Sequence[Mapping[str, Any]],
                                       commitment: Mapping[str, Any]) -> bool:
    expected = governance_state_commitment(bundles)
    if not isinstance(commitment, Mapping) or dict(commitment) != expected:
        raise ConsensusTimeError("Governance snapshot does not match its certified state root")
    return True
