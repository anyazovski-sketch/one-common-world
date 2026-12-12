"""Quorum-based multi-source state verification for safe OCW rejoin.

This layer compares independently signed state manifests from distinct active
validators before a node accepts recovery material from any transport peer.
It complements (does not replace) checkpoint, epoch, Ruleset and snapshot
certificate verification performed by their owning subsystems.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
from collections import defaultdict
from typing import Any, Awaitable, Callable, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature

PROTOCOL = "ocw-multi-source-state-attestation"
VERSION = "0.1.0"
DOMAIN = b"OCW-MULTI-SOURCE-STATE-ATTESTATION-V1\\n"
COMPONENTS = (
    "checkpoint_certificate_hash",
    "registry_state_root",
    "ruleset_history_head",
    "validator_history_head",
    "census_state_hash",
    "governance_state_hash",
)


class MultiSourceVerificationError(ValueError):
    """Independent sources did not establish one consistent certified state."""


def _b64d(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise MultiSourceVerificationError("signature must be a non-empty base64url string")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, TypeError) as exc:
        raise MultiSourceVerificationError("invalid signature encoding") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise MultiSourceVerificationError("non-canonical signature encoding")
    return raw


def _manifest(attestation: Mapping[str, Any]) -> dict[str, Any]:
    required = {
        "protocol", "protocol_version", "validator_id", "epoch", "height",
        *COMPONENTS,
    }
    if not isinstance(attestation, Mapping) or set(attestation) != required | {"signature"}:
        raise MultiSourceVerificationError("malformed state attestation")
    if attestation["protocol"] != PROTOCOL or attestation["protocol_version"] != VERSION:
        raise MultiSourceVerificationError("unsupported state attestation protocol")
    for field in ("epoch", "height"):
        value = attestation[field]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise MultiSourceVerificationError("invalid attestation " + field)
    if not isinstance(attestation["validator_id"], str) or not attestation["validator_id"]:
        raise MultiSourceVerificationError("invalid validator identity")
    for field in COMPONENTS:
        value = attestation[field]
        if not isinstance(value, str) or len(value) != 64:
            raise MultiSourceVerificationError("invalid " + field)
        try:
            raw = bytes.fromhex(value)
        except ValueError as exc:
            raise MultiSourceVerificationError("invalid " + field) from exc
        if len(raw) != 32 or value != value.lower():
            raise MultiSourceVerificationError("invalid " + field)
    return {key: attestation[key] for key in required}


def create_state_attestation(private_key, validator_id: str, epoch: int,
                             height: int, commitments: Mapping[str, str]) -> dict[str, Any]:
    """Create an attestation; commitments are hashes produced by local verified stores."""
    if set(commitments) != set(COMPONENTS):
        raise MultiSourceVerificationError("all state commitments are required")
    statement = {
        "protocol": PROTOCOL, "protocol_version": VERSION,
        "validator_id": validator_id, "epoch": epoch, "height": height,
        **dict(commitments),
    }
    # Reuse the strict field and digest validation before signing.
    _manifest(statement | {"signature": "placeholder"})
    signature = private_key.sign(DOMAIN + rfc8785.dumps(statement))
    return statement | {"signature": base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")}


def state_commitment(value: Any) -> str:
    """Canonical SHA-256 commitment for a certificate or deterministic state object."""
    return hashlib.sha256(rfc8785.dumps(value)).hexdigest()


class MultiSourceStateVerifier:
    """Collect and verify a 2f+1 attestation quorum from distinct validators.

    peer_to_validator is an operator-configured mapping from pinned P2P peer IDs
    to validator IDs. A peer cannot claim another validator's identity. Fetchers
    are called independently; duplicate validator identities count only once.
    """

    def __init__(self, validator_set, peer_to_validator: Mapping[str, str],
                 fetch_attestation: Callable[[str], Any],
                 verify_checkpoint_certificate: Callable[[Mapping[str, Any]], Any],
                 verify_evidence: Callable[[Mapping[str, Any]], Any],
                 independence_assessor):
        self.validator_set = validator_set
        self.peer_to_validator = dict(peer_to_validator)
        self.fetch_attestation = fetch_attestation
        self.verify_checkpoint_certificate = verify_checkpoint_certificate
        if not callable(verify_evidence):
            raise MultiSourceVerificationError("independent local evidence verifier is mandatory")
        self.verify_evidence = verify_evidence
        if not callable(getattr(independence_assessor, "assess", None)):
            raise MultiSourceVerificationError("ValidatorIndependenceAssessor is mandatory")
        self.independence_assessor = independence_assessor
        if len(set(self.peer_to_validator.values())) != len(self.peer_to_validator):
            raise MultiSourceVerificationError("peer map contains duplicate validator identities")
        if any(v not in validator_set.validators for v in self.peer_to_validator.values()):
            raise MultiSourceVerificationError("peer map includes a non-member validator")
        if len(self.peer_to_validator) < validator_set.quorum_size:
            raise MultiSourceVerificationError("not enough distinct validator sources for quorum")

    async def _call(self, callback, *args, **kwargs):
        result = callback(*args, **kwargs)
        return await result if inspect.isawaitable(result) else result

    async def verify(self, *, expected_epoch: int, expected_height: int,
                     checkpoint_certificate: Mapping[str, Any],
                     evidence: Mapping[str, Any] | None = None) -> dict[str, Any]:
        if (isinstance(expected_epoch, bool) or not isinstance(expected_epoch, int)
                or expected_epoch < 0 or isinstance(expected_height, bool)
                or not isinstance(expected_height, int) or expected_height < 0):
            raise MultiSourceVerificationError("invalid expected checkpoint coordinates")
        if not await self._call(self.verify_checkpoint_certificate, checkpoint_certificate):
            raise MultiSourceVerificationError("checkpoint certificate verification failed")
        certificate_hash = state_commitment(checkpoint_certificate)
        responses = await __import__("asyncio").gather(
            *(self._call(self.fetch_attestation, peer) for peer in sorted(self.peer_to_validator)),
            return_exceptions=True,
        )
        groups: dict[bytes, list[str]] = defaultdict(list)
        accepted: dict[str, dict[str, Any]] = {}
        rejected: list[str] = []
        for peer, response in zip(sorted(self.peer_to_validator), responses):
            if isinstance(response, BaseException):
                rejected.append(peer)
                continue
            try:
                statement = _manifest(response)
                validator_id = self.peer_to_validator[peer]
                if statement["validator_id"] != validator_id:
                    raise MultiSourceVerificationError("peer/validator identity mismatch")
                if statement["epoch"] != expected_epoch or statement["height"] != expected_height:
                    raise MultiSourceVerificationError("source reports a different checkpoint")
                if statement["checkpoint_certificate_hash"] != certificate_hash:
                    raise MultiSourceVerificationError("source attests to another checkpoint certificate")
                signature = _b64d(response["signature"])
                if len(signature) != 64:
                    raise MultiSourceVerificationError("invalid signature length")
                self.validator_set.validators[validator_id].verify(
                    signature, DOMAIN + rfc8785.dumps(statement)
                )
                digest = hashlib.sha256(rfc8785.dumps({
                    key: statement[key] for key in ("epoch", "height", *COMPONENTS)
                })).digest()
                groups[digest].append(validator_id)
                accepted[validator_id] = statement
            except (KeyError, TypeError, InvalidSignature, ValueError):
                rejected.append(peer)
        winners = [(digest, signers) for digest, signers in groups.items()
                   if len(set(signers)) >= self.validator_set.quorum_size]
        if len(winners) != 1:
            raise MultiSourceVerificationError(
                "no unique 2f+1 matching state-attestation quorum; node must remain quarantined"
            )
        digest, signers = winners[0]
        result = await self._call(self.verify_evidence, evidence or {})
        if result is not True:
            raise MultiSourceVerificationError("local recovery evidence failed independent verification")
        try:
            independence = await self._call(
                self.independence_assessor.assess,
                epoch=expected_epoch, height=expected_height,
                validator_ids=sorted(set(signers)),
            )
        except Exception as exc:
            raise MultiSourceVerificationError("validator independence assessment failed: " + str(exc)) from exc
        if (not isinstance(independence, Mapping)
                or independence.get("status") != "independent"
                or independence.get("validator_ids") != sorted(set(signers))):
            raise MultiSourceVerificationError("validator independence assessment failed closed")
        representative = accepted[signers[0]]
        return {
            "status": "verified",
            "protocol": PROTOCOL,
            "epoch": expected_epoch,
            "height": expected_height,
            "state_commitment": digest.hex(),
            "validator_ids": sorted(set(signers)),
            "quorum": self.validator_set.quorum_size,
            "rejected_sources": sorted(rejected),
            "commitments": {field: representative[field] for field in COMPONENTS},
            "independence": dict(independence),
        }
