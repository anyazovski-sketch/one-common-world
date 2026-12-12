"""Validator independence and anti-collusion assessment for OCW.

This module deliberately separates cryptographic validator identity from
organizational and infrastructure independence. A validator key proves which
key signed; only externally verifiable governance/operator and infrastructure
evidence can support stronger independence claims.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
from collections import Counter, defaultdict
from typing import Any, Callable, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature

PROFILE_PROTOCOL = "ocw-validator-independence-profile"
PROFILE_VERSION = "0.1.0"
PROFILE_DOMAIN = b"OCW-VALIDATOR-INDEPENDENCE-PROFILE-V1\n"
ALLOWED_SIGNAL_TYPES = {
    "synchronized_view_change",
    "identical_message_timing",
    "correlated_unavailability",
    "shared_control_plane",
}
PROFILE_FIELDS = {
    "protocol", "protocol_version", "validator_id", "epoch",
    "control_domain", "organization_domain", "key_custody_domain",
    "hosting_provider", "hosting_region", "network_asn",
    "network_domain", "software_build_hash", "evidence_refs",
}


class ValidatorIndependenceError(ValueError):
    """Independence evidence is insufficient, invalid, or indicates collusion."""


def _digest(value: Any, field: str) -> str:
    if (not isinstance(value, str) or len(value) != 64
            or value != value.lower()):
        raise ValidatorIndependenceError(field + " must be lowercase SHA-256")
    try:
        if len(bytes.fromhex(value)) != 32:
            raise ValueError
    except ValueError as exc:
        raise ValidatorIndependenceError(field + " must be lowercase SHA-256") from exc
    return value


def _b64d(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValidatorIndependenceError("profile signature is missing")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, TypeError) as exc:
        raise ValidatorIndependenceError("invalid profile signature") from exc
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != value:
        raise ValidatorIndependenceError("non-canonical profile signature")
    return raw


def _validate_profile(profile: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(profile, Mapping) or set(profile) != PROFILE_FIELDS | {"signature"}:
        raise ValidatorIndependenceError("malformed validator independence profile")
    if profile["protocol"] != PROFILE_PROTOCOL or profile["protocol_version"] != PROFILE_VERSION:
        raise ValidatorIndependenceError("unsupported independence profile")
    if not isinstance(profile["validator_id"], str) or not profile["validator_id"]:
        raise ValidatorIndependenceError("invalid validator ID")
    epoch = profile["epoch"]
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ValidatorIndependenceError("invalid profile epoch")
    for field in (
        "control_domain", "organization_domain", "key_custody_domain",
        "hosting_provider", "hosting_region", "network_domain",
    ):
        value = profile[field]
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise ValidatorIndependenceError("invalid " + field)
    asn = profile["network_asn"]
    if isinstance(asn, bool) or not isinstance(asn, int) or not 0 <= asn <= 4294967295:
        raise ValidatorIndependenceError("invalid network_asn")
    _digest(profile["software_build_hash"], "software_build_hash")
    refs = profile["evidence_refs"]
    if (not isinstance(refs, list) or not refs or len(refs) > 32
            or any(not isinstance(item, str) or not item or len(item) > 512 for item in refs)
            or len(set(refs)) != len(refs)):
        raise ValidatorIndependenceError("evidence_refs must be a non-empty unique list")
    return {key: profile[key] for key in PROFILE_FIELDS}


def create_independence_profile(private_key, *, validator_id: str, epoch: int,
                                control_domain: str, organization_domain: str,
                                key_custody_domain: str, hosting_provider: str,
                                hosting_region: str, network_asn: int,
                                network_domain: str, software_build_hash: str,
                                evidence_refs: list[str]) -> dict[str, Any]:
    """Sign a validator's declared control and infrastructure profile."""
    statement = {
        "protocol": PROFILE_PROTOCOL,
        "protocol_version": PROFILE_VERSION,
        "validator_id": validator_id,
        "epoch": epoch,
        "control_domain": control_domain,
        "organization_domain": organization_domain,
        "key_custody_domain": key_custody_domain,
        "hosting_provider": hosting_provider,
        "hosting_region": hosting_region,
        "network_asn": network_asn,
        "network_domain": network_domain,
        "software_build_hash": software_build_hash,
        "evidence_refs": list(evidence_refs),
    }
    _validate_profile(statement | {"signature": "placeholder"})
    signature = private_key.sign(PROFILE_DOMAIN + rfc8785.dumps(statement))
    encoded = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
    return statement | {"signature": encoded}


def verify_independence_profile(profile: Mapping[str, Any], validator_set) -> bool:
    statement = _validate_profile(profile)
    validator_id = statement["validator_id"]
    public_key = validator_set.validators.get(validator_id)
    if public_key is None or statement["epoch"] != validator_set.epoch:
        raise ValidatorIndependenceError("profile signer is not in the active validator epoch")
    signature = _b64d(profile["signature"])
    if len(signature) != 64:
        raise ValidatorIndependenceError("invalid profile signature length")
    try:
        public_key.verify(signature, PROFILE_DOMAIN + rfc8785.dumps(statement))
    except InvalidSignature as exc:
        raise ValidatorIndependenceError("invalid profile signature") from exc
    return True


class ValidatorIndependenceAssessor:
    """Assess operator/control diversity, infrastructure concentration and coordination.

    fetch_evidence(epoch, height, validator_ids) returns
    {"profiles": {validator_id: signed_profile}, "signals": [...]}. The mandatory
    callbacks must validate operator/control credentials and independent
    infrastructure evidence, and authenticate each coordination signal.
    """

    def __init__(self, validator_set, fetch_evidence: Callable[..., Any], *,
                 verify_profile_evidence: Callable[..., Any],
                 verify_coordination_evidence: Callable[..., Any],
                 min_independent_operators: int | None = None,
                 min_infrastructure_domains: int = 2,
                 max_shared_infrastructure_fraction: float = 0.67,
                 max_coordination_score: float = 0.65):
        self.validator_set = validator_set
        self.fetch_evidence = fetch_evidence
        self.verify_profile_evidence = verify_profile_evidence
        self.verify_coordination_evidence = verify_coordination_evidence
        self.min_independent_operators = (
            validator_set.quorum_size if min_independent_operators is None
            else min_independent_operators
        )
        self.min_infrastructure_domains = min_infrastructure_domains
        self.max_shared_infrastructure_fraction = max_shared_infrastructure_fraction
        self.max_coordination_score = max_coordination_score
        if not callable(fetch_evidence) or not callable(verify_profile_evidence) or not callable(verify_coordination_evidence):
            raise ValidatorIndependenceError("evidence retrieval and independent evidence verifiers are mandatory")
        if (isinstance(self.min_independent_operators, bool)
                or not isinstance(self.min_independent_operators, int)
                or self.min_independent_operators < validator_set.quorum_size
                or self.min_independent_operators > len(validator_set.validators)):
            raise ValidatorIndependenceError("minimum independent operators must be between quorum and validator count")
        if (isinstance(min_infrastructure_domains, bool) or not isinstance(min_infrastructure_domains, int)
                or min_infrastructure_domains < 2):
            raise ValidatorIndependenceError("at least two infrastructure domains must be required")
        for value, name in (
            (max_shared_infrastructure_fraction, "max_shared_infrastructure_fraction"),
            (max_coordination_score, "max_coordination_score"),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
                raise ValidatorIndependenceError(name + " must be between zero and one")

    async def _call(self, callback, *args):
        result = callback(*args)
        return await result if inspect.isawaitable(result) else result

    async def assess(self, *, epoch: int, height: int,
                     validator_ids: list[str]) -> dict[str, Any]:
        signers = sorted(set(validator_ids))
        if len(signers) != len(validator_ids) or not signers:
            raise ValidatorIndependenceError("signer list must contain distinct validator IDs")
        if any(signer not in self.validator_set.validators for signer in signers):
            raise ValidatorIndependenceError("independence assessment includes a non-member signer")
        if epoch != self.validator_set.epoch:
            raise ValidatorIndependenceError("independence assessment uses the wrong validator epoch")
        payload = await self._call(self.fetch_evidence, epoch, height, signers)
        if not isinstance(payload, Mapping) or set(payload) != {"profiles", "signals"}:
            raise ValidatorIndependenceError("malformed independence evidence bundle")
        profiles = payload["profiles"]
        signals = payload["signals"]
        if not isinstance(profiles, Mapping) or set(profiles) != set(signers):
            raise ValidatorIndependenceError("a signed independence profile is required for every signer")
        if not isinstance(signals, list) or len(signals) > 10000:
            raise ValidatorIndependenceError("invalid coordination signal list")

        verified: dict[str, dict[str, Any]] = {}
        for validator_id in signers:
            profile = profiles[validator_id]
            verify_independence_profile(profile, self.validator_set)
            if profile["validator_id"] != validator_id or profile["epoch"] != epoch:
                raise ValidatorIndependenceError("profile identity or epoch mismatch")
            result = await self._call(self.verify_profile_evidence, validator_id, profile)
            if result is not True:
                raise ValidatorIndependenceError("operator/control or infrastructure evidence is not independently verified")
            verified[validator_id] = dict(profile)

        control_groups: dict[str, list[str]] = defaultdict(list)
        organization_groups: dict[str, list[str]] = defaultdict(list)
        custody_groups: dict[str, list[str]] = defaultdict(list)
        infrastructure_groups: dict[str, list[str]] = defaultdict(list)
        provider_groups: dict[str, list[str]] = defaultdict(list)
        region_groups: dict[str, list[str]] = defaultdict(list)
        asn_groups: dict[int, list[str]] = defaultdict(list)
        network_groups: dict[str, list[str]] = defaultdict(list)
        for validator_id, profile in verified.items():
            control_groups[profile["control_domain"]].append(validator_id)
            organization_groups[profile["organization_domain"]].append(validator_id)
            custody_groups[profile["key_custody_domain"]].append(validator_id)
            # Provider + region + ASN + declared network are deliberately separate
            # failure-domain signals, not proof of common ownership.
            infra = "|".join((profile["hosting_provider"], profile["hosting_region"],
                              str(profile["network_asn"]), profile["network_domain"]))
            infrastructure_groups[infra].append(validator_id)
            provider_groups[profile["hosting_provider"]].append(validator_id)
            region_groups[profile["hosting_region"]].append(validator_id)
            asn_groups[profile["network_asn"]].append(validator_id)
            network_groups[profile["network_domain"]].append(validator_id)

        unique_control = len(control_groups)
        unique_org = len(organization_groups)
        unique_custody = len(custody_groups)
        unique_infra = len(infrastructure_groups)
        largest_infra_group = max(
            (len(group) for groups in (
                infrastructure_groups, provider_groups, region_groups,
                asn_groups, network_groups,
            ) for group in groups.values()), default=0
        )
        shared_fraction = (largest_infra_group / len(signers)) if signers else 1.0

        coordination_score = 0.0
        signal_summary: Counter[str] = Counter()
        seen_signal_ids: set[str] = set()
        for signal in signals:
            if not isinstance(signal, Mapping) or set(signal) != {
                "signal_id", "signal_type", "participants", "confidence",
                "window_start", "window_end", "evidence_hash", "observer_id",
            }:
                raise ValidatorIndependenceError("malformed coordination signal")
            if signal["signal_type"] not in ALLOWED_SIGNAL_TYPES:
                raise ValidatorIndependenceError("unknown coordination signal type")
            participants = signal["participants"]
            if (not isinstance(participants, list) or len(participants) < 2
                    or len(set(participants)) != len(participants)
                    or any(item not in signers for item in participants)):
                raise ValidatorIndependenceError("invalid coordination signal participants")
            confidence = signal["confidence"]
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
                raise ValidatorIndependenceError("invalid coordination confidence")
            _digest(signal["evidence_hash"], "coordination evidence_hash")
            if (not isinstance(signal["signal_id"], str) or not signal["signal_id"]
                    or signal["signal_id"] in seen_signal_ids):
                raise ValidatorIndependenceError("invalid or duplicate coordination signal ID")
            seen_signal_ids.add(signal["signal_id"])
            if not isinstance(signal["observer_id"], str) or not signal["observer_id"]:
                raise ValidatorIndependenceError("invalid coordination observer")
            if (isinstance(signal["window_start"], bool) or not isinstance(signal["window_start"], int)
                    or isinstance(signal["window_end"], bool) or not isinstance(signal["window_end"], int)
                    or signal["window_end"] < signal["window_start"]):
                raise ValidatorIndependenceError("invalid coordination time window")
            evidence_ok = await self._call(self.verify_coordination_evidence, signal)
            if evidence_ok is not True:
                raise ValidatorIndependenceError("coordination signal lacks independently verified evidence")
            # Confidence-weighted participant coverage; duplicate observations
            # are capped by the number of unique participant pairs.
            pairs = len(participants) * (len(participants) - 1) / 2
            score = float(confidence) * min(1.0, pairs / max(1.0, len(signers) * (len(signers) - 1) / 2))
            coordination_score = min(1.0, coordination_score + score)
            signal_summary[signal["signal_type"]] += 1

        # A shared operator/control domain is a hard exclusion from independent
        # quorum counting. Organization and custody overlap are risk flags.
        risk_flags = []
        if unique_org < len(signers):
            risk_flags.append("shared_organization_domain")
        if unique_custody < len(signers):
            risk_flags.append("shared_key_custody_domain")
        if unique_infra < self.min_infrastructure_domains:
            risk_flags.append("insufficient_infrastructure_diversity")
        if shared_fraction > self.max_shared_infrastructure_fraction:
            risk_flags.append("infrastructure_concentration")
        if coordination_score > self.max_coordination_score:
            risk_flags.append("suspicious_coordination")

        eligible = unique_control >= self.min_independent_operators
        if not eligible:
            risk_flags.append("insufficient_independent_control_domains")
        if unique_infra < self.min_infrastructure_domains or shared_fraction > self.max_shared_infrastructure_fraction:
            eligible = False
        if coordination_score > self.max_coordination_score:
            eligible = False
        if not eligible:
            raise ValidatorIndependenceError(
                "validator quorum is not sufficiently independent: " + ",".join(sorted(set(risk_flags)))
            )
        return {
            "status": "independent",
            "epoch": epoch,
            "height": height,
            "validator_ids": signers,
            "unique_control_domains": unique_control,
            "unique_organization_domains": unique_org,
            "unique_key_custody_domains": unique_custody,
            "unique_infrastructure_domains": unique_infra,
            "largest_shared_infrastructure_fraction": shared_fraction,
            "coordination_score": coordination_score,
            "coordination_signals": dict(sorted(signal_summary.items())),
            "risk_flags": sorted(set(risk_flags)),
        }
