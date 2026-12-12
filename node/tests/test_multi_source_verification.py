import asyncio
import base64
import hashlib

import pytest

from ocw_node.crypto import generate_keypair
from ocw_node.consensus import ValidatorSet
from ocw_node.multi_source_verification import (
    COMPONENTS, MultiSourceStateVerifier, MultiSourceVerificationError,
    create_state_attestation, state_commitment,
)
from ocw_node.validator_independence import (
    ValidatorIndependenceAssessor, ValidatorIndependenceError,
    create_independence_profile,
)


def setup_sources():
    pairs = [generate_keypair() for _ in range(4)]
    members = ValidatorSet(0, {f"v{i}": pair[0].public_key() for i, pair in enumerate(pairs)}, 1)
    peers = {f"peer{i}": f"v{i}" for i in range(4)}
    commitments = {name: hashlib.sha256(name.encode()).hexdigest() for name in COMPONENTS}
    certificate = {"certificate": "trusted"}
    cert_hash = state_commitment(certificate)
    async def fetch(peer):
        i = int(peer[-1])
        return create_state_attestation(pairs[i][0], f"v{i}", 0, 10,
            {**commitments, "checkpoint_certificate_hash": cert_hash})
    profiles = {
        f"v{i}": create_independence_profile(
            pairs[i][0], validator_id=f"v{i}", epoch=0,
            control_domain=f"controller-{i}", organization_domain=f"org-{i}",
            key_custody_domain=f"custody-{i}", hosting_provider=f"provider-{i}",
            hosting_region=f"region-{i}", network_asn=64500 + i,
            network_domain=f"net-{i}", software_build_hash=hashlib.sha256(f"build-{i}".encode()).hexdigest(),
            evidence_refs=[f"credential://operator/{i}", f"infra://host/{i}"],
        ) for i in range(4)
    }
    async def fetch_independence(epoch, height, validator_ids):
        return {"profiles": {key: profiles[key] for key in validator_ids}, "signals": []}
    assessor = ValidatorIndependenceAssessor(
        members, fetch_independence,
        verify_profile_evidence=lambda validator_id, profile: True,
        verify_coordination_evidence=lambda signal: True,
    )
    verifier = MultiSourceStateVerifier(
        members, peers, fetch, lambda cert: cert == certificate,
        lambda evidence: True, assessor,
    )
    return pairs, members, peers, commitments, certificate, verifier, profiles


def test_multi_source_requires_distinct_validator_quorum():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    report = asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                         checkpoint_certificate=cert))
    assert report["status"] == "verified"
    assert len(report["validator_ids"]) >= members.quorum_size


def test_one_malicious_source_cannot_override_quorum_state():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    original = verifier.fetch_attestation
    async def fetch(peer):
        item = await original(peer)
        if peer == "peer3":
            item = dict(item)
            item["registry_state_root"] = "f" * 64
            statement = {k: item[k] for k in item if k != "signature"}
            item["signature"] = base64.urlsafe_b64encode(
                pairs[3][0].sign(b"OCW-MULTI-SOURCE-STATE-ATTESTATION-V1\\n" +
                                 __import__("rfc8785").dumps(statement))
            ).rstrip(b"=").decode()
        return item
    verifier.fetch_attestation = fetch
    report = asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                         checkpoint_certificate=cert))
    assert len(report["validator_ids"]) == 3
    assert report["commitments"]["registry_state_root"] == commitments["registry_state_root"]


def test_conflicting_sources_without_quorum_fail_closed():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    original = verifier.fetch_attestation
    async def fetch(peer):
        item = await original(peer)
        if peer in {"peer2", "peer3"}:
            item = dict(item)
            item["governance_state_hash"] = "e" * 64
            statement = {k: item[k] for k in item if k != "signature"}
            item["signature"] = base64.urlsafe_b64encode(
                pairs[int(peer[-1])][0].sign(b"OCW-MULTI-SOURCE-STATE-ATTESTATION-V1\\n" +
                                             __import__("rfc8785").dumps(statement))
            ).rstrip(b"=").decode()
        return item
    verifier.fetch_attestation = fetch
    with pytest.raises(MultiSourceVerificationError, match="no unique"):
        asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                    checkpoint_certificate=cert))


def test_peer_cannot_impersonate_another_validator():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    original = verifier.fetch_attestation
    async def fetch(peer):
        item = await original(peer)
        if peer == "peer0":
            item = dict(item)
            item["validator_id"] = "v1"
        return item
    verifier.fetch_attestation = fetch
    report = asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                         checkpoint_certificate=cert))
    assert "peer0" in report["rejected_sources"]
    assert len(report["validator_ids"]) == 3


def test_duplicate_validator_sources_rejected():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    with pytest.raises(MultiSourceVerificationError, match="duplicate"):
        MultiSourceStateVerifier(members, {"peer0": "v0", "peer1": "v0"},
                                 verifier.fetch_attestation, lambda cert: True, lambda evidence: True,
                                 verifier.independence_assessor)



def test_local_evidence_verifier_is_mandatory():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    with pytest.raises(MultiSourceVerificationError, match="local evidence verifier is mandatory"):
        MultiSourceStateVerifier(members, peers, verifier.fetch_attestation,
                                 verifier.verify_checkpoint_certificate, None, verifier.independence_assessor)


def test_local_evidence_mismatch_fails_closed():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    verifier.verify_evidence = lambda evidence: False
    with pytest.raises(MultiSourceVerificationError, match="local recovery evidence"):
        asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                     checkpoint_certificate=cert))



def test_common_controller_domain_cannot_be_counted_as_independent_quorum():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    profiles["v1"] = create_independence_profile(
        pairs[1][0], validator_id="v1", epoch=0,
        control_domain="controller-0", organization_domain="org-1",
        key_custody_domain="custody-1", hosting_provider="provider-1",
        hosting_region="region-1", network_asn=64501, network_domain="net-1",
        software_build_hash=hashlib.sha256(b"build-1").hexdigest(),
        evidence_refs=["credential://operator/1", "infra://host/1"],
    )
    profiles["v2"] = create_independence_profile(
        pairs[2][0], validator_id="v2", epoch=0,
        control_domain="controller-0", organization_domain="org-2",
        key_custody_domain="custody-2", hosting_provider="provider-2",
        hosting_region="region-2", network_asn=64502, network_domain="net-2",
        software_build_hash=hashlib.sha256(b"build-2").hexdigest(),
        evidence_refs=["credential://operator/2", "infra://host/2"],
    )
    with pytest.raises(MultiSourceVerificationError, match="ValidatorIndependenceAssessor|independent"):
        asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                    checkpoint_certificate=cert))


def test_suspicious_coordination_evidence_fails_closed():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    signal = {
        "signal_id": "signal-1",
        "signal_type": "synchronized_view_change",
        "participants": ["v0", "v1", "v2", "v3"],
        "confidence": 0.95,
        "window_start": 100,
        "window_end": 110,
        "evidence_hash": hashlib.sha256(b"observer-evidence").hexdigest(),
        "observer_id": "observer-independent-1",
    }
    async def fetch_independence(epoch, height, validator_ids):
        return {"profiles": {key: profiles[key] for key in validator_ids},
                "signals": [signal]}
    verifier.independence_assessor.fetch_evidence = fetch_independence
    with pytest.raises(MultiSourceVerificationError, match="independence assessment"):
        asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                    checkpoint_certificate=cert))


def test_unverified_operator_evidence_is_rejected():
    pairs, members, peers, commitments, cert, verifier, profiles = setup_sources()
    verifier.independence_assessor.verify_profile_evidence = lambda validator_id, profile: False
    with pytest.raises(MultiSourceVerificationError, match="independence assessment"):
        asyncio.run(verifier.verify(expected_epoch=0, expected_height=10,
                                    checkpoint_certificate=cert))
