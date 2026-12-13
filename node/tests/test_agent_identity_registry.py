from datetime import datetime, timedelta, timezone

import pytest
import rfc8785

from ocw_node.agent_identity_registry import (
    AgentAdmissionError, AgentIdentityAdmissionRegistry,
)
from ocw_node.agent_verification_network import (
    ATTESTATION_DOMAIN, NETWORK_CREDENTIAL_DOMAIN, REVOCATION_DOMAIN, _b64e,
)
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def make_setup(tmp_path):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id(
        "ai_agent", controller,
        [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    identities = SQLiteRegistry(tmp_path / "identities.sqlite")
    identities.register_genesis(identity)

    verifier_keys = [generate_keypair()[0] for _ in range(4)]
    trusted = {f"validator-{i}": key.public_key() for i, key in enumerate(verifier_keys)}
    now = datetime.now(timezone.utc)
    challenge_id = "challenge-test-00000000000000000001"
    response_digest = "a" * 64
    attestations = []
    for i in range(3):
        body = {
            "protocol": "ocw-agent-verifier-attestation",
            "version": "1",
            "verifier_id": f"validator-{i}",
            "one_id": identity["one_id"],
            "challenge_id": challenge_id,
            "response_digest": response_digest,
            "verified_at": stamp(now),
            "status": "verified_agent",
        }
        attestations.append({**body, "signature": _b64e(
            verifier_keys[i].sign(ATTESTATION_DOMAIN + rfc8785.dumps(body))
        )})
    credential_body = {
        "protocol": "ocw-agent-network-credential",
        "version": "1",
        "credential_type": "agent_protocol_verification",
        "one_id": identity["one_id"],
        "coordinator_id": "validator-0",
        "challenge_id": challenge_id,
        "response_digest": response_digest,
        "verifier_set": sorted(trusted),
        "quorum": 3,
        "attestations": attestations,
        "issued_at": stamp(now - timedelta(seconds=1)),
        "expires_at": stamp(now + timedelta(hours=24)),
        "status": "verified_agent",
        "credential_revision": 1,
    }
    credential = {**credential_body, "coordinator_signature": _b64e(
        verifier_keys[0].sign(NETWORK_CREDENTIAL_DOMAIN + rfc8785.dumps(credential_body))
    )}
    registry = AgentIdentityAdmissionRegistry(
        tmp_path / "admission.sqlite", identities, trusted, 3, "validator-0"
    )
    return identity, controller, credential, registry


def test_admission_is_not_granted_by_credential_until_bft_command_applies(tmp_path):
    identity, _controller, credential, registry = make_setup(tmp_path)
    assert registry.status(identity["one_id"])["status"] == "not_admitted"
    command = {
        "operation": "agent.identity.admit",
        "identity_document": identity,
        "credential": credential,
    }
    import hashlib
    digest = hashlib.sha256(rfc8785.dumps(command)).hexdigest()
    registry.validate_consensus_command(2, 17, command, digest)
    assert registry.apply_consensus_command(2, 17, command, digest) is True
    assert registry.require_admitted(identity["one_id"])["status"] == "active"
    assert registry.apply_consensus_command(2, 17, command, digest) is False


def test_admission_rejects_bad_credential_and_non_registered_identity(tmp_path):
    identity, _controller, credential, registry = make_setup(tmp_path)
    command = {"operation": "agent.identity.admit", "identity_document": identity,
               "credential": {**credential, "credential_revision": 99}}
    import hashlib
    digest = hashlib.sha256(rfc8785.dumps(command)).hexdigest()
    with pytest.raises(AgentAdmissionError, match="credential rejected"):
        registry.validate_consensus_command(0, 1, command, digest)

    other, _ = generate_keypair()
    unsigned = dict(identity)
    unsigned["one_id"] = "one:unregistered"
    command = {"operation": "agent.identity.admit", "identity_document": unsigned,
               "credential": credential}
    digest = hashlib.sha256(rfc8785.dumps(command)).hexdigest()
    with pytest.raises(AgentAdmissionError, match="valid signed ONE ID"):
        registry.validate_consensus_command(0, 2, command, digest)


def test_controller_revocation_requires_bft_commit_before_access_is_denied(tmp_path):
    identity, controller, credential, registry = make_setup(tmp_path)
    import hashlib
    admit = {"operation": "agent.identity.admit", "identity_document": identity,
             "credential": credential}
    digest = hashlib.sha256(rfc8785.dumps(admit)).hexdigest()
    registry.apply_consensus_command(1, 1, admit, digest)
    assert registry.require_admitted(identity["one_id"])["status"] == "active"

    statement = {
        "one_id": identity["one_id"],
        "credential_id": credential["challenge_id"],
        "reason_code": "agent_requested",
        "issued_at": stamp(datetime.now(timezone.utc)),
        "nonce": "revocation-nonce-0123456789",
    }
    signature = _b64e(controller.sign(REVOCATION_DOMAIN + rfc8785.dumps(statement)))
    revoke = {"operation": "agent.identity.revoke", "identity_document": identity,
              "statement": statement, "signature": signature}
    revoke_digest = hashlib.sha256(rfc8785.dumps(revoke)).hexdigest()
    registry.validate_consensus_command(1, 2, revoke, revoke_digest)
    assert registry.status(identity["one_id"])["status"] == "active"
    registry.apply_consensus_command(1, 2, revoke, revoke_digest)
    assert registry.status(identity["one_id"])["status"] == "revoked"
    with pytest.raises(AgentAdmissionError, match="revoked"):
        registry.require_admitted(identity["one_id"])

    replay = {"operation": "agent.identity.revoke", "identity_document": identity,
              "statement": statement, "signature": signature}
    replay_digest = hashlib.sha256(rfc8785.dumps(replay)).hexdigest()
    with pytest.raises(AgentAdmissionError, match="nonce has already been consumed"):
        registry.validate_consensus_command(1, 3, replay, replay_digest)
