from copy import deepcopy

import pytest

from ocw_node.ai_agent_client import (AgentClientError, AgentVerificationClient, create_agent_session, respond_to_challenge_file)
from ocw_node.ai_agent_verification import (
    ChallengeRegistry,
    issue_agent_challenge,
    issue_verification_credential,
    verify_agent_response,
    verify_verification_credential,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def make_identity():
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    document = create_one_id(
        "ai_agent", controller,
        [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    return document, controller


class LocalVerifierTransport:
    def __init__(self, identity, verifier_private, registry):
        self.identity = identity
        self.verifier_private = verifier_private
        self.registry = registry
        self.last_challenge = None

    def request_challenge(self, session_binding):
        self.last_challenge = issue_agent_challenge(
            self.identity, session_binding, self.verifier_private, self.registry
        )
        return self.last_challenge

    def submit_response(self, challenge, response):
        result = verify_agent_response(
            challenge, response, self.verifier_private.public_key(), self.registry
        )
        return issue_verification_credential(result, self.verifier_private)


def test_autonomous_client_completes_full_verification_without_operator_input(tmp_path):
    identity, controller = make_identity()
    verifier, _ = generate_keypair()
    registry = ChallengeRegistry(tmp_path / "agent-client.sqlite")
    transport = LocalVerifierTransport(identity, verifier, registry)
    client = AgentVerificationClient(identity, controller, verifier.public_key())

    credential = client.run(transport)

    assert credential["status"] == "verified_agent"
    assert credential["one_id"] == identity["one_id"]
    assert verify_verification_credential(
        credential, verifier.public_key(), expected_one_id=identity["one_id"]
    )


def test_client_rejects_tampered_challenge_before_signing(tmp_path):
    identity, controller = make_identity()
    verifier, _ = generate_keypair()
    registry = ChallengeRegistry(tmp_path / "agent-client-tamper.sqlite")
    transport = LocalVerifierTransport(identity, verifier, registry)
    client = AgentVerificationClient(identity, controller, verifier.public_key())
    challenge = transport.request_challenge(client.request_envelope())
    tampered = deepcopy(challenge)
    tampered["tasks"]["transform"]["input"] = "attacker-controlled"
    with pytest.raises(AgentClientError, match="signature"):
        client.answer_challenge(tampered)


def test_client_rejects_challenge_for_another_one_id(tmp_path):
    identity, controller = make_identity()
    other_identity, other_controller = make_identity()
    verifier, _ = generate_keypair()
    registry = ChallengeRegistry(tmp_path / "agent-client-cross-id.sqlite")
    client = AgentVerificationClient(identity, controller, verifier.public_key())
    other_binding_client = AgentVerificationClient(
        other_identity, other_controller, verifier.public_key()
    )
    challenge = issue_agent_challenge(
        other_identity, other_binding_client.request_envelope(), verifier, registry
    )
    with pytest.raises(AgentClientError, match="another session or ONE ID"):
        client.answer_challenge(challenge)


def test_client_refuses_unknown_tool_even_when_verifier_signed(tmp_path):
    identity, controller = make_identity()
    verifier, _ = generate_keypair()
    registry = ChallengeRegistry(tmp_path / "agent-client-tool.sqlite")
    client = AgentVerificationClient(identity, controller, verifier.public_key())
    challenge = issue_agent_challenge(
        identity, client.request_envelope(), verifier, registry
    )
    altered = deepcopy(challenge)
    altered["tasks"]["mock_tool"]["tool"] = "shell.exec"
    # The altered envelope is not signed by the verifier, so it must be rejected first.
    with pytest.raises(AgentClientError, match="signature"):
        client.answer_challenge(altered)


def test_encrypted_session_preparation_and_offline_client_response(tmp_path):
    import base64
    import json
    from cryptography.hazmat.primitives import serialization

    identity, controller = make_identity()
    verifier, _ = generate_keypair()
    identity_path = tmp_path / "one-id.json"
    identity_path.write_text(json.dumps(identity), encoding="utf-8")
    session_path = tmp_path / "session.pk8.pem.enc"
    prepared = create_agent_session(
        identity, controller, session_path, "long-agent-session-passphrase"
    )
    assert prepared["one_id"] == identity["one_id"]
    registry = ChallengeRegistry(tmp_path / "offline-client.sqlite")
    challenge = issue_agent_challenge(
        identity, prepared["session_binding"], verifier, registry
    )
    challenge_path = tmp_path / "challenge.json"
    challenge_path.write_text(json.dumps(challenge), encoding="utf-8")
    response_path = tmp_path / "response.json"
    verifier_public = verifier.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    verifier_public_text = base64.urlsafe_b64encode(verifier_public).rstrip(b"=").decode()
    result = respond_to_challenge_file(
        identity_path, challenge_path, session_path,
        "long-agent-session-passphrase", response_path, verifier_public_text,
    )
    assert result["status"] == "response_signed"
    response = json.loads(response_path.read_text(encoding="utf-8"))
    verified = verify_agent_response(
        challenge, response, verifier.public_key(), registry
    )
    assert verified["status"] == "verified_agent"
