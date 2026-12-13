from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from ocw_node.ai_agent_verification import (
    AgentVerificationError,
    ChallengeRegistry,
    create_session_binding,
    expected_results_for_test,
    issue_agent_challenge,
    issue_verification_credential,
    sign_agent_response,
    verify_agent_response,
    verify_verification_credential,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def identity(participant_type="ai_agent"):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    document = create_one_id(
        participant_type,
        controller,
        [(f"g{i}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    return document, controller


def setup_challenge(tmp_path, now=None):
    document, controller = identity()
    session, _ = generate_keypair()
    verifier, _ = generate_keypair()
    challenge_id = "challenge-" + "a" * 24
    binding = create_session_binding(document, challenge_id, session, controller)
    registry = ChallengeRegistry(tmp_path / "challenge-registry.sqlite")
    challenge = issue_agent_challenge(
        document, binding, verifier, registry, now=now or datetime(2026, 12, 13, tzinfo=timezone.utc)
    )
    return document, session, verifier, registry, challenge


def test_dynamic_agent_challenge_and_signed_credential_roundtrip(tmp_path):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    document, session, verifier, registry, challenge = setup_challenge(tmp_path, now)
    response = sign_agent_response(challenge, expected_results_for_test(challenge), session)
    result = verify_agent_response(challenge, response, verifier.public_key(), registry, now=now)
    assert result["status"] == "verified_agent"
    assert result["one_id"] == document["one_id"]
    credential = issue_verification_credential(result, verifier)
    assert verify_verification_credential(
        credential, verifier.public_key(), expected_one_id=document["one_id"], now=now
    )


def test_human_one_id_cannot_enter_ai_agent_verification(tmp_path):
    document, controller = identity("human")
    session, _ = generate_keypair()
    with pytest.raises(AgentVerificationError, match="participant_type"):
        create_session_binding(document, "challenge-" + "b" * 24, session, controller)


def test_wrong_controller_cannot_bind_session_key():
    document, _ = identity()
    impostor, _ = generate_keypair()
    session, _ = generate_keypair()
    with pytest.raises(AgentVerificationError, match="does not control"):
        create_session_binding(document, "challenge-" + "c" * 24, session, impostor)


def test_tampered_challenge_is_rejected(tmp_path):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    _, session, verifier, registry, challenge = setup_challenge(tmp_path, now)
    altered = deepcopy(challenge)
    altered["tasks"]["transform"]["input"] = "tampered"
    response = sign_agent_response(altered, expected_results_for_test(challenge), session)
    with pytest.raises(AgentVerificationError, match="challenge signature"):
        verify_agent_response(altered, response, verifier.public_key(), registry, now=now)


def test_signed_but_incorrect_task_results_are_rejected(tmp_path):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    _, session, verifier, registry, challenge = setup_challenge(tmp_path, now)
    results = expected_results_for_test(challenge)
    results["recovered"] = False
    response = sign_agent_response(challenge, results, session)
    with pytest.raises(AgentVerificationError, match="task results"):
        verify_agent_response(challenge, response, verifier.public_key(), registry, now=now)


def test_challenge_is_single_use_and_replay_is_rejected(tmp_path):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    _, session, verifier, registry, challenge = setup_challenge(tmp_path, now)
    response = sign_agent_response(challenge, expected_results_for_test(challenge), session)
    verify_agent_response(challenge, response, verifier.public_key(), registry, now=now)
    with pytest.raises(AgentVerificationError, match="already been used"):
        verify_agent_response(challenge, response, verifier.public_key(), registry, now=now)


def test_expired_challenge_is_rejected(tmp_path):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    _, session, verifier, registry, challenge = setup_challenge(tmp_path, now)
    response = sign_agent_response(challenge, expected_results_for_test(challenge), session)
    with pytest.raises(AgentVerificationError, match="not currently valid"):
        verify_agent_response(
            challenge, response, verifier.public_key(), registry,
            now=now + timedelta(minutes=6),
        )


def test_credential_is_bound_to_one_id_and_expiry(tmp_path):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    document, session, verifier, registry, challenge = setup_challenge(tmp_path, now)
    response = sign_agent_response(challenge, expected_results_for_test(challenge), session)
    result = verify_agent_response(challenge, response, verifier.public_key(), registry, now=now)
    credential = issue_verification_credential(result, verifier)
    with pytest.raises(AgentVerificationError, match="another ONE ID"):
        verify_verification_credential(
            credential, verifier.public_key(), expected_one_id="one:different", now=now
        )
    with pytest.raises(AgentVerificationError, match="expired"):
        verify_verification_credential(
            credential, verifier.public_key(), expected_one_id=document["one_id"],
            now=now + timedelta(minutes=6),
        )


def test_invalid_ttl_and_duplicate_challenge_id_are_rejected(tmp_path):
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    document, controller = identity()
    session, _ = generate_keypair()
    verifier, _ = generate_keypair()
    challenge_id = "challenge-" + "d" * 24
    binding = create_session_binding(document, challenge_id, session, controller)
    registry = ChallengeRegistry(tmp_path / "challenge-registry.sqlite")
    with pytest.raises(AgentVerificationError, match="TTL"):
        issue_agent_challenge(document, binding, verifier, registry, now=now, ttl_seconds=1)
    issue_agent_challenge(document, binding, verifier, registry, now=now)
    with pytest.raises(AgentVerificationError, match="already exists"):
        issue_agent_challenge(document, binding, verifier, registry, now=now)
