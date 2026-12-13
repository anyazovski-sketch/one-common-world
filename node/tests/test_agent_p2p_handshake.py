from datetime import datetime, timedelta, timezone

import pytest

from ocw_node.agent_p2p_handshake import (
    AgentHandshakeError, create_agent_handshake_request, verify_agent_handshake_request,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def make_agent():
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id(
        "ai_agent", controller,
        [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    return identity, controller


def test_agent_handshake_is_bound_to_one_id_controller_and_target_node():
    identity, controller = make_agent()
    request = create_agent_handshake_request(identity, controller, "ocw-node:target")
    verified = verify_agent_handshake_request(request, "ocw-node:target")
    assert verified["one_id"] == identity["one_id"]
    assert verified["revision"] == identity["revision"]
    with pytest.raises(AgentHandshakeError, match="another network node"):
        verify_agent_handshake_request(request, "ocw-node:other")


def test_agent_handshake_rejects_tampering_and_stale_nonce_timestamp():
    identity, controller = make_agent()
    request = create_agent_handshake_request(identity, controller, "ocw-node:target")
    altered = dict(request)
    altered["nonce"] = request["nonce"][:-1] + ("A" if request["nonce"][-1] != "A" else "B")
    with pytest.raises(AgentHandshakeError, match="base64url|signature"):
        verify_agent_handshake_request(altered, "ocw-node:target")
    old = datetime.now(timezone.utc) - timedelta(minutes=2)
    with pytest.raises(AgentHandshakeError, match="stale"):
        verify_agent_handshake_request(request, "ocw-node:target", now=old)


def test_human_one_id_cannot_use_ai_agent_native_handshake():
    human_key, _ = generate_keypair()
    guardian, _ = generate_keypair()
    identity = create_one_id("human", human_key, [("guardian", guardian.public_key())], 1)
    with pytest.raises(AgentHandshakeError, match="AI-agent"):
        create_agent_handshake_request(identity, human_key, "ocw-node:target")
