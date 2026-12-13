import json

import pytest
import rfc8785

from ocw_node.agent_verification_network import (
    AgentNetworkError,
    NETWORK_CREDENTIAL_DOMAIN,
    _b64e,
    HttpsJsonClient,
    NetworkVerificationNode,
    HttpsAgentVerificationTransport,
    make_revocation_request,
    verify_network_credential,
)
from ocw_node.ai_agent_client import AgentVerificationClient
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


class LocalPeer:
    """In-process peer adapter used to test the same independent verifier API."""
    def __init__(self, node):
        self.node = node

    def attest(self, identity, challenge, response):
        return self.node.attest(identity, challenge, response)

    def publish_credential(self, credential):
        return self.node.accept_credential(credential)

    def revoke(self, request):
        return self.node.revoke(
            request["identity"], request["statement"], request["signature"],
            propagate=False,
        )


class LocalAgentTransport:
    def __init__(self, node, identity):
        self.node = node
        self.identity = identity

    def request_challenge(self, binding):
        return self.node.issue_challenge(self.identity, binding)

    def submit_response(self, challenge, response):
        return self.node.submit_response(self.identity, challenge, response)


def make_cluster(tmp_path, peer_count=3):
    keypairs = [generate_keypair()[0] for _ in range(4)]
    trusted = {f"validator-{i}": key.public_key() for i, key in enumerate(keypairs)}
    nodes = [
        NetworkVerificationNode(
            f"validator-{i}", keypairs[i], str(tmp_path / f"validator-{i}.sqlite"),
            trusted, quorum=3,
        )
        for i in range(4)
    ]
    peers = {f"validator-{i}": LocalPeer(nodes[i]) for i in range(1, 1 + peer_count)}
    nodes[0].peers = peers
    return nodes, trusted


def run_agent(node, identity, controller, trusted):
    client = AgentVerificationClient(identity, controller, trusted["validator-0"])
    transport = LocalAgentTransport(node, identity)
    return client.run_network(transport, trusted, quorum=3, coordinator_id="validator-0")


def test_four_verifier_nodes_issue_three_of_four_quorum_credential(tmp_path):
    nodes, trusted = make_cluster(tmp_path)
    identity, controller = make_identity()

    credential = run_agent(nodes[0], identity, controller, trusted)

    assert credential["status"] == "verified_agent"
    assert credential["coordinator_id"] == "validator-0"
    assert len(credential["attestations"]) == 4
    assert verify_network_credential(credential, trusted, quorum=3)
    assert nodes[0].credential_status(identity["one_id"])["status"] == "active"
    assert nodes[1].credential_status(identity["one_id"])["status"] == "active"


def test_network_refuses_to_issue_credential_without_bft_quorum(tmp_path):
    nodes, trusted = make_cluster(tmp_path, peer_count=1)
    identity, controller = make_identity()
    client = AgentVerificationClient(identity, controller, trusted["validator-0"])

    with pytest.raises(AgentNetworkError, match="quorum not reached"):
        client.run_network(LocalAgentTransport(nodes[0], identity), trusted, quorum=3)


def test_signed_revocation_targets_one_credential_and_identity_can_renew(tmp_path):
    nodes, trusted = make_cluster(tmp_path)
    identity, controller = make_identity()
    first = run_agent(nodes[0], identity, controller, trusted)

    request = make_revocation_request(
        identity, controller, first["challenge_id"], reason_code="agent_requested"
    )
    result = nodes[0].revoke(
        request["identity"], request["statement"], request["signature"]
    )
    assert result["status"] == "revoked"
    assert set(result["propagated_to"]) == {"validator-1", "validator-2", "validator-3"}
    assert nodes[0].credential_status(identity["one_id"])["status"] == "revoked"
    assert nodes[1].credential_status(identity["one_id"])["status"] == "revoked"

    second = run_agent(nodes[0], identity, controller, trusted)
    assert second["credential_revision"] == 2
    assert second["challenge_id"] != first["challenge_id"]
    assert nodes[0].credential_status(identity["one_id"])["status"] == "active"


def test_revocation_requires_controller_signature_and_is_single_use(tmp_path):
    nodes, trusted = make_cluster(tmp_path)
    identity, controller = make_identity()
    credential = run_agent(nodes[0], identity, controller, trusted)
    request = make_revocation_request(identity, controller, credential["challenge_id"])
    with pytest.raises(AgentNetworkError, match="controller"):
        nodes[0].revoke(identity, request["statement"], "invalid-signature")
    nodes[0].revoke(identity, request["statement"], request["signature"], propagate=False)
    with pytest.raises(AgentNetworkError, match="already been used"):
        nodes[0].revoke(identity, request["statement"], request["signature"], propagate=False)


def test_network_credential_rejects_tampering_and_duplicate_attestations(tmp_path):
    nodes, trusted = make_cluster(tmp_path)
    identity, controller = make_identity()
    credential = run_agent(nodes[0], identity, controller, trusted)

    altered = dict(credential)
    altered["credential_revision"] = 99
    with pytest.raises(AgentNetworkError, match="signature"):
        verify_network_credential(altered, trusted, quorum=3)

    duplicate = dict(credential)
    duplicate["attestations"] = credential["attestations"][:2] + [credential["attestations"][0]]
    unsigned = {key: value for key, value in duplicate.items() if key != "coordinator_signature"}
    duplicate["coordinator_signature"] = _b64e(
        nodes[0].private_key.sign(NETWORK_CREDENTIAL_DOMAIN + rfc8785.dumps(unsigned))
    )
    with pytest.raises(AgentNetworkError, match="duplicate"):
        verify_network_credential(duplicate, trusted, quorum=3)


def test_verifier_set_requires_bft_quorum_and_https_client_rejects_plaintext(tmp_path):
    key, _ = generate_keypair()
    trusted = {"a": key.public_key(), "b": generate_keypair()[0].public_key(),
               "c": generate_keypair()[0].public_key(), "d": generate_keypair()[0].public_key()}
    with pytest.raises(AgentNetworkError, match="floor"):
        NetworkVerificationNode("a", key, str(tmp_path / "bad.sqlite"), trusted, quorum=2)
    with pytest.raises(AgentNetworkError, match="HTTPS"):
        HttpsJsonClient().request("http://127.0.0.1:9443", "GET", "/v1/credentials/one:test")


def test_verifier_node_rejects_private_key_not_matching_pinned_identity(tmp_path):
    nodes, trusted = make_cluster(tmp_path)
    impostor, _ = generate_keypair()
    with pytest.raises(AgentNetworkError, match="does not match"):
        NetworkVerificationNode(
            "validator-0", impostor, str(tmp_path / "impostor.sqlite"),
            trusted, quorum=3,
        )


def test_only_pinned_coordinator_can_issue_or_finalize(tmp_path):
    nodes, _ = make_cluster(tmp_path)
    with pytest.raises(AgentNetworkError, match="only the pinned coordinator"):
        nodes[1].issue_challenge({}, {})
    with pytest.raises(AgentNetworkError, match="only the pinned coordinator"):
        nodes[1].submit_response({}, {}, {})
