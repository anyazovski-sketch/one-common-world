import json
import ipaddress
import threading
from datetime import datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
import rfc8785

from ocw_node.agent_verification_network import (
    AgentNetworkError,
    NETWORK_CREDENTIAL_DOMAIN,
    _b64e,
    HttpsJsonClient,
    HttpsVerifierPeer,
    AgentVerifierHttpServer,
    NetworkVerificationNode,
    HttpsAgentVerificationTransport,
    make_revocation_request,
    verify_network_credential,
    connect_agent_to_network,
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

    def attest(self, identity, challenge, response, session_binding):
        return self.node.attest(identity, challenge, response, session_binding)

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
        self.binding = None

    def request_challenge(self, binding):
        self.binding = dict(binding)
        return self.node.issue_challenge(self.identity, binding)

    def submit_response(self, challenge, response):
        return self.node.submit_response(self.identity, challenge, response, self.binding)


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
        nodes[1].submit_response({}, {}, {}, {})


def test_real_tls_http_exchange_through_four_verifier_nodes(tmp_path):
    cert_key = Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.utcnow()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(cert_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(cert_key, algorithm=None)
    )
    cert_path = tmp_path / "test-ca.pem"
    key_path = tmp_path / "test-server-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(cert_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))

    keypairs = [generate_keypair()[0] for _ in range(4)]
    trusted = {f"validator-{i}": key.public_key() for i, key in enumerate(keypairs)}
    nodes = [
        NetworkVerificationNode(
            f"validator-{i}", keypairs[i], str(tmp_path / f"tls-validator-{i}.sqlite"),
            trusted, quorum=3, coordinator_id="validator-0",
        )
        for i in range(4)
    ]
    servers = [AgentVerifierHttpServer(node, "127.0.0.1", 0) for node in nodes]
    threads = []
    try:
        for server in servers:
            thread = threading.Thread(
                target=server.serve_forever, args=(str(cert_path), str(key_path)), daemon=True
            )
            thread.start()
            threads.append(thread)
        peer_client = HttpsJsonClient(str(cert_path))
        nodes[0].peers = {
            f"validator-{i}": HttpsVerifierPeer(
                f"validator-{i}",
                f"https://localhost:{servers[i].server.server_address[1]}",
                peer_client,
            )
            for i in range(1, 4)
        }
        identity, controller = make_identity()
        credential = connect_agent_to_network(
            identity, controller, trusted, 3, "validator-0",
            f"https://localhost:{servers[0].server.server_address[1]}",
            ca_file=str(cert_path),
        )
        assert credential["status"] == "verified_agent"
        assert len(credential["attestations"]) == 4
        assert nodes[2].credential_status(identity["one_id"])["status"] == "active"
        agent_transport = HttpsAgentVerificationTransport(
            f"https://localhost:{servers[0].server.server_address[1]}",
            identity, ca_file=str(cert_path),
        )
        signed_revocation = make_revocation_request(
            identity, controller, credential["challenge_id"]
        )
        revoked = agent_transport.revoke_credential(signed_revocation)
        assert revoked["status"] == "revoked"
        assert set(revoked["propagated_to"]) == {"validator-1", "validator-2", "validator-3"}
        assert all(node.credential_status(identity["one_id"])["status"] == "revoked" for node in nodes)
    finally:
        for server in servers:
            server.close()
        for thread in threads:
            thread.join(timeout=2)


def test_verifier_peers_reject_credential_revision_rollback(tmp_path):
    nodes, trusted = make_cluster(tmp_path)
    identity, controller = make_identity()
    first = run_agent(nodes[0], identity, controller, trusted)
    second = run_agent(nodes[0], identity, controller, trusted)
    assert second["credential_revision"] == first["credential_revision"] + 1
    with pytest.raises(AgentNetworkError, match="stale credential revision"):
        nodes[1].accept_credential(first)


def test_each_verifier_rejects_unbound_or_tampered_agent_session_key(tmp_path):
    nodes, trusted = make_cluster(tmp_path)
    identity, controller = make_identity()
    client = AgentVerificationClient(identity, controller, trusted["validator-0"])
    binding = client.request_envelope()
    challenge = nodes[0].issue_challenge(identity, binding)
    altered = dict(binding)
    altered["controller_signature"] = "A" * 86
    with pytest.raises(AgentNetworkError, match="controller session-binding"):
        nodes[1].attest(identity, challenge, {}, altered)
