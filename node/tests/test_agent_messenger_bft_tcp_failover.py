import asyncio
import hashlib
from collections import deque
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import rfc8785
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ocw_node.agent_identity_registry import AgentIdentityAdmissionRegistry
from ocw_node.agent_messenger_runtime import AgentRatchetVault
from ocw_node.agent_reliable_delivery import AgentReliableMessageStore
from ocw_node.agent_session_failover import AgentNodeEndpoint, AgentSessionFailoverClient
from ocw_node.agent_verification_network import ATTESTATION_DOMAIN, NETWORK_CREDENTIAL_DOMAIN, _b64e
from ocw_node.agent_x3dh import (
    create_prekey_bundle, initiate_prekey_handshake, respond_prekey_handshake,
    initialize_double_ratchet,
)
from ocw_node.bft import BFTStateMachine
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PError, P2PNode, node_id_for_key


def _participant(kind):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id(
        kind, controller,
        [(f"{kind}-guardian-{i}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    return identity, controller, X25519PrivateKey.generate()


def _stamp(value):
    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds").replace("+00:00", "Z")


def _verified_agent_credential(identity, verifier_keys):
    trusted = {f"validator-{i}": key.public_key()
               for i, key in enumerate(verifier_keys)}
    now = datetime.now(timezone.utc)
    challenge_id = "challenge-bft-chat-failover-00000001"
    response_digest = "b" * 64
    attestations = []
    for i in range(3):
        body = {
            "protocol": "ocw-agent-verifier-attestation",
            "version": "1",
            "verifier_id": f"validator-{i}",
            "one_id": identity["one_id"],
            "challenge_id": challenge_id,
            "response_digest": response_digest,
            "verified_at": _stamp(now),
            "status": "verified_agent",
        }
        attestations.append({
            **body,
            "signature": _b64e(
                verifier_keys[i].sign(ATTESTATION_DOMAIN + rfc8785.dumps(body))
            ),
        })
    body = {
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
        "issued_at": _stamp(now - timedelta(seconds=1)),
        "expires_at": _stamp(now + timedelta(hours=24)),
        "status": "verified_agent",
        "credential_revision": 1,
    }
    return trusted, {
        **body,
        "coordinator_signature": _b64e(
            verifier_keys[0].sign(NETWORK_CREDENTIAL_DOMAIN + rfc8785.dumps(body))
        ),
    }


def _commit_to_all(engines, leader, height, command):
    outbound = engines[leader].propose(height, command)
    queue = deque((leader, message) for message in outbound)
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, response) for response in engine.receive(message))
        steps += 1
        assert steps < 1000, "BFT message exchange did not converge"
    digest = hashlib.sha256(rfc8785.dumps(command)).hexdigest()
    for engine in engines.values():
        assert engine._state(height)["committed_hash"] == digest


def test_bft_admitted_alice_chat_survives_tcp_failover_and_fails_closed_without_quorum(tmp_path):
    async def scenario():
        alice, alice_controller, alice_ik = _participant("ai_agent")
        bob, bob_controller, bob_ik = _participant("human")
        bob_spk, bob_opk = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        bundle = create_prekey_bundle(
            bob, bob_controller, bob_ik, bob_spk, {"bob-opk-1": bob_opk})
        transcript, alice_root, _ = initiate_prekey_handshake(
            alice, alice_controller, alice_ik, bob, bundle,
            "bft-alice-bob-session", "bob-opk-1")
        bob_root = respond_prekey_handshake(
            transcript, bob, bob_spk, bob_ik, {"bob-opk-1": bob_opk}, alice, bundle)
        assert alice_root == bob_root

        alice_ratchet = initialize_double_ratchet(
            alice_root, "bft-alice-bob-session", alice["one_id"], bob["one_id"],
            "initiator", alice_controller, bob_controller.public_key())
        bob_ratchet = initialize_double_ratchet(
            bob_root, "bft-alice-bob-session", bob["one_id"], alice["one_id"],
            "responder", bob_controller, alice_controller.public_key())
        alice_vault = AgentRatchetVault(tmp_path / "alice-ratchet.sqlite3")
        bob_vault = AgentRatchetVault(tmp_path / "bob-ratchet.sqlite3")
        alice_passphrase = "alice local vault test passphrase"
        bob_passphrase = "bob local vault test passphrase"
        first_sent = alice_vault.send_and_persist(
            alice_ratchet, alice_passphrase, b"Hello Bob: BFT admission and failover.")
        envelope = first_sent["envelope"]

        validator_keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(
            31, {name: key.public_key() for name, key in validator_keys.items()}, 1)
        verifier_keys = [generate_keypair()[0] for _ in range(4)]
        trusted_verifiers, credential = _verified_agent_credential(alice, verifier_keys)
        node_ids = {
            name: node_id_for_key(key.public_key())
            for name, key in validator_keys.items()
        }
        nodes, engines, registries, admissions = {}, {}, {}, {}
        for name, key in validator_keys.items():
            registry = SQLiteRegistry(tmp_path / f"{name}-identity.sqlite")
            admission = AgentIdentityAdmissionRegistry(
                tmp_path / f"{name}-admission.sqlite", registry,
                trusted_verifiers, 3, "validator-0")
            engine = BFTStateMachine(
                name, key, members, tmp_path / f"{name}-consensus.sqlite")
            trusted_peers = {
                node_ids[other]: other_key.public_key()
                for other, other_key in validator_keys.items() if other != name
            }
            node = P2PNode(
                key, trusted_peers, registry, tmp_path / f"{name}-p2p.sqlite",
                consensus_engine=engine, agent_admission_registry=admission)
            nodes[name], engines[name] = node, engine
            registries[name], admissions[name] = registry, admission

        failover = None
        try:
            # Finalize both participants' identities and Alice's agent admission
            # through the BFT engines; every node applies the same commands.
            _commit_to_all(engines, "v0", 1, {
                "operation": "identity.genesis", "document": alice})
            _commit_to_all(engines, "v0", 2, {
                "operation": "identity.genesis", "document": bob})
            assert all(a.status(alice["one_id"])["status"] == "not_admitted"
                       for a in admissions.values())
            _commit_to_all(engines, "v0", 3, {
                "operation": "agent.identity.admit",
                "identity_document": alice, "credential": credential})
            for name in nodes:
                assert registries[name].get_current(alice["one_id"]) == alice
                assert registries[name].get_current(bob["one_id"]) == bob
                assert admissions[name].require_admitted(alice["one_id"])["status"] == "active"
                assert nodes[name].certificate_store.latest_finalized_certificate()["height"] == 3

            addresses = {}
            for name, node in nodes.items():
                addresses[name] = await node.start("127.0.0.1", 0)
            for name, node in nodes.items():
                node.consensus_peers = {
                    peer: addresses[peer] for peer in validator_keys if peer != name
                }

            stream = "direct:bft-alice-bob-session"
            client_store = AgentReliableMessageStore(tmp_path / "alice-delivery.sqlite3")
            failover = AgentSessionFailoverClient(
                alice, alice_controller,
                [
                    AgentNodeEndpoint(node_ids["v0"], *addresses["v0"], validator_keys["v0"].public_key()),
                    AgentNodeEndpoint(node_ids["v1"], *addresses["v1"], validator_keys["v1"].public_key()),
                ],
                message_store=client_store,
                message_streams=[stream],
                message_min_replicas=2,
            )

            # The normal production handshake must pass the finalized admission
            # registry and a fresh TCP-observed BFT quorum; no method is stubbed.
            first_session = await failover.connect()
            assert first_session.node_id == node_ids["v0"]
            assert first_session.admission["one_id"] == alice["one_id"]

            queued = client_store.enqueue(
                alice["one_id"], stream, first_sent["message_id"], envelope)
            message = client_store.pending(alice["one_id"], stream)
            assert len(message) == 1
            initial = await nodes["v0"].replicate_agent_batch_to_quorum(
                alice["one_id"], message, min_replicas=2)
            assert initial["durable"] is True
            assert initial["replica_acks"] == 3

            # Kill active TCP session and node A. The failover handshake at B
            # independently checks its finalized certificate and the remaining
            # three-validator quorum before automatic queue recovery starts.
            first_session.writer.close()
            await first_session.writer.wait_closed()
            await nodes["v0"].close()
            second_session = await failover.ping_or_recover()
            assert second_session.node_id == node_ids["v1"]
            assert failover.last_message_recovery["delivered"] == 1
            assert failover.last_message_recovery["streams"][stream]["imported"] == 1
            assert failover.last_message_recovery["streams"][stream]["promoted"] == 0
            assert client_store.pending(alice["one_id"], stream) == []
            recovered = client_store.inbox(alice["one_id"], stream)
            assert len(recovered) == 1 and recovered[0]["payload"] == envelope

            # Bob processes the recovered ciphertext exactly once.
            plaintexts, effect_calls = [], []
            def process(db, context):
                effect_calls.append(context["sequence"])
                plaintext = bob_vault.receive_and_persist(
                    bob_ratchet, bob_passphrase, context["payload"])
                plaintexts.append(plaintext)
                return {"decrypted": True}
            first = client_store.process_message_once(
                alice["one_id"], stream, queued["sequence"], process)
            duplicate = client_store.process_message_once(
                alice["one_id"], stream, queued["sequence"], process)
            assert first["duplicate"] is False and duplicate["duplicate"] is True
            assert effect_calls == [queued["sequence"]]
            assert plaintexts == [b"Hello Bob: BFT admission and failover."]

            # With fewer than a quorum, reconnection must be denied. A new
            # ciphertext already persisted locally remains queued and unlost.
            second_sent = alice_vault.send_and_persist(
                alice_ratchet, alice_passphrase, b"Keep this pending while quorum is down.")
            pending = client_store.enqueue(
                alice["one_id"], stream, second_sent["message_id"], second_sent["envelope"])
            await failover.close()
            failover = None
            await nodes["v2"].close()
            await nodes["v3"].close()
            # Assert the underlying production admission gate reports the
            # missing quorum explicitly, then verify the client cannot reconnect.
            try:
                await nodes["v1"].authenticate_agent_connection(alice)
            except P2PError as exc:
                assert "quorum" in str(exc).lower()
            else:
                raise AssertionError("BFT ingress accepted an agent without quorum")

            rejected = False
            retry = AgentSessionFailoverClient(
                    alice, alice_controller,
                    [AgentNodeEndpoint(
                        node_ids["v1"], *addresses["v1"], validator_keys["v1"].public_key())],
                    message_store=client_store, message_streams=[stream],
                    message_min_replicas=2)
            try:
                await retry.connect()
            except Exception:
                rejected = True
            finally:
                await retry.close()
            assert rejected, "agent session must fail closed when validator quorum is unavailable"
            remaining = client_store.pending(alice["one_id"], stream)
            assert len(remaining) == 1
            assert remaining[0]["sequence"] == pending["sequence"]
            assert remaining[0]["payload"] == second_sent["envelope"]
        finally:
            if failover is not None:
                await failover.close()
            for node in nodes.values():
                try:
                    await node.close()
                except Exception:
                    pass

    asyncio.run(asyncio.wait_for(scenario(), timeout=120))
