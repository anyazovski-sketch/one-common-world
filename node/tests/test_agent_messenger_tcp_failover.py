import asyncio
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ocw_node.agent_messenger_runtime import AgentRatchetVault
from ocw_node.agent_reliable_delivery import AgentReliableMessageStore
from ocw_node.agent_session_failover import AgentNodeEndpoint, AgentSessionFailoverClient
from ocw_node.agent_x3dh import (
    create_prekey_bundle, initiate_prekey_handshake, respond_prekey_handshake,
    initialize_double_ratchet,
)
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PNode, node_id_for_key


def _participant(kind):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id(
        kind, controller,
        [(f"{kind}-guardian-{i}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2,
    )
    return identity, controller, X25519PrivateKey.generate()


def test_alice_bob_ciphertext_survives_live_tcp_node_failure_and_auto_failover(tmp_path):
    async def scenario():
        alice, alice_controller, alice_ik = _participant("ai_agent")
        bob, bob_controller, bob_ik = _participant("human")
        bob_spk, bob_opk = X25519PrivateKey.generate(), X25519PrivateKey.generate()
        bundle = create_prekey_bundle(
            bob, bob_controller, bob_ik, bob_spk, {"bob-opk-1": bob_opk})
        transcript, alice_root, _ = initiate_prekey_handshake(
            alice, alice_controller, alice_ik, bob, bundle,
            "alice-bob-live-session", "bob-opk-1")
        bob_root = respond_prekey_handshake(
            transcript, bob, bob_spk, bob_ik, {"bob-opk-1": bob_opk}, alice, bundle)
        assert alice_root == bob_root

        alice_ratchet = initialize_double_ratchet(
            alice_root, "alice-bob-live-session", alice["one_id"], bob["one_id"],
            "initiator", alice_controller, bob_controller.public_key())
        bob_ratchet = initialize_double_ratchet(
            bob_root, "alice-bob-live-session", bob["one_id"], alice["one_id"],
            "responder", bob_controller, alice_controller.public_key())
        alice_vault = AgentRatchetVault(tmp_path / "alice-ratchet.sqlite3")
        bob_vault = AgentRatchetVault(tmp_path / "bob-ratchet.sqlite3")
        alice_passphrase = "alice local vault test passphrase"
        bob_passphrase = "bob local vault test passphrase"
        sent = alice_vault.send_and_persist(
            alice_ratchet, alice_passphrase, b"Hello Bob, this must survive failover.")
        envelope = sent["envelope"]
        assert envelope["protocol"] == "ocw-agent-double-ratchet"
        assert envelope["sender_one_id"] == alice["one_id"]
        assert envelope["recipient_one_id"] == bob["one_id"]
        assert "ciphertext" in envelope
        assert "plaintext" not in envelope

        # Four independently persisted P2P processes: two failover candidates
        # and two additional replicas needed to prove a durable replication quorum.
        node_keys = [generate_keypair()[0] for _ in range(4)]
        node_ids = [node_id_for_key(key.public_key()) for key in node_keys]
        validators = {f"v{i}": key.public_key() for i, key in enumerate(node_keys)}
        nodes = []
        addresses = {}
        for i, key in enumerate(node_keys):
            trusted = {
                node_ids[j]: node_keys[j].public_key()
                for j in range(4) if j != i
            }
            node = P2PNode(
                key, trusted,
                SQLiteRegistry(tmp_path / f"node-{i}-registry.sqlite3"),
                tmp_path / f"node-{i}-p2p.sqlite3",
            )
            # This transport qualification isolates the signed persistent-session
            # and message-replication path. BFT admission itself is tested elsewhere.
            if i in (0, 1):
                async def admit(identity_document):
                    return {
                        "admitted": True,
                        "one_id": identity_document["one_id"],
                        "admission": {
                            "one_id": identity_document["one_id"],
                            "credential_revision": 1,
                        },
                    }
                node.authenticate_agent_connection = admit
            nodes.append(node)

        try:
            for i, node in enumerate(nodes):
                addresses[i] = await node.start("127.0.0.1", 0)

            members = SimpleNamespace(validators=validators)
            for i, node in enumerate(nodes):
                node.consensus_engine = SimpleNamespace(members=members)
                node.consensus_peers = {
                    f"v{j}": addresses[j] for j in range(4) if j != i
                }

            stream = "direct:alice-bob-live-session"
            client_store = AgentReliableMessageStore(tmp_path / "alice-delivery.sqlite3")
            failover = AgentSessionFailoverClient(
                alice, alice_controller,
                [
                    AgentNodeEndpoint(node_ids[0], *addresses[0], node_keys[0].public_key()),
                    AgentNodeEndpoint(node_ids[1], *addresses[1], node_keys[1].public_key()),
                ],
                message_store=client_store,
                message_streams=[stream],
                message_min_replicas=2,
            )

            # Alice establishes a real signed TCP persistent session to node A.
            first_session = await failover.connect()
            assert first_session.node_id == node_ids[0]
            assert failover.active_node_id == node_ids[0]

            queued = client_store.enqueue(
                alice["one_id"], stream, sent["message_id"], envelope)
            message = client_store.pending(alice["one_id"], stream)
            assert len(message) == 1
            assert message[0]["sequence"] == queued["sequence"]

            # Real signed P2P TCP requests replicate the encrypted envelope from
            # active node A to B, C and D before A is taken offline.
            initial_replication = await nodes[0].replicate_agent_batch_to_quorum(
                alice["one_id"], message, min_replicas=2)
            assert initial_replication["durable"] is True
            assert initial_replication["replica_acks"] == 3
            for i in (1, 2, 3):
                replicated = nodes[i].agent_delivery.inbox(alice["one_id"], stream)
                assert len(replicated) == 1
                assert replicated[0]["payload"] == envelope

            # Hard-stop the active server. ping_or_recover must establish a new
            # cryptographically signed TCP session to node B without caller help.
            # Close the established TCP stream as well as the listener: closing
            # an asyncio server stops new accepts but does not kill existing sockets.
            first_session.writer.close()
            await first_session.writer.wait_closed()
            await nodes[0].close()
            second_session = await failover.ping_or_recover()
            assert second_session is not first_session
            assert second_session.node_id == node_ids[1]
            assert failover.active_node_id == node_ids[1]

            # Automatic recovery imported B's replica, promoted the queue, and
            # re-replicated it through B to C and D. A is offline, so exactly two
            # independent durable peer receipts are available.
            assert failover.last_message_recovery["delivered"] == 1
            assert failover.last_message_recovery["streams"][stream]["imported"] == 1
            # The device's durable outbox already contains this exact message;
            # importing the replica must preserve it idempotently, not duplicate it.
            assert failover.last_message_recovery["streams"][stream]["promoted"] == 0
            assert client_store.pending(alice["one_id"], stream) == []
            recovered = client_store.inbox(alice["one_id"], stream)
            assert len(recovered) == 1
            assert recovered[0]["payload"] == envelope
            assert nodes[1].agent_delivery.inbox(alice["one_id"], stream)[0]["payload"] == envelope
            assert nodes[2].agent_delivery.inbox(alice["one_id"], stream)[0]["payload"] == envelope
            assert nodes[3].agent_delivery.inbox(alice["one_id"], stream)[0]["payload"] == envelope

            # Bob decrypts the recovered ciphertext once. The durable operation
            # marker prevents a repeated delivery from running the effect again.
            plaintexts = []
            effect_calls = []
            def process(db, context):
                effect_calls.append(context["sequence"])
                plaintext = bob_vault.receive_and_persist(
                    bob_ratchet, bob_passphrase, context["payload"])
                plaintexts.append(plaintext)
                return {"decrypted": True, "byte_count": len(plaintext)}

            first = client_store.process_message_once(
                alice["one_id"], stream, queued["sequence"], process)
            second = client_store.process_message_once(
                alice["one_id"], stream, queued["sequence"], process)
            assert first["duplicate"] is False
            assert second["duplicate"] is True
            assert effect_calls == [queued["sequence"]]
            assert plaintexts == [b"Hello Bob, this must survive failover."]
            assert len(client_store.inbox(alice["one_id"], stream)) == 1
            await failover.close()
        finally:
            for node in nodes:
                try:
                    await node.close()
                except Exception:
                    pass

    asyncio.run(asyncio.wait_for(scenario(), timeout=60))
