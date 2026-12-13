import asyncio
from collections import deque

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PError, P2PNode, create_envelope, node_id_for_key, verify_envelope


def test_signed_envelope_requires_pinned_peer_and_rejects_tampering():
    sender, _ = generate_keypair()
    receiver, _ = generate_keypair()
    sender_id = node_id_for_key(sender.public_key())
    envelope = create_envelope(sender, "ping", {"hello": "world"})
    assert verify_envelope(envelope, {sender_id: sender.public_key()})
    changed = dict(envelope)
    changed["payload"] = {"hello": "attacker"}
    with pytest.raises(P2PError, match="signature"):
        verify_envelope(changed, {sender_id: sender.public_key()})
    with pytest.raises(P2PError, match="not a pinned"):
        verify_envelope(envelope, {node_id_for_key(receiver.public_key()): receiver.public_key()})


def test_two_nodes_exchange_signed_ping(tmp_path):
    async def scenario():
        key_a, _ = generate_keypair()
        key_b, _ = generate_keypair()
        id_a, id_b = node_id_for_key(key_a.public_key()), node_id_for_key(key_b.public_key())
        registry_a = SQLiteRegistry(tmp_path / "a-registry.sqlite")
        registry_b = SQLiteRegistry(tmp_path / "b-registry.sqlite")
        node_a = P2PNode(key_a, {id_b: key_b.public_key()}, registry_a, tmp_path / "a-state.sqlite")
        node_b = P2PNode(key_b, {id_a: key_a.public_key()}, registry_b, tmp_path / "b-state.sqlite")
        host, port = await node_b.start("127.0.0.1", 0)
        try:
            result = await node_a.request(id_b, host, port, "ping", {})
            assert result["node_id"] == id_b
            assert result["protocol_version"] == "0.1.0"
        finally:
            await node_b.close()
    asyncio.run(scenario())


def test_identity_document_can_be_replicated_to_peer(tmp_path):
    async def scenario():
        key_a, _ = generate_keypair()
        key_b, _ = generate_keypair()
        id_a, id_b = node_id_for_key(key_a.public_key()), node_id_for_key(key_b.public_key())
        registry_a = SQLiteRegistry(tmp_path / "a-registry.sqlite")
        registry_b = SQLiteRegistry(tmp_path / "b-registry.sqlite")
        node_a = P2PNode(key_a, {id_b: key_b.public_key()}, registry_a, tmp_path / "a-state.sqlite")
        node_b = P2PNode(key_b, {id_a: key_a.public_key()}, registry_b, tmp_path / "b-state.sqlite")
        participant_key, _ = generate_keypair()
        guardian_key, _ = generate_keypair()
        document = create_one_id("human", participant_key, [("guardian-a", guardian_key.public_key())], 1)
        registry_a.register_genesis(document)
        host, port = await node_b.start("127.0.0.1", 0)
        try:
            result = await node_a.request(id_b, host, port, "identity.publish", {"document": document})
            assert result["accepted"] is True
            assert registry_b.get_current(document["one_id"]) == document
            fetched = await node_a.request(id_b, host, port, "identity.get", {"one_id": document["one_id"]})
            assert fetched["document"] == document
        finally:
            await node_b.close()
    asyncio.run(scenario())


def test_received_message_id_is_durably_replay_protected(tmp_path):
    key, _ = generate_keypair()
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    node = P2PNode(key, {}, registry, tmp_path / "node-state.sqlite")

    async def scenario():
        await node._consume_message_id("peer-a", "unique-message-identifier-123")
        with pytest.raises(P2PError, match="replayed"):
            await node._consume_message_id("peer-a", "unique-message-identifier-123")
    asyncio.run(scenario())



def test_p2p_routes_proposals_to_bft_and_disables_direct_identity_publish(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(9, {name: key.public_key() for name, key in keys.items()}, 1)
        engine = BFTStateMachine("v0", keys["v0"], members, tmp_path / "bft.sqlite")
        node = P2PNode(keys["v0"], {}, SQLiteRegistry(tmp_path / "registry.sqlite"),
                       tmp_path / "p2p.sqlite", consensus_engine=engine)
        participant_key, _ = generate_keypair()
        guardian_key, _ = generate_keypair()
        document = create_one_id(
            "human", participant_key, [("guardian-a", guardian_key.public_key())], 1)
        result = await node._dispatch("consensus.propose", {
            "height": 1, "value": {"operation": "identity.genesis", "document": document}
        })
        assert result["accepted"] is True
        assert result["outbound_count"] == 2
        with pytest.raises(P2PError, match="direct identity.publish is disabled"):
            await node._dispatch("identity.publish", {"document": {"one_id": "one:test"}})
    asyncio.run(scenario())



def test_bft_finality_is_applied_to_each_registry_through_p2p_binding(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(12, {name: key.public_key() for name, key in keys.items()}, 1)
    registries = {}
    engines = {}
    nodes = {}
    for name, key in keys.items():
        registry = SQLiteRegistry(tmp_path / f"{name}-registry.sqlite")
        engine = BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
        # Constructing the P2P node binds BFT finality to this node's registry.
        node = P2PNode(key, {}, registry, tmp_path / f"{name}-p2p.sqlite",
                       consensus_engine=engine)
        registries[name], engines[name], nodes[name] = registry, engine, node

    participant_key, _ = generate_keypair()
    guardian_key, _ = generate_keypair()
    document = create_one_id("human", participant_key, [("guardian-a", guardian_key.public_key())], 1)
    command = {"operation": "identity.genesis", "document": document}
    outbound = engines["v0"].propose(20, command)
    queue = deque(("v0", message) for message in outbound)
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient == sender:
                continue
            for response in engine.receive(message):
                queue.append((recipient, response))
        steps += 1
        assert steps < 500

    for registry in registries.values():
        assert registry.get_current(document["one_id"]) == document
    for engine in engines.values():
        assert engine._state(20)["committed_hash"] is not None


def test_p2p_epoch_transition_sync_requires_old_bft_commit_and_switches_epoch(tmp_path):
    import asyncio
    from collections import deque

    from ocw_node.epoch_transition import EpochTransitionStore, approve_transition, build_transition
    from ocw_node.p2p import P2PNode

    old_keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(20, {name: key.public_key() for name, key in old_keys.items()}, 1)
    new_keys = {
        "v0": old_keys["v0"], "v1": old_keys["v1"],
        "n2": generate_keypair()[0], "n3": generate_keypair()[0],
    }
    new_public = {name: key.public_key() for name, key in new_keys.items()}
    transition = build_transition(members, new_public, 1, 51)
    transition_certificate = approve_transition(transition, old_keys, new_keys)

    engines = {}
    nodes = {}
    for name, key in old_keys.items():
        engine = BFTStateMachine(name, key, members, tmp_path / f"{name}-epoch-bft.sqlite")
        engines[name] = engine
    peer_ids = {}
    for name, key in old_keys.items():
        peer_ids[name] = node_id_for_key(key.public_key())
    source_store = EpochTransitionStore(tmp_path / "source-epochs.sqlite", members)
    source_store.add(transition_certificate)
    receiver_store = EpochTransitionStore(tmp_path / "receiver-epochs.sqlite", members)

    source_id, receiver_id = peer_ids["v0"], peer_ids["v1"]
    joiner_id = node_id_for_key(new_keys["n2"].public_key())
    nodes["v0"] = P2PNode(old_keys["v0"], {
        receiver_id: old_keys["v1"].public_key(),
        joiner_id: new_keys["n2"].public_key(),
    },
        SQLiteRegistry(tmp_path / "v0-registry.sqlite"), tmp_path / "v0-p2p.sqlite",
        consensus_engine=engines["v0"], epoch_store=source_store)
    nodes["v1"] = P2PNode(old_keys["v1"], {source_id: old_keys["v0"].public_key()},
        SQLiteRegistry(tmp_path / "v1-registry.sqlite"), tmp_path / "v1-p2p.sqlite",
        consensus_engine=engines["v1"], epoch_store=receiver_store)
    joiner_store = EpochTransitionStore(tmp_path / "joiner-epochs.sqlite", members)
    joiner = P2PNode(new_keys["n2"], {source_id: old_keys["v0"].public_key()},
        SQLiteRegistry(tmp_path / "joiner-registry.sqlite"), tmp_path / "joiner-p2p.sqlite",
        epoch_store=joiner_store)

    command = {"operation": "validator.epoch_transition",
               "transition_hash": __import__("ocw_node.epoch_transition", fromlist=["transition_hash"]).transition_hash(transition)}
    outbound = engines["v0"].propose(50, command)
    queue = deque(("v0", message) for message in outbound)
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient == sender:
                continue
            for response in engine.receive(message):
                queue.append((recipient, response))
        steps += 1
        assert steps < 500

    anchor_certificate = nodes["v0"].certificate_store.build_local(50)
    source_store.record_commit_anchor(21, anchor_certificate, members)

    async def exchange_and_activate():
        host, port = await nodes["v0"].start("127.0.0.1", 0)
        try:
            accepted = await nodes["v1"].synchronize_epoch_from_peer(source_id, host, port)
            assert accepted == 1
            assert receiver_store.get_commit_anchor(21) == anchor_certificate
            assert nodes["v1"].activate_validator_epoch(51) is True
            assert engines["v1"].members.epoch == 21
            assert engines["v1"].members.validators.keys() == new_public.keys()
            # A newly admitted validator, absent from the old set, independently
            # fetches and verifies the full chain before creating its BFT engine.
            assert await joiner.synchronize_epoch_from_peer(source_id, host, port) == 1
            joined_members = joiner_store.validator_set_for(51)
            joined_engine = BFTStateMachine("n2", new_keys["n2"], joined_members,
                                            tmp_path / "joiner-bft.sqlite")
            joiner.attach_consensus_engine(joined_engine, at_height=51)
            assert joiner.consensus_engine.members.epoch == 21
            assert joiner.consensus_engine.active is True
        finally:
            await nodes["v0"].close()

    asyncio.run(exchange_and_activate())



def test_state_attestation_p2p_endpoint_requires_provider_and_returns_signed_payload(tmp_path):
    async def scenario():
        key, _ = generate_keypair()
        registry = SQLiteRegistry(tmp_path / "attestation-registry.sqlite")
        async def provider(epoch, height):
            return {"validator_id": "v1", "epoch": epoch, "height": height,
                    "signature": "attested"}
        node = P2PNode(key, {}, registry, tmp_path / "attestation-p2p.sqlite",
                       state_attestation_provider=provider)
        result = await node._dispatch("state.attestation.get", {"epoch": 3, "height": 42})
        assert result["attestation"]["validator_id"] == "v1"
        assert result["attestation"]["epoch"] == 3
        assert result["attestation"]["height"] == 42
        with pytest.raises(P2PError, match="non-negative"):
            await node._dispatch("state.attestation.get", {"epoch": -1, "height": 42})
        disabled = P2PNode(key, {}, registry, tmp_path / "disabled-attestation.sqlite")
        with pytest.raises(P2PError, match="provider is not configured"):
            await disabled._dispatch("state.attestation.get", {"epoch": 3, "height": 42})
    asyncio.run(scenario())



def test_validator_independence_evidence_p2p_endpoint(tmp_path):
    async def scenario():
        key, _ = generate_keypair()
        registry = SQLiteRegistry(tmp_path / "independence-registry.sqlite")
        async def provider(epoch, height, validator_ids):
            return {
                "profiles": {validator_id: {"validator_id": validator_id}
                             for validator_id in validator_ids},
                "signals": [],
            }
        node = P2PNode(
            key, {}, registry, tmp_path / "independence-p2p.sqlite",
            independence_evidence_provider=provider,
        )
        result = await node._dispatch("validator.independence.get", {
            "epoch": 2, "height": 90, "validator_ids": ["v1", "v2"],
        })
        assert set(result["independence_evidence"]) == {"profiles", "signals"}
        assert set(result["independence_evidence"]["profiles"]) == {"v1", "v2"}
        with pytest.raises(P2PError, match="distinct validator IDs"):
            await node._dispatch("validator.independence.get", {
                "epoch": 2, "height": 90, "validator_ids": ["v1", "v1"],
            })
        disabled = P2PNode(key, {}, registry, tmp_path / "disabled-independence.sqlite")
        with pytest.raises(P2PError, match="provider is not configured"):
            await disabled._dispatch("validator.independence.get", {
                "epoch": 2, "height": 90, "validator_ids": ["v1"],
            })
    asyncio.run(scenario())


def test_treasury_replica_attestation_endpoint_is_nonce_and_validator_bound(tmp_path):
    from types import SimpleNamespace
    from ocw_node.treasury_security import ExternalEd25519Signer, create_replica_attestation
    key, _ = generate_keypair()
    members = ValidatorSet(0, {"v0": key.public_key()}, 0)
    class Ledger:
        ledger_id = "ocw:treasury:one"
        _sequence_base = 0
        journal = []
        last_hash = "sha256:" + "0" * 64
        def export_snapshot_state(self):
            return {"balances": {}, "reservations": {}, "payments": {}}
        def verify_hash_chain(self):
            return True
        def validate_consensus_command(self, *args):
            return True
        def apply_consensus_command(self, *args):
            return True
    ledger = Ledger()
    signer = ExternalEd25519Signer(key.public_key(), key.sign)
    provider = lambda epoch, height, nonce: create_replica_attestation(ledger, "v0", epoch, height, nonce, signer)
    node = P2PNode(key, {}, SQLiteRegistry(tmp_path / "registry.sqlite"),
                   tmp_path / "p2p.sqlite", treasury_ledger=ledger,
                   treasury_replica_attestation_provider=provider)
    node.consensus_engine = SimpleNamespace(
        members=members, validator_id="v0", last_committed_height=12)
    node.validator_retired = False
    node.certificate_store = SimpleNamespace(next_missing_height=lambda: 13)
    result = asyncio.run(node._dispatch("treasury.replica.attestation.get", {
        "epoch": 0, "height": 12, "nonce": "nonce-for-treasury-audit-0001",
    }))
    assert result["attestation"]["validator_id"] == "v0"
    assert result["attestation"]["nonce"] == "nonce-for-treasury-audit-0001"
    node.treasury_replica_attestation_provider = lambda epoch, height, nonce: {
        **provider(epoch, height, nonce), "validator_id": "v1"
    }
    with pytest.raises(P2PError, match="another validator or scope"):
        asyncio.run(node._dispatch("treasury.replica.attestation.get", {
            "epoch": 0, "height": 12, "nonce": "nonce-for-treasury-audit-0002",
        }))



def test_p2p_treasury_operations_start_quarantined_until_continuous_audit(tmp_path):
    from ocw_node.treasury_ledger import TreasuryLedger
    from ocw_node.treasury_security import ExternalEd25519Signer, create_replica_attestation
    key, _ = generate_keypair()
    ledger = TreasuryLedger(storage_path=tmp_path / "treasury.jsonl")
    ledger.fund_genesis("10000", event_id="genesis")
    signer = ExternalEd25519Signer(key.public_key(), key.sign)
    provider = lambda epoch, height, nonce: create_replica_attestation(
        ledger, "v0", epoch, height, nonce, signer)
    node = P2PNode(
        key, {}, SQLiteRegistry(tmp_path / "registry.sqlite"),
        tmp_path / "p2p.sqlite", treasury_ledger=ledger,
        treasury_replica_attestation_provider=provider,
    )
    assert node.treasury_integrity_monitor.status == "unverified"
    with pytest.raises(P2PError, match="Treasury operations quarantined"):
        node._require_treasury_integrity()
    node.treasury_integrity_monitor.status = "healthy"
    node._require_treasury_integrity()


def test_native_ai_agent_p2p_handshake_requires_current_bft_quorum_tip(tmp_path):
    from types import SimpleNamespace
    from ocw_node.agent_p2p_handshake import connect_ai_agent, connect_ai_agent_session
    from ocw_node.crypto import generate_keypair

    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(31, {name: key.public_key() for name, key in keys.items()}, 1)
        nodes, engines, registries = {}, {}, {}
        node_ids = {name: node_id_for_key(key.public_key()) for name, key in keys.items()}
        for name, key in keys.items():
            engines[name] = BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
            registries[name] = SQLiteRegistry(tmp_path / f"{name}-registry.sqlite")
            trusted = {node_ids[other]: other_key.public_key()
                       for other, other_key in keys.items() if other != name}
            nodes[name] = P2PNode(
                key, trusted, registries[name], tmp_path / f"{name}-p2p.sqlite",
                consensus_engine=engines[name],
            )

        controller, _ = generate_keypair()
        guardians = [generate_keypair()[0] for _ in range(3)]
        identity = create_one_id(
            "ai_agent", controller,
            [(f"guardian-{i}", guardian.public_key()) for i, guardian in enumerate(guardians)],
            recovery_threshold=2,
        )
        command = {"operation": "identity.genesis", "document": identity}
        outbound = engines["v0"].propose(1, command)
        queue = deque(("v0", message) for message in outbound)
        steps = 0
        while queue:
            sender, message = queue.popleft()
            for recipient, engine in engines.items():
                if recipient == sender:
                    continue
                for response in engine.receive(message):
                    queue.append((recipient, response))
            steps += 1
            assert steps < 500

        class Admitted:
            status_value = "active"
            def status(self, one_id):
                return {"one_id": one_id, "status": self.status_value, "credential_revision": 2}
            def require_admitted(self, one_id):
                assert one_id == identity["one_id"]
                if self.status_value != "active":
                    raise ValueError("revoked")
                return self.status(one_id)

        admitted = Admitted()
        nodes["v0"].agent_admission_registry = admitted
        addresses = {}
        for name in ("v1", "v2", "v3"):
            addresses[name] = await nodes[name].start("127.0.0.1", 0)
        nodes["v0"].consensus_peers = addresses
        host, port = await nodes["v0"].start("127.0.0.1", 0)
        try:
            result = await connect_ai_agent(
                host, port, identity, controller, node_ids["v0"], keys["v0"].public_key()
            )
            assert result["admitted"] is True
            assert result["one_id"] == identity["one_id"]
            assert result["network_state"]["fresh"] is True
            assert len(result["network_state"]["matching_validators"]) == 4

            session = await connect_ai_agent_session(
                host, port, identity, controller, node_ids["v0"], keys["v0"].public_key()
            )
            heartbeat = await session.ping()
            assert heartbeat["ok"] is True
            discovered = await session.discover_nodes()
            assert isinstance(discovered, list)
            import hashlib
            message = {"one_id": identity["one_id"], "stream_id": "chat",
                       "sequence": 1, "idempotency_key": "agent-message-1",
                       "payload": {"body": "hello"},
                       "payload_hash": hashlib.sha256(b'{"body":"hello"}').hexdigest()}
            accepted = await session.import_messages([message])
            assert accepted["accepted"] == 1
            recovered = await session.export_messages("chat")
            assert recovered == [message]
            assert nodes["v0"].agent_sessions.active_count == 1
            admitted.status_value = "revoked"
            closed = await nodes["v0"].agent_sessions.revalidate_once()
            assert closed["closed"] == [session.session_id]
            assert nodes["v0"].agent_sessions.active_count == 0
            try:
                await session.ping(timeout=1)
            except Exception:
                pass
            else:
                raise AssertionError("revoked persistent agent session remained usable")
        finally:
            for node in nodes.values():
                await node.close()

    asyncio.run(scenario())


def test_native_agent_handshake_nonce_is_durably_single_use(tmp_path):
    key, _ = generate_keypair()
    node = P2PNode(key, {}, SQLiteRegistry(tmp_path / "nonce-registry.sqlite"),
                   tmp_path / "nonce-p2p.sqlite")

    async def scenario():
        await node._consume_agent_handshake_nonce("one:agent", "nonce-0123456789")
        with pytest.raises(P2PError, match="replayed"):
            await node._consume_agent_handshake_nonce("one:agent", "nonce-0123456789")
    asyncio.run(scenario())


def test_agent_admission_fails_closed_when_local_bft_tip_lacks_validator_quorum(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import ocw_node.p2p as p2p_module
    monkeypatch.setattr(p2p_module, "verify_commit_certificate_for_members",
                        lambda certificate, members: True)

    key, _ = generate_keypair()
    node = P2PNode(key, {}, SQLiteRegistry(tmp_path / "freshness-registry.sqlite"),
                   tmp_path / "freshness-p2p.sqlite")
    validator_keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(44, {name: validator.public_key()
                                  for name, validator in validator_keys.items()}, 1)
    node.consensus_engine = SimpleNamespace(
        members=members, is_validator=True, validator_id="v0",
    )
    node.trusted_peers = {
        node_id_for_key(validator.public_key()): validator.public_key()
        for validator in validator_keys.values()
    }
    local_tip = {"epoch": 44, "height": 90, "value_hash": "a" * 64}
    local_certificate = {**local_tip, "proof": "test"}
    from ocw_node.epoch_transition import validator_set_hash
    epoch_history = {"genesis_epoch": 44, "active_epoch": 44,
                     "active_validator_set_hash": validator_set_hash(members),
                     "history_hash": None, "transition_count": 0}
    node.certificate_store = SimpleNamespace(
        latest_finalized_tip=lambda: local_tip,
        latest_finalized_certificate=lambda: local_certificate,
    )
    node.registry.record_consensus_application(44, 90, "a" * 64)
    node.consensus_peers = {f"v{i}": ("127.0.0.1", 9000 + i) for i in range(1, 4)}

    async def stale_request(peer_id, host, port, message_type, payload):
        tip = {"epoch": 44, "height": 91, "value_hash": "b" * 64}
        return {"tip": tip, "certificate": {**tip, "proof": "test"},
                "epoch_history": epoch_history}
    node.request = stale_request

    async def scenario():
        with pytest.raises(P2PError, match="behind or cannot prove agreement"):
            await node.require_fresh_bft_state()

        async def matching_request(peer_id, host, port, message_type, payload):
            return {"tip": local_tip, "certificate": local_certificate,
                    "epoch_history": epoch_history}
        node.request = matching_request
        result = await node.require_fresh_bft_state()
        assert result["fresh"] is True
        assert result["quorum"] == 3
        assert len(result["matching_validators"]) == 4

        async def divergent_history_request(peer_id, host, port, message_type, payload):
            return {"tip": local_tip, "certificate": local_certificate,
                    "epoch_history": {**epoch_history, "history_hash": "f" * 64}}
        node.request = divergent_history_request
        with pytest.raises(P2PError, match="behind or cannot prove agreement"):
            await node.require_fresh_bft_state()

    asyncio.run(scenario())


def test_agent_session_action_gate_observes_bft_revocation_and_revision_change(tmp_path):
    import asyncio
    from types import SimpleNamespace
    from ocw_node.p2p import P2PNode, P2PError
    from ocw_node.distributed_one_id import SQLiteRegistry
    from ocw_node.crypto import generate_keypair

    key, _ = generate_keypair()
    registry = SQLiteRegistry(tmp_path / "live-agent-registry.sqlite")
    admission = SimpleNamespace(one_id_registry=registry)
    admission.status = lambda one_id: {"one_id": one_id, "status": state["status"],
                                       "credential_revision": state["revision"]}
    def require_admitted(one_id):
        result = admission.status(one_id)
        if result["status"] != "active":
            raise ValueError("revoked")
        return result
    admission.require_admitted = require_admitted
    node = P2PNode(key, {}, registry, tmp_path / "live-agent-p2p.sqlite",
                   agent_admission_registry=admission)
    state = {"status": "active", "revision": 4}
    async def fresh():
        return {"fresh": True, "epoch": 8, "height": 100}
    node.require_fresh_bft_state = fresh

    async def scenario():
        authorized = await node.authorize_agent_action("one:agent", expected_credential_revision=4)
        assert authorized["authorized"] is True
        state["status"] = "revoked"
        with pytest.raises(P2PError, match="network admission denied"):
            await node.authorize_agent_action("one:agent", expected_credential_revision=4)
        state["status"] = "active"
        state["revision"] = 5
        with pytest.raises(P2PError, match="revision has changed"):
            await node.authorize_agent_action("one:agent", expected_credential_revision=4)
    asyncio.run(scenario())


def test_agent_admission_rejects_incomplete_cross_epoch_transition_chain(tmp_path):
    from types import SimpleNamespace
    from ocw_node.epoch_transition import ValidatorSet
    from ocw_node.p2p import P2PNode, P2PError
    from ocw_node.distributed_one_id import SQLiteRegistry
    from ocw_node.crypto import generate_keypair

    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    genesis = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
    active = ValidatorSet(1, {name: key.public_key() for name, key in keys.items()}, 1)
    class IncompleteEpochStore:
        genesis_set = genesis
        latest_set = active
        def validator_set_for_epoch(self, epoch):
            return active
        def export_anchored_chain(self):
            return []
    node_key, _ = generate_keypair()
    node = P2PNode(node_key, {}, SQLiteRegistry(tmp_path / "epoch-chain-registry.sqlite"),
                   tmp_path / "epoch-chain-p2p.sqlite", epoch_store=IncompleteEpochStore())
    with pytest.raises(P2PError, match="missing transition"):
        node._verified_epoch_history_commitment(active)
