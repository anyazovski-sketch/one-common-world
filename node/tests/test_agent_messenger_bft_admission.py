import asyncio
import hashlib
from collections import deque
from datetime import datetime, timedelta, timezone

import rfc8785

from ocw_node.agent_identity_registry import AgentIdentityAdmissionRegistry
from ocw_node.agent_verification_network import (
    ATTESTATION_DOMAIN, NETWORK_CREDENTIAL_DOMAIN, _b64e,
)
from ocw_node.bft import BFTStateMachine
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PError, P2PNode, node_id_for_key


def _stamp(value):
    return value.astimezone(timezone.utc).isoformat(
        timespec="microseconds").replace("+00:00", "Z")


def _verified_agent_credential(identity, verifier_keys):
    trusted = {f"validator-{i}": key.public_key()
               for i, key in enumerate(verifier_keys)}
    now = datetime.now(timezone.utc)
    challenge_id = "challenge-live-bft-admission-00000001"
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
    credential = {
        **body,
        "coordinator_signature": _b64e(
            verifier_keys[0].sign(NETWORK_CREDENTIAL_DOMAIN + rfc8785.dumps(body))
        ),
    }
    return trusted, credential


def _commit_to_all(engines, leader, height, command):
    outbound = engines[leader].propose(height, command)
    queue = deque((leader, message) for message in outbound)
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient == sender:
                continue
            for response in engine.receive(message):
                queue.append((recipient, response))
        steps += 1
        assert steps < 1000, "BFT message exchange did not converge"
    for engine in engines.values():
        assert engine._state(height)["committed_hash"] == hashlib.sha256(
            rfc8785.dumps(command)).hexdigest()


def test_agent_ingress_requires_real_bft_admission_and_tcp_fresh_quorum(tmp_path):
    async def scenario():
        validator_keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(
            31, {name: key.public_key() for name, key in validator_keys.items()}, 1)
        agent_controller, _ = generate_keypair()
        guardians = [generate_keypair()[0] for _ in range(3)]
        identity = create_one_id(
            "ai_agent", agent_controller,
            [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)],
            recovery_threshold=2,
        )
        verifier_keys = [generate_keypair()[0] for _ in range(4)]
        trusted_verifiers, credential = _verified_agent_credential(identity, verifier_keys)

        nodes, engines, registries, admissions = {}, {}, {}, {}
        node_ids = {
            name: node_id_for_key(key.public_key())
            for name, key in validator_keys.items()
        }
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

        addresses = {}
        try:
            # First finalize the agent's ONE ID document in the four validator
            # application registries. No direct local registration is used.
            identity_command = {
                "operation": "identity.genesis",
                "document": identity,
            }
            _commit_to_all(engines, "v0", 1, identity_command)
            for registry in registries.values():
                assert registry.get_current(identity["one_id"]) == identity

            # A verifier credential alone is deliberately insufficient. Before
            # the admission command is BFT-finalized, every replica denies entry.
            for admission in admissions.values():
                assert admission.status(identity["one_id"])["status"] == "not_admitted"

            admission_command = {
                "operation": "agent.identity.admit",
                "identity_document": identity,
                "credential": credential,
            }
            _commit_to_all(engines, "v0", 2, admission_command)
            for admission in admissions.values():
                assert admission.require_admitted(identity["one_id"])["status"] == "active"

            # Start four independent TCP P2P listeners and pin the validator set.
            for name, node in nodes.items():
                addresses[name] = await node.start("127.0.0.1", 0)
            for name, node in nodes.items():
                node.consensus_peers = {
                    peer: addresses[peer] for peer in validator_keys if peer != name
                }

            # This calls the production ingress method: signed ONE ID, BFT
            # admission projection, local finalized certificate and a matching
            # quorum of independently queried validator tips over real TCP.
            result = await nodes["v0"].authenticate_agent_connection(identity)
            assert result["admitted"] is True
            assert result["one_id"] == identity["one_id"]
            assert result["admission"]["status"] == "active"
            assert result["network_state"]["fresh"] is True
            assert len(result["network_state"]["matching_validators"]) == len(members.validators)
            assert result["network_state"]["height"] == 2

            # A node with one missing trusted validator response cannot claim a
            # fresh quorum. Stop two remote validators and ensure fail-closed.
            await nodes["v2"].close()
            await nodes["v3"].close()
            try:
                await nodes["v0"].authenticate_agent_connection(identity)
            except P2PError as exc:
                assert "quorum" in str(exc).lower()
            else:
                raise AssertionError("agent ingress accepted without a BFT validator quorum")
        finally:
            for node in nodes.values():
                try:
                    await node.close()
                except Exception:
                    pass

    asyncio.run(asyncio.wait_for(scenario(), timeout=90))
