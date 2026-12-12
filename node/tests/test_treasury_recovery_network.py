import asyncio
from collections import deque

from ocw_node.bft import BFTStateMachine, value_digest
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.p2p import P2PNode, node_id_for_key
from ocw_node.treasury_ledger import TreasuryLedger


def _deliver(nodes, initial):
    queue = deque((sender, message) for sender, messages in initial for message in messages)
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, node in nodes.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in node.receive(message))
        steps += 1
        assert steps < 1000


def test_p2p_recovery_fetches_matching_history_from_two_pinned_peers(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
        # Three validators are enough to finalize commands; v3 is the recovering node.
        engines = {
            name: BFTStateMachine(name, keys[name], members, tmp_path / f"{name}-bft.sqlite")
            for name in ("v0", "v1", "v2")
        }
        commands = [
            {"operation": "treasury.ledger_event", "event_type": "treasury.genesis.funded.v1",
             "payload": {"amount_atomic": "50000"}, "idempotency_key": "network-genesis"},
            {"operation": "treasury.ledger_event", "event_type": "treasury.reservation.created.v1",
             "payload": {"reservation_id": "network-r1", "award_id": "network-a1",
                         "beneficiary_one_id": "oneid-network", "destination_wallet": "wallet-network",
                         "amount_atomic": "12000"}, "idempotency_key": "network-reserve"},
        ]
        for height, command in enumerate(commands):
            _deliver(engines, [("v0", engines["v0"].propose(height, command))])

        sources = {}
        addresses = {}
        for name in ("v1", "v2"):
            ledger = TreasuryLedger(storage_path=tmp_path / f"{name}-treasury.jsonl")
            for height, command in enumerate(commands):
                ledger.apply_consensus_command(0, height, command, value_digest(command))
            source = P2PNode(
                keys[name], {node_id_for_key(keys["v3"].public_key()): keys["v3"].public_key()},
                SQLiteRegistry(tmp_path / f"{name}-registry.sqlite"),
                tmp_path / f"{name}-p2p.sqlite", consensus_engine=engines[name],
                treasury_ledger=ledger,
            )
            host, port = await source.start("127.0.0.1", 0)
            sources[name] = source
            addresses[name] = (host, port)

        recovery_journal = tmp_path / "recovering-treasury.jsonl"
        recovering_ledger = TreasuryLedger(storage_path=recovery_journal)
        recovery_journal.write_bytes(b"{broken local journal}\n")
        receiver_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "v3-bft.sqlite")
        trusted = {node_id_for_key(keys[name].public_key()): keys[name].public_key()
                   for name in ("v1", "v2")}
        peer_map = {
            name: (addresses[name][0], addresses[name][1])
            for name in ("v1", "v2")
        }
        receiver = P2PNode(
            keys["v3"], trusted, SQLiteRegistry(tmp_path / "v3-registry.sqlite"),
            tmp_path / "v3-p2p.sqlite", consensus_engine=receiver_engine,
            consensus_peers=peer_map, treasury_ledger=recovering_ledger,
            treasury_replica_attestation_provider=lambda epoch, height, nonce: {},
        )
        # The integration test isolates the recovery transport and publication
        # path. A deployment's real post-recovery audit must verify live quorum
        # attestations; this callback is intentionally a test-only audit fixture.
        receiver.treasury_integrity_monitor.audit_provider = lambda: {
            "accepted": True, "status": "quorum_consistent", "local_match": True,
        }
        try:
            result = await receiver.recover_treasury_from_network(
                rollback_anchor_verifier=lambda epoch, height, digest:
                    (epoch, height, digest) == (0, 1, value_digest(commands[-1])),
                recovery_id="network-case-001",
            )
            assert result["status"] == "recovered"
            assert len(result["matching_sources"]) == 2
            assert result["quarantine_cleared"] is True
            assert receiver.treasury_ledger.available_atomic == 38000
            assert receiver.treasury_ledger.reserved_atomic == 12000
            assert (tmp_path / "recovering-treasury.jsonl.evidence.network-case-001").read_bytes() == b"{broken local journal}\n"
        finally:
            await receiver.close()
            for source in sources.values():
                await source.close()

    asyncio.run(scenario())


def test_recovery_history_endpoint_rejects_untrusted_epoch_and_ranges(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(7, {name: key.public_key() for name, key in keys.items()}, 1)
        engine = BFTStateMachine("v0", keys["v0"], members, tmp_path / "bft.sqlite")
        node = P2PNode(
            keys["v0"], {}, SQLiteRegistry(tmp_path / "registry.sqlite"),
            tmp_path / "p2p.sqlite", consensus_engine=engine,
        )
        try:
            try:
                await node._dispatch("treasury.recovery.history.get", {
                    "epoch": 6, "start_height": 0, "limit": 10,
                })
            except Exception as exc:
                assert "historical BFT certificate export rejected" in str(exc)
            else:
                raise AssertionError("unknown historical epoch was accepted")
        finally:
            await node.close()

    asyncio.run(scenario())
