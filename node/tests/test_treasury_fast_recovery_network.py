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


def test_p2p_snapshot_fast_recovery_from_two_pinned_peers(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(0, {name: key.public_key() for name, key in keys.items()}, 1)
        engines = {
            name: BFTStateMachine(name, keys[name], members, tmp_path / f"{name}-bft.sqlite")
            for name in keys
        }
        ledger = TreasuryLedger(storage_path=tmp_path / "source-ledger.jsonl")
        initial_commands = [
            {"operation": "treasury.ledger_event", "event_type": "treasury.genesis.funded.v1",
             "payload": {"amount_atomic": "50000"}, "idempotency_key": "p2p-fast-genesis"},
            {"operation": "treasury.ledger_event", "event_type": "treasury.reservation.created.v1",
             "payload": {"reservation_id": "p2p-fast-r1", "award_id": "p2p-fast-a1",
                         "beneficiary_one_id": "oneid-p2p-fast", "destination_wallet": "wallet-p2p-fast",
                         "amount_atomic": "12000"}, "idempotency_key": "p2p-fast-reserve"},
        ]
        for height, command in enumerate(initial_commands):
            _deliver(engines, [("v0", engines["v0"].propose(height, command))])
            ledger.apply_consensus_command(0, height, command, value_digest(command))

        snapshot_path = tmp_path / "source.snapshot.json"
        report = ledger.create_snapshot(snapshot_path, {"pending": "certificate"})
        checkpoint_command = {
            "operation": "treasury.snapshot.checkpoint",
            "ledger_id": report["ledger_id"], "sequence": report["sequence"],
            "last_hash": report["last_hash"], "state_hash": report["state_hash"],
            "snapshot_hash": report["snapshot_hash"],
        }
        _deliver(engines, [("v0", engines["v0"].propose(2, checkpoint_command))])
        from ocw_node.commit_sync import CommitCertificateStore
        archive = CommitCertificateStore(tmp_path / "source-certs.sqlite", engines["v0"])
        checkpoint_certificate = archive.build_local(2)
        ledger.create_snapshot(snapshot_path, checkpoint_certificate)

        suffix_command = {
            "operation": "treasury.ledger_event",
            "event_type": "treasury.reservation.released.v1",
            "payload": {"reservation_id": "p2p-fast-r1", "amount_atomic": "2000", "reason": "P2P fast recovery test"},
            "idempotency_key": "p2p-fast-release",
        }
        _deliver(engines, [("v0", engines["v0"].propose(3, suffix_command))])
        ledger.apply_consensus_command(0, 3, suffix_command, value_digest(suffix_command))

        sources, addresses = {}, {}
        receiver_key = keys["v3"].public_key()
        for name in ("v1", "v2"):
            source = P2PNode(
                keys[name], {node_id_for_key(receiver_key): receiver_key},
                SQLiteRegistry(tmp_path / f"{name}-registry.sqlite"),
                tmp_path / f"{name}-p2p.sqlite", consensus_engine=engines[name],
                treasury_ledger=ledger, treasury_replica_attestation_provider=lambda *_: {},
                treasury_snapshot_path=snapshot_path,
            )
            source.treasury_integrity_monitor.audit_provider = lambda: {
                "accepted": True, "status": "quorum_consistent", "local_match": True,
            }
            await source.treasury_integrity_monitor.run_once()
            host, port = await source.start("127.0.0.1", 0)
            sources[name] = source
            addresses[name] = (host, port)

        local_journal = tmp_path / "recovering-ledger.jsonl"
        recovering_ledger = TreasuryLedger(storage_path=local_journal)
        receiver_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "v3-bft.sqlite")
        trusted = {node_id_for_key(keys[name].public_key()): keys[name].public_key()
                   for name in ("v1", "v2")}
        peer_map = {name: addresses[name] for name in ("v1", "v2")}
        receiver_snapshot = tmp_path / "recovered.snapshot.json"
        receiver = P2PNode(
            keys["v3"], trusted, SQLiteRegistry(tmp_path / "v3-registry.sqlite"),
            tmp_path / "v3-p2p.sqlite", consensus_engine=receiver_engine,
            consensus_peers=peer_map, treasury_ledger=recovering_ledger,
            treasury_replica_attestation_provider=lambda *_: {},
            treasury_snapshot_anchor_verifier=lambda *_: True,
            treasury_snapshot_path=receiver_snapshot,
        )
        receiver.treasury_integrity_monitor.audit_provider = lambda: {
            "accepted": True, "status": "quorum_consistent", "local_match": True,
        }
        # Simulate runtime corruption after startup; BFT state remains available.
        local_journal.write_bytes(b"damaged local journal\n")
        try:
            result = await receiver.recover_treasury_from_snapshot_network(
                rollback_anchor_verifier=lambda epoch, height, digest:
                    (epoch, height, digest) == (0, 3, value_digest(suffix_command)),
                recovery_id="p2p-fast-001",
            )
            assert result["status"] == "recovered"
            assert result["mode"] == "snapshot_plus_certified_suffix"
            assert len(result["matching_sources"]) == 2
            assert result["journal_suffix_records"] == 1
            assert result["quarantine_cleared"] is True
            assert receiver.treasury_ledger.available_atomic == 40000
            assert receiver.treasury_ledger.reserved_atomic == 10000
            assert (tmp_path / "recovering-ledger.jsonl.evidence.p2p-fast-001").read_bytes() == b"damaged local journal\n"
        finally:
            await receiver.close()
            for source in sources.values():
                await source.close()

    asyncio.run(scenario())
