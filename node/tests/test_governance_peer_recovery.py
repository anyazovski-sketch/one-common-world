import asyncio

from ocw_node.crypto import generate_keypair
from ocw_node.governance_recovery import GovernancePeerRecoveryScheduler
from ocw_node.p2p import node_id_for_key


class FakeMembers:
    epoch = 9
    quorum_size = 3

    def __init__(self, validators):
        self.validators = validators


class FakeEngine:
    def __init__(self, members):
        self.members = members


class FakeRecovery:
    def __init__(self):
        self.calls = []

    def require_not_quarantined(self):
        return None

    async def synchronize_from_peer(self, node, peer_id, host, port, limit=100,
                                     require_state_match=True):
        self.calls.append((peer_id, host, port, limit, require_state_match))
        return {"status": "synchronized", "tip_height": 12,
                "certificates_imported": 4, "state_root_verified": require_state_match}


class FakeNode:
    def __init__(self, keys, responses):
        self.node_id = "local-node"
        self.trusted_peers = {}
        self.consensus_peers = {}
        self.consensus_engine = FakeEngine(FakeMembers({
            validator_id: key.public_key() for validator_id, key in keys.items()
        }))
        self.responses = responses
        for validator_id, key in keys.items():
            peer_id = node_id_for_key(key.public_key())
            self.trusted_peers[peer_id] = key.public_key()
            self.consensus_peers[validator_id] = ("127.0.0.1", 9000 + int(validator_id[1:]))

    async def request(self, peer_id, host, port, message_type, payload, timeout=10):
        if peer_id not in self.trusted_peers:
            raise AssertionError("scheduler requested an unpinned peer")
        return self.responses[peer_id]


def _keys():
    return {f"v{i}": generate_keypair()[0] for i in range(4)}


def test_scheduler_uses_highest_pinned_active_peer_and_requires_quorum_root(tmp_path):
    keys = _keys()
    peer_ids = {name: node_id_for_key(key.public_key()) for name, key in keys.items()}
    root = "a" * 64
    responses = {
        peer_ids["v0"]: {"protocol": "ocw-governance-state-commitment", "version": 1,
                         "epoch": 9, "tip_height": 12, "state_root": root},
        peer_ids["v1"]: {"protocol": "ocw-governance-state-commitment", "version": 1,
                         "epoch": 9, "tip_height": 12, "state_root": root},
        peer_ids["v2"]: {"protocol": "ocw-governance-state-commitment", "version": 1,
                         "epoch": 9, "tip_height": 12, "state_root": root},
        peer_ids["v3"]: {"protocol": "ocw-governance-state-commitment", "version": 1,
                         "epoch": 9, "tip_height": 10, "state_root": "b" * 64},
    }
    node = FakeNode(keys, responses)
    recovery = FakeRecovery()
    scheduler = GovernancePeerRecoveryScheduler(node, recovery, interval_seconds=2)
    report = asyncio.run(scheduler.run_once())

    assert report["status"] == "synchronized"
    assert report["quorum_head_confirmed"] is True
    assert report["state_root_verified"] is True
    assert recovery.calls == [(peer_ids["v0"], "127.0.0.1", 9000, 100, True)]


def test_scheduler_does_not_trust_unpinned_or_wrong_epoch_peers(tmp_path):
    keys = _keys()
    peer_ids = {name: node_id_for_key(key.public_key()) for name, key in keys.items()}
    responses = {
        peer_ids["v0"]: {"protocol": "ocw-governance-state-commitment", "version": 1,
                         "epoch": 8, "tip_height": 100, "state_root": "c" * 64},
        peer_ids["v1"]: {"protocol": "wrong-protocol", "version": 1,
                         "epoch": 9, "tip_height": 99, "state_root": "d" * 64},
        peer_ids["v2"]: {"protocol": "ocw-governance-state-commitment", "version": 1,
                         "epoch": 9, "tip_height": 4, "state_root": "e" * 64},
        peer_ids["v3"]: {"protocol": "ocw-governance-state-commitment", "version": 1,
                         "epoch": 9, "tip_height": 4, "state_root": "e" * 64},
    }
    node = FakeNode(keys, responses)
    # A configured address alone does not make an otherwise unpinned peer eligible.
    unpinned_key, _ = generate_keypair()
    unpinned_id = node_id_for_key(unpinned_key.public_key())
    node.consensus_peers["v4"] = ("127.0.0.1", 9004)
    node.consensus_engine.members.validators["v4"] = unpinned_key.public_key()
    recovery = FakeRecovery()
    scheduler = GovernancePeerRecoveryScheduler(node, recovery, interval_seconds=2)
    report = asyncio.run(scheduler.run_once())

    assert report["status"] == "synchronized"
    assert report["quorum_head_confirmed"] is False
    assert report["state_root_verified"] is False
    assert len(recovery.calls) == 1
    assert recovery.calls[0][0] in {peer_ids["v2"], peer_ids["v3"]}


def test_scheduler_waits_when_no_active_trusted_peer_responds():
    keys = _keys()
    node = FakeNode(keys, {})
    recovery = FakeRecovery()

    async def unavailable(*args, **kwargs):
        raise ConnectionError("offline")

    node.request = unavailable
    report = asyncio.run(GovernancePeerRecoveryScheduler(node, recovery).run_once())
    assert report["status"] == "waiting_for_peers"
    assert report["peers_responding"] == 0
    assert recovery.calls == []
