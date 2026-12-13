from collections import deque

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.epoch_transition import (
    EpochTransitionStore, approve_transition, build_transition, transition_hash,
)
from ocw_node.governance_recovery import GovernanceConsensusRecovery, GovernanceRecoveryError


def _keys(prefix):
    return {f"{prefix}{i}": generate_keypair()[0] for i in range(4)}


def _set(epoch, keys):
    return ValidatorSet(epoch, {name: key.public_key() for name, key in keys.items()}, 1)


def _commit_certificate(tmp_path, keys, members, value):
    engines = {name: BFTStateMachine(name, key, members, tmp_path / f"{name}-{members.epoch}.db")
               for name, key in keys.items()}
    proposer = sorted(engines)[0]
    queue = deque((proposer, message) for message in engines[proposer].propose(0, value))
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in engine.receive(message))
    return CommitCertificateStore(tmp_path / f"source-certs-{members.epoch}.db",
                                  engines[proposer]).build_local(0)


class _Governance:
    def __init__(self, database):
        self.database = str(database)


class _Integration:
    def __init__(self, store):
        self.store = store


class _Peer:
    governance_store = None

    def __init__(self, chain, certificate):
        self.chain = chain
        self.certificate = certificate

    async def request(self, peer_id, host, port, message_type, payload, **kwargs):
        if message_type == "consensus.epoch.get":
            return {"anchored_transitions": self.chain}
        if message_type == "treasury.recovery.history.get":
            assert payload == {"epoch": 0, "start_height": 0, "limit": 100}
            return {"epoch": 0, "start_height": 0, "tip_height": 0,
                    "certificates": [self.certificate]}
        raise AssertionError(message_type)


def _scenario(tmp_path, tamper=False):
    old_keys, new_keys = _keys("old"), _keys("new")
    old_set, new_set = _set(0, old_keys), _set(1, new_keys)
    transition = build_transition(
        old_set, {name: key.public_key() for name, key in new_keys.items()},
        1, activation_height=1)
    transition_certificate = approve_transition(transition, old_keys, new_keys)
    anchor = _commit_certificate(
        tmp_path, old_keys, old_set,
        {"operation": "validator.epoch_transition",
         "transition_hash": transition_hash(transition)})
    history_certificate = dict(anchor)
    if tamper:
        history_certificate["commit_qc"] = history_certificate["commit_qc"][:-1]

    local_epoch_store = EpochTransitionStore(tmp_path / "local-epochs.db", old_set)
    active_engine = BFTStateMachine("new0", new_keys["new0"], new_set,
                                    tmp_path / "active-epoch.db")
    archive = CommitCertificateStore(tmp_path / "local-certs.db", active_engine)
    governance = _Governance(tmp_path / "governance.db")
    recovery = GovernanceConsensusRecovery(
        governance, _Integration(governance), archive, epoch_store=local_epoch_store)
    peer = _Peer([{
        "transition_certificate": transition_certificate,
        "commit_certificate": anchor,
        "governance_bundle": None,
    }], history_certificate)
    return recovery, peer, local_epoch_store, archive


def test_historical_epoch_recovery_verifies_transition_and_old_epoch_certificates(tmp_path):
    import asyncio

    recovery, peer, epochs, archive = _scenario(tmp_path)
    result = asyncio.run(recovery.synchronize_historical_epochs_from_peer(
        peer, "pinned-peer", "127.0.0.1", 9000))
    assert result["status"] == "synchronized"
    assert result["historical_epochs_recovered"] == 1
    assert result["certificates_imported"] == 1
    assert epochs.latest_set.epoch == 1
    assert archive.epoch_tip_height(0) == 0


def test_historical_epoch_recovery_rejects_tampered_old_epoch_certificate(tmp_path):
    import asyncio

    recovery, peer, epochs, archive = _scenario(tmp_path, tamper=True)
    with pytest.raises(GovernanceRecoveryError, match="historical epoch recovery failed closed"):
        asyncio.run(recovery.synchronize_historical_epochs_from_peer(
            peer, "pinned-peer", "127.0.0.1", 9000))
    assert epochs.latest_set.epoch == 0
    assert archive.epoch_tip_height(0) == -1
