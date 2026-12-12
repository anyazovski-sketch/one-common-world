import asyncio

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.epoch_transition import EpochTransitionStore
from ocw_node.governance import GovernanceStore
from ocw_node.constitutional_rules import ConstitutionalRulesEngine, RulesEngineError, default_ruleset
from ocw_node.p2p import P2PNode, node_id_for_key


class CensusStub:
    def __init__(self, rules_engine):
        self.rules_engine = rules_engine


def _governance(tmp_path, name, registry, rules):
    census = CensusStub(rules)
    active = rules.active()["rules"]["governance"]
    return GovernanceStore(
        tmp_path / f"{name}-governance.sqlite",
        registry,
        quorum_numerator=active["quorum"]["numerator"],
        quorum_denominator=active["quorum"]["denominator"],
        approval_numerator=active["approval"]["numerator"],
        approval_denominator=active["approval"]["denominator"],
        census_manager=census,
        rules_engine=rules,
    )


def test_ruleset_bootstrap_requires_active_validator_quorum_and_pinned_identity_keys(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        joining_key, _ = generate_keypair()
        joining_id = node_id_for_key(joining_key.public_key())
        members = ValidatorSet(7, {name: key.public_key() for name, key in keys.items()}, 1)
        addresses = {}
        nodes = {}
        for name, key in keys.items():
            rules = ConstitutionalRulesEngine(
                tmp_path / f"{name}-rules.sqlite", default_ruleset(), lambda bundle: True)
            registry = SQLiteRegistry(tmp_path / f"{name}-registry.sqlite")
            governance = _governance(tmp_path, name, registry, rules)
            epoch_store = EpochTransitionStore(tmp_path / f"{name}-epochs.sqlite", members)
            engine = BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
            trusted_inbound = {joining_id: joining_key.public_key()}
            node = P2PNode(
                key, trusted_inbound, registry, tmp_path / f"{name}-p2p.sqlite",
                consensus_engine=engine, epoch_store=epoch_store,
                governance_store=governance, rules_engine=rules,
            )
            addresses[name] = node
            nodes[name] = node

        for name, node in nodes.items():
            host, port = await node.start("127.0.0.1", 0)
            addresses[name] = (host, port)

        joining_registry = SQLiteRegistry(tmp_path / "joining-registry.sqlite")
        joining_rules = ConstitutionalRulesEngine(
            tmp_path / "joining-rules.sqlite", default_ruleset(), lambda bundle: True)
        joining_governance = _governance(tmp_path, "joining", joining_registry, joining_rules)
        joining_epoch_store = EpochTransitionStore(tmp_path / "joining-epochs.sqlite", members)
        trusted = {node_id_for_key(key.public_key()): key.public_key() for key in keys.values()}
        peers = {name: addresses[name] for name in keys}
        joining = P2PNode(
            joining_key, trusted, joining_registry, tmp_path / "joining-p2p.sqlite",
            consensus_peers=peers, epoch_store=joining_epoch_store,
            governance_store=joining_governance, rules_engine=joining_rules,
        )
        seed_id = node_id_for_key(keys["v0"].public_key())
        try:
            with pytest.raises(RulesEngineError, match="not been confirmed"):
                joining_governance.start_voting("proposal-before-bootstrap")
            assert await joining.synchronize_ruleset_history_from_peer(
                seed_id, *addresses["v0"]) == 0
            assert joining_rules.active_revision == 1
            assert joining_rules.bootstrap_verified
        finally:
            await joining.close()
            for node in nodes.values():
                await node.close()

    asyncio.run(scenario())
