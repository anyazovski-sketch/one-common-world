import pytest

from ocw_node.constitutional_rules import (
    ConstitutionalRulesEngine, RulesEngineError, apply_patch, default_ruleset,
    ruleset_hash, validate_ruleset,
)


def test_genesis_ruleset_is_deterministic_and_valid():
    rules = default_ruleset()
    assert validate_ruleset(rules) == rules
    assert ruleset_hash(rules) == ruleset_hash(dict(rules))


def test_patch_is_allow_listed_and_preserves_validator_safety():
    changed = apply_patch(default_ruleset(), {
        "governance.quorum": {"numerator": 2, "denominator": 3},
        "governance.vote_duration_seconds": 86400,
    })
    assert changed["revision"] == 2
    assert changed["rules"]["governance"]["quorum"] == {"numerator": 2, "denominator": 3}
    with pytest.raises(RulesEngineError):
        apply_patch(default_ruleset(), {"validators.transition_quorum": "f+1"})
    with pytest.raises(RulesEngineError):
        apply_patch(default_ruleset(), {"governance.approval": {"numerator": 1, "denominator": 2}})


def test_activation_requires_verified_accepted_amendment_and_is_append_only(tmp_path):
    verified = []
    def verify(bundle):
        verified.append(bundle["proposal"]["proposal_id"])
        return True

    engine = ConstitutionalRulesEngine(tmp_path / "rules.sqlite3", default_ruleset(), verify)
    bundle = {
        "state": "accepted",
        "proposal": {"proposal_id": "p-1", "kind": "constitution_amendment",
                     "payload": {"rules_patch": {"governance.quorum": {"numerator": 3, "denominator": 4}}}},
        "decision": {"state": "accepted"},
    }
    command = engine.activation_command(bundle)
    assert engine.verify_command(command)
    assert engine.apply_consensus_command(0, 10, command)
    assert engine.active_revision == 2
    assert engine.active_hash == command["ruleset_hash"]
    assert not engine.apply_consensus_command(0, 10, command)
    assert verified


def test_activation_rejects_stale_parent_and_tampered_rules(tmp_path):
    engine = ConstitutionalRulesEngine(tmp_path / "rules.sqlite3", default_ruleset(), lambda bundle: True)
    bundle = {
        "state": "accepted",
        "proposal": {"proposal_id": "p-1", "kind": "constitution_amendment",
                     "payload": {"rules_patch": {"governance.quorum": {"numerator": 3, "denominator": 4}}}},
        "decision": {"state": "accepted"},
    }
    command = engine.activation_command(bundle)
    bad = dict(command, previous_ruleset_hash="0" * 64)
    with pytest.raises(RulesEngineError):
        engine.verify_command(bad)
    bad = dict(command, ruleset=dict(command["ruleset"], revision=9))
    with pytest.raises(RulesEngineError):
        engine.verify_command(bad)



def test_checkpoint_resolves_only_the_ruleset_active_at_that_height(tmp_path):
    engine = ConstitutionalRulesEngine(tmp_path / "rules.sqlite3", default_ruleset(), lambda bundle: True)
    genesis_hash = engine.active_hash
    bundle = {
        "state": "accepted",
        "proposal": {"proposal_id": "p-height", "kind": "constitution_amendment",
                     "payload": {"rules_patch": {"governance.quorum": {"numerator": 3, "denominator": 4}}}},
        "decision": {"state": "accepted"},
    }
    command = engine.activation_command(bundle)
    assert engine.apply_consensus_command(2, 50, command)
    assert engine.hash_at(2, 49) == genesis_hash
    assert engine.hash_at(2, 50) == command["ruleset_hash"]
    assert engine.hash_at(3, 0) == command["ruleset_hash"]
    with pytest.raises(RulesEngineError):
        engine.verify_checkpoint_ruleset(2, 49, command["ruleset_hash"])
    assert engine.verify_checkpoint_ruleset(2, 50, command["ruleset_hash"])


def test_ruleset_genesis_mismatch_is_rejected(tmp_path):
    database = tmp_path / "rules.sqlite3"
    ConstitutionalRulesEngine(database, default_ruleset(), lambda bundle: True)
    changed = default_ruleset()
    changed["rules"]["governance"]["quorum"] = {"numerator": 2, "denominator": 3}
    with pytest.raises(RulesEngineError, match="trust anchor"):
        ConstitutionalRulesEngine(database, changed, lambda bundle: True)



def test_certified_ruleset_history_bootstraps_from_trusted_genesis_and_is_idempotent(tmp_path):
    source = ConstitutionalRulesEngine(tmp_path / "source.sqlite3", default_ruleset(), lambda bundle: True)
    bundle = {
        "state": "accepted",
        "proposal": {"proposal_id": "p-bootstrap", "kind": "constitution_amendment",
                     "payload": {"rules_patch": {"governance.quorum": {"numerator": 3, "denominator": 4}}}},
        "decision": {"state": "accepted"},
    }
    command = source.activation_command(bundle)
    assert source.apply_consensus_command(0, 17, command)
    record = source.history()[1]
    assert record["activation_command"] == command

    certificate = {
        "protocol": "ocw-commit-certificate", "protocol_version": "0.1.0",
        "epoch": 0, "height": 17, "view": 0,
        "value_hash": "a" * 64, "value": command,
        "prepare_qc": [], "commit_qc": [],
    }
    package = {
        "protocol": "ocw-ruleset-history", "protocol_version": "0.1.0",
        "genesis_hash": source.history()[0]["ruleset_hash"],
        "start_revision": 1, "head_revision": 2, "head_hash": command["ruleset_hash"],
        "has_more": False,
        "activations": [{"epoch": 0, "height": 17, "commit_certificate": certificate}],
    }
    target = ConstitutionalRulesEngine(tmp_path / "target.sqlite3", default_ruleset(), lambda bundle: True)
    assert target.import_certified_history(package, lambda cert: True) == 1
    assert target.active_hash == command["ruleset_hash"]
    assert target.import_certified_history(package, lambda cert: True) == 0


def test_certified_ruleset_history_rejects_wrong_genesis_and_missing_certificate(tmp_path):
    target = ConstitutionalRulesEngine(tmp_path / "target.sqlite3", default_ruleset(), lambda bundle: True)
    wrong = {
        "protocol": "ocw-ruleset-history", "protocol_version": "0.1.0",
        "genesis_hash": "0" * 64, "start_revision": 1, "head_revision": 1,
        "head_hash": "1" * 64, "has_more": False, "activations": [],
    }
    with pytest.raises(RulesEngineError, match="genesis anchor"):
        target.import_certified_history(wrong, lambda cert: True)
    empty = {
        "protocol": "ocw-ruleset-history", "protocol_version": "0.1.0",
        "genesis_hash": target.history()[0]["ruleset_hash"],
        "start_revision": 1, "head_revision": 1, "head_hash": target.active_hash,
        "has_more": False,
        "activations": [{"epoch": 0, "height": 1, "commit_certificate": None}],
    }
    with pytest.raises(RulesEngineError, match="valid historical BFT"):
        target.import_certified_history(empty, lambda cert: True)



def test_ruleset_activation_positions_must_strictly_increase(tmp_path):
    engine = ConstitutionalRulesEngine(tmp_path / "rules.sqlite3", default_ruleset(), lambda bundle: True)
    first_bundle = {
        "state": "accepted",
        "proposal": {"proposal_id": "p-first", "kind": "constitution_amendment",
                     "payload": {"rules_patch": {"governance.quorum": {"numerator": 3, "denominator": 4}}}},
        "decision": {"state": "accepted"},
    }
    first = engine.activation_command(first_bundle)
    assert engine.apply_consensus_command(0, 20, first)
    second_bundle = {
        "state": "accepted",
        "proposal": {"proposal_id": "p-second", "kind": "constitution_amendment",
                     "payload": {"rules_patch": {"governance.quorum": {"numerator": 2, "denominator": 3}}}},
        "decision": {"state": "accepted"},
    }
    second = engine.activation_command(second_bundle)
    with pytest.raises(RulesEngineError, match="after the previous activation"):
        engine.apply_consensus_command(0, 20, second)



def test_bootstrap_readiness_is_invalidated_on_restart_and_tracks_finalized_activation(tmp_path):
    database = tmp_path / "rules.sqlite3"
    engine = ConstitutionalRulesEngine(database, default_ruleset(), lambda bundle: True)
    genesis_hash = engine.active_hash
    engine.mark_bootstrap_verified(1, genesis_hash)
    assert engine.bootstrap_verified

    bundle = {
        "state": "accepted",
        "proposal": {"proposal_id": "p-readiness", "kind": "constitution_amendment",
                     "payload": {"rules_patch": {"governance.quorum": {"numerator": 3, "denominator": 4}}}},
        "decision": {"state": "accepted"},
    }
    command = engine.activation_command(bundle)
    assert engine.apply_consensus_command(0, 40, command)
    assert engine.bootstrap_verified

    restarted = ConstitutionalRulesEngine(database, default_ruleset(), lambda bundle: True)
    assert not restarted.bootstrap_verified
