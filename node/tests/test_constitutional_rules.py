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
