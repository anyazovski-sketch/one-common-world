import pytest

from ocw_node.bft import BFTStateMachine, verify_message
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.validator_security import (
    OPERATOR_ATTESTATION_DOMAIN,
    CallbackEd25519Signer,
    EpochActivationJournal,
    ValidatorOperatorAttestation,
    ValidatorSecurityError,
    validate_operator_topology,
)


def test_external_signer_keeps_private_key_outside_bft_and_signs_valid_messages(tmp_path):
    private_key, _ = generate_keypair()
    signer = CallbackEd25519Signer(
        private_key.public_key(),
        lambda message: private_key.sign(message),
        key_handle_id="pkcs11://slot-1/object-42",
        custody_backend="pkcs11",
    )
    members = ValidatorSet(4, {"validator-a": private_key.public_key()}, 0)
    engine = BFTStateMachine("validator-a", signer, members, tmp_path / "external-signer.sqlite")
    outbound = engine.propose(0, {"operation": "hardware-backed-signing"})
    proposal = outbound[0]
    assert verify_message(proposal, members)
    assert signer.public_key() == private_key.public_key()


def test_external_signer_rejects_bad_callback_signature():
    private_key, _ = generate_keypair()
    signer = CallbackEd25519Signer(
        private_key.public_key(),
        lambda message: b"0" * 64,
        key_handle_id="kms://key/one",
        custody_backend="cloud-kms",
    )
    with pytest.raises(ValidatorSecurityError, match="does not match"):
        signer.sign(b"test")


def test_operator_topology_requires_distinct_signed_operator_and_failure_domains():
    validator_keys = {name: generate_keypair()[0] for name in ("v0", "v1", "v2", "v3")}
    members = ValidatorSet(9, {name: key.public_key() for name, key in validator_keys.items()}, 1)
    operator_keys = {f"operator-{i}": generate_keypair()[0] for i in range(4)}
    attestations = {}
    signatures = {}
    for i, validator_id in enumerate(sorted(members.validators)):
        attestation = ValidatorOperatorAttestation(
            validator_id=validator_id,
            operator_id=f"operator-{i}",
            failure_domain=f"region-{i}",
            custody_backend="hsm",
            key_handle_id=f"hsm-key-{i}",
        )
        attestations[validator_id] = attestation
        statement = (f"{validator_id}\\n{attestation.operator_id}\\n{attestation.failure_domain}\\n"
                     f"{attestation.custody_backend}\\n{attestation.key_handle_id}").encode()
        signatures[validator_id] = operator_keys[attestation.operator_id].sign(
            OPERATOR_ATTESTATION_DOMAIN + statement
        )
    report = validate_operator_topology(members, attestations,
        {name: key.public_key() for name, key in operator_keys.items()}, signatures)
    assert report["status"] == "declared_topology_verified"
    assert report["distinct_operator_count"] == 4
    assert report["physical_independence_proven"] is False
    assert report["audit_required"] is True


def test_operator_topology_rejects_shared_operator_even_with_valid_signatures():
    validator_keys = {name: generate_keypair()[0] for name in ("v0", "v1", "v2", "v3")}
    members = ValidatorSet(10, {name: key.public_key() for name, key in validator_keys.items()}, 1)
    shared_operator_key, _ = generate_keypair()
    operator_keys = {"same-operator": shared_operator_key}
    attestations = {}
    signatures = {}
    for i, validator_id in enumerate(sorted(members.validators)):
        attestation = ValidatorOperatorAttestation(
            validator_id, "same-operator", f"region-{i}", "pkcs11", f"key-{i}"
        )
        attestations[validator_id] = attestation
        statement = (f"{validator_id}\\n{attestation.operator_id}\\n{attestation.failure_domain}\\n"
                     f"{attestation.custody_backend}\\n{attestation.key_handle_id}").encode()
        signatures[validator_id] = shared_operator_key.sign(OPERATOR_ATTESTATION_DOMAIN + statement)
    with pytest.raises(ValidatorSecurityError, match="share an operator"):
        validate_operator_topology(members, attestations,
            {"same-operator": shared_operator_key.public_key()}, signatures)


def test_software_key_custody_is_not_accepted_as_production_attestation():
    private_key, _ = generate_keypair()
    with pytest.raises(ValidatorSecurityError, match="not hardware-backed"):
        CallbackEd25519Signer(
            private_key.public_key(), private_key.sign,
            key_handle_id="local-file-key", custody_backend="software"
        )



def test_epoch_activation_journal_exposes_pending_crash_recovery_state(tmp_path):
    journal = EpochActivationJournal(str(tmp_path / "activation.sqlite"))
    journal.prepare(5, "a" * 64)
    assert journal.status(5) == {
        "epoch": 5, "validator_set_hash": "a" * 64, "phase": "PREPARED"
    }
    assert journal.pending() == {
        "epoch": 5, "validator_set_hash": "a" * 64, "phase": "PREPARED"
    }
    # Replaying PREPARED is idempotent and remains an explicit recovery obligation.
    journal.prepare(5, "a" * 64)
    assert journal.status(5)["phase"] == "PREPARED"
    journal.mark_active(5, "a" * 64)
    assert journal.status(5)["phase"] == "ACTIVE"
    with pytest.raises(ValidatorSecurityError, match="conflicting activation"):
        journal.prepare(5, "b" * 64)


def test_epoch_activation_journal_refuses_active_without_matching_prepare(tmp_path):
    journal = EpochActivationJournal(str(tmp_path / "activation.sqlite"))
    with pytest.raises(ValidatorSecurityError, match="PREPARED"):
        journal.mark_active(6, "c" * 64)



def test_pending_activation_journal_blocks_bft_signing_until_reconciled(tmp_path):
    private_key, _ = generate_keypair()
    members = ValidatorSet(15, {"validator-a": private_key.public_key()}, 0)
    journal = EpochActivationJournal(str(tmp_path / "activation.sqlite"))
    journal.prepare(15, "d" * 64)
    engine = BFTStateMachine("validator-a", private_key, members, tmp_path / "bft.sqlite")
    engine.admission_gate = journal.require_no_pending
    with pytest.raises(ValidatorSecurityError, match="activation is incomplete"):
        engine.propose(0, {"operation": "must-remain-quarantined"})
    journal.mark_active(15, "d" * 64)
    assert engine.propose(0, {"operation": "allowed-after-reconciliation"})
