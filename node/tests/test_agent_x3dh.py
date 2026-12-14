import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ocw_node.agent_x3dh import (
    PrekeyError, create_prekey_bundle, initiate_prekey_handshake,
    respond_prekey_handshake, verify_prekey_bundle,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def participant(label):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id("human", controller,
        [(f"{label}-guardian-{i}", key.public_key()) for i, key in enumerate(guardians)], 2)
    identity_dh = X25519PrivateKey.generate()
    return identity, controller, identity_dh


def test_signed_prekey_bundle_and_x3dh_agree():
    alice, alice_sign, alice_ik = participant("alice")
    bob, bob_sign, bob_ik = participant("bob")
    bob_spk = X25519PrivateKey.generate()
    bob_opk = X25519PrivateKey.generate()
    bundle = create_prekey_bundle(bob, bob_sign, bob_ik, bob_spk,
                                  {"opk-1": bob_opk})
    assert verify_prekey_bundle(bundle, bob)

    transcript, alice_secret, _ = initiate_prekey_handshake(
        alice, alice_sign, alice_ik, bob, bundle, "session-001", "opk-1")
    bob_secret = respond_prekey_handshake(
        transcript, bob, bob_spk, bob_ik, {"opk-1": bob_opk}, alice, bundle)
    assert alice_secret == bob_secret


def test_prekey_bundle_tampering_and_wrong_identity_fail():
    bob, bob_sign, bob_ik = participant("bob")
    other, _, _ = participant("other")
    bundle = create_prekey_bundle(bob, bob_sign, bob_ik)
    assert not verify_prekey_bundle(bundle, other)
    changed = dict(bundle)
    changed["identity_key"] = create_prekey_bundle(
        bob, bob_sign, X25519PrivateKey.generate())["identity_key"]
    assert not verify_prekey_bundle(changed, bob)


def test_handshake_signature_and_consumed_one_time_prekey_fail():
    alice, alice_sign, alice_ik = participant("alice")
    bob, bob_sign, bob_ik = participant("bob")
    spk, opk = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    bundle = create_prekey_bundle(bob, bob_sign, bob_ik, spk, {"once": opk})
    transcript, _, _ = initiate_prekey_handshake(
        alice, alice_sign, alice_ik, bob, bundle, "session-002", "once")
    changed = dict(transcript)
    changed["initiator_ephemeral_key"] = transcript["initiator_identity_key"]
    with pytest.raises(PrekeyError):
        respond_prekey_handshake(changed, bob, spk, bob_ik, {"once": opk}, alice, bundle)
    with pytest.raises(PrekeyError, match="already consumed"):
        respond_prekey_handshake(transcript, bob, spk, bob_ik, {}, alice, bundle)
