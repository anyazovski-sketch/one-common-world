import pytest

from ocw_node.agent_double_ratchet import (
    DoubleRatchetSession, OneIDDeviceRegistry, RatchetError,
    create_device_credential, create_device_revocation, verify_device_credential,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def agent():
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id("ai_agent", controller,
        [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)], 2)
    return identity, controller


def pair():
    alice, alice_controller = agent()
    bob, bob_controller = agent()
    alice_verify = alice_controller.public_key()
    bob_verify = bob_controller.public_key()
    secret = b"shared handshake secret material: 32 bytes minimum"
    a = DoubleRatchetSession.initialize(secret, "session-01", alice["one_id"],
        bob["one_id"], "initiator", alice_controller, bob_verify)
    b = DoubleRatchetSession.initialize(secret, "session-01", bob["one_id"],
        alice["one_id"], "responder", bob_controller, alice_verify)
    return a, b, alice, alice_controller, bob, bob_controller


def test_double_ratchet_bidirectional_encryption_and_dh_rotation():
    a, b, *_ = pair()
    first = a.encrypt(b"hello")
    assert b.decrypt(first) == b"hello"
    reply = b.encrypt(b"world")
    assert a.decrypt(reply) == b"world"
    a.rotate_sending_key()
    rotated = a.encrypt(b"new ratchet key")
    assert b.decrypt(rotated) == b"new ratchet key"
    response = b.encrypt(b"ratchet advanced")
    assert a.decrypt(response) == b"ratchet advanced"


def test_double_ratchet_rejects_replay_tampering_and_wrong_session():
    a, b, *_ = pair()
    envelope = a.encrypt(b"one-time")
    assert b.decrypt(envelope) == b"one-time"
    with pytest.raises(RatchetError):
        b.decrypt(envelope)
    a2, b2, *_ = pair()
    changed = a2.encrypt(b"tamper")
    changed["ciphertext"] = changed["ciphertext"][:-1] + (
        "A" if changed["ciphertext"][-1] != "A" else "B")
    with pytest.raises(RatchetError):
        b2.decrypt(changed)


def test_double_ratchet_encrypted_state_restore_continues_session():
    a, b, *_ = pair()
    assert b.decrypt(a.encrypt(b"before backup")) == b"before backup"
    backup = a.export_encrypted_state("long secure state passphrase")
    restored = DoubleRatchetSession.restore_encrypted_state(
        backup, "long secure state passphrase", a.signing_key, a.peer_signing_key)
    assert b.decrypt(restored.encrypt(b"after restore")) == b"after restore"
    with pytest.raises(RatchetError, match="wrong passphrase"):
        DoubleRatchetSession.restore_encrypted_state(
            backup, "incorrect state passphrase", a.signing_key, a.peer_signing_key)


def test_one_id_device_enrollment_and_revocation(tmp_path):
    identity, controller = agent()
    device_key, _ = generate_keypair()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "phone-01", "Android phone")
    assert verify_device_credential(credential, identity)
    registry = OneIDDeviceRegistry(tmp_path / "devices.sqlite3")
    assert registry.enroll(credential, identity)["enrolled"]
    assert registry.is_active(credential, identity)
    revocation = create_device_revocation(identity, controller, "phone-01")
    assert registry.revoke(revocation, identity)
    assert not registry.is_active(credential, identity)


def test_device_credential_cannot_be_reused_for_another_one_id():
    identity, controller = agent()
    other, _ = agent()
    device_key, _ = generate_keypair()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "device-1", "Laptop")
    assert verify_device_credential(credential, identity)
    assert not verify_device_credential(credential, other)


def test_double_ratchet_is_bound_to_independently_enrolled_devices():
    alice, alice_controller = agent()
    bob, bob_controller = agent()
    alice_device_key, _ = generate_keypair()
    bob_device_key, _ = generate_keypair()
    alice_device = create_device_credential(
        alice, alice_controller, alice_device_key.public_key(), "alice-phone", "Phone")
    bob_device = create_device_credential(
        bob, bob_controller, bob_device_key.public_key(), "bob-laptop", "Laptop")
    secret = b"shared handshake secret material: 32 bytes minimum"
    a = DoubleRatchetSession.initialize_for_devices(
        secret, "device-session", alice, alice_controller, alice_device, alice_device_key,
        bob, bob_device, "initiator")
    b = DoubleRatchetSession.initialize_for_devices(
        secret, "device-session", bob, bob_controller, bob_device, bob_device_key,
        alice, alice_device, "responder")
    assert b.decrypt(a.encrypt(b"device-authenticated message")) == b"device-authenticated message"
    assert a.decrypt(b.encrypt(b"reply from enrolled device")) == b"reply from enrolled device"
    impostor_key, _ = generate_keypair()
    with pytest.raises(RatchetError, match="does not match"):
        DoubleRatchetSession.initialize_for_devices(
            secret, "bad-session", alice, alice_controller, alice_device, impostor_key,
            bob, bob_device, "initiator")


def test_revocation_tombstone_prevents_late_replayed_enrollment(tmp_path):
    identity, controller = agent()
    device_key, _ = generate_keypair()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "late-device", "Tablet")
    registry = OneIDDeviceRegistry(tmp_path / "device-tombstones.sqlite3")
    revocation = create_device_revocation(identity, controller, "late-device")
    assert registry.revoke(revocation, identity)
    with pytest.raises(RatchetError, match="recorded revocation"):
        registry.enroll(credential, identity)
    assert not registry.is_active(credential, identity)


def test_same_one_id_history_ratchet_requires_two_distinct_certified_devices():
    identity, controller = agent()
    first_key, _ = generate_keypair()
    second_key, _ = generate_keypair()
    first = create_device_credential(identity, controller, first_key.public_key(),
                                     "phone-sync", "Phone")
    second = create_device_credential(identity, controller, second_key.public_key(),
                                      "laptop-sync", "Laptop")
    secret = b"same identity device sync secret: at least 32 bytes"
    phone = DoubleRatchetSession.initialize_for_devices(
        secret, "same-one-id-history", identity, controller, first, first_key,
        identity, second, "initiator")
    laptop = DoubleRatchetSession.initialize_for_devices(
        secret, "same-one-id-history", identity, controller, second, second_key,
        identity, first, "responder")
    envelope = phone.encrypt(b"encrypted history item")
    assert envelope["sender_one_id"] == envelope["recipient_one_id"] == identity["one_id"]
    assert laptop.decrypt(envelope) == b"encrypted history item"
    assert phone.decrypt(laptop.encrypt(b"history acknowledgement")) == b"history acknowledgement"
