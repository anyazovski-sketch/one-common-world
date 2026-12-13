import pytest

from ocw_node.agent_e2ee import (
    AgentMessagingError, create_messaging_key_bundle, decrypt_agent_message,
    encrypt_agent_message, encrypt_private_key_backup, decrypt_private_key_backup,
    verify_messaging_key_bundle,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def make_agent():
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id("ai_agent", controller,
        [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)], 2)
    return identity, controller


def test_end_to_end_encryption_round_trip_and_relay_cannot_read_plaintext():
    sender, sender_key = make_agent()
    recipient, recipient_key = make_agent()
    bundle, encryption_private = create_messaging_key_bundle(recipient, recipient_key)
    assert verify_messaging_key_bundle(bundle, recipient)
    envelope = encrypt_agent_message(
        b"private agent-to-agent message", sender, sender_key, bundle, recipient,
        "conversation:alpha", 1, "message-1")
    assert b"private agent-to-agent message" not in repr(envelope).encode()
    assert decrypt_agent_message(envelope, sender, recipient, bundle, encryption_private) == (
        b"private agent-to-agent message")


def test_tampering_wrong_recipient_and_wrong_key_are_rejected():
    sender, sender_key = make_agent()
    recipient, recipient_key = make_agent()
    other, _ = make_agent()
    bundle, private = create_messaging_key_bundle(recipient, recipient_key)
    envelope = encrypt_agent_message(b"secret", sender, sender_key, bundle, recipient, "s", 1, "k")
    changed = dict(envelope)
    changed["ciphertext"] = envelope["ciphertext"][:-1] + ("A" if envelope["ciphertext"][-1] != "A" else "B")
    with pytest.raises(AgentMessagingError):
        decrypt_agent_message(changed, sender, recipient, bundle, private)
    with pytest.raises(AgentMessagingError, match="identity binding"):
        decrypt_agent_message(envelope, sender, other, bundle, private)
    _, wrong_private = create_messaging_key_bundle(recipient, recipient_key, revision=2)
    with pytest.raises(AgentMessagingError):
        decrypt_agent_message(envelope, sender, recipient, bundle, wrong_private)


def test_invalid_recipient_key_bundle_and_sender_signature_are_rejected():
    sender, sender_key = make_agent()
    recipient, recipient_key = make_agent()
    bundle, private = create_messaging_key_bundle(recipient, recipient_key)
    invalid_bundle = dict(bundle)
    invalid_bundle["public_key"] = bundle["public_key"][:-1] + ("A" if bundle["public_key"][-1] != "A" else "B")
    assert not verify_messaging_key_bundle(invalid_bundle, recipient)
    envelope = encrypt_agent_message(b"secret", sender, sender_key, bundle, recipient, "s", 1, "k")
    envelope["sender_signature"] = "invalid"
    with pytest.raises(AgentMessagingError):
        decrypt_agent_message(envelope, sender, recipient, bundle, private)


def test_private_key_backup_round_trip_and_wrong_passphrase_rejected():
    identity, controller = make_agent()
    bundle, private = create_messaging_key_bundle(identity, controller)
    backup = encrypt_private_key_backup(private, "correct horse battery staple")
    restored = decrypt_private_key_backup(backup, "correct horse battery staple")
    assert restored.public_key().public_bytes_raw() == private.public_key().public_bytes_raw()
    with pytest.raises(AgentMessagingError, match="wrong passphrase"):
        decrypt_private_key_backup(backup, "this is a wrong passphrase")
