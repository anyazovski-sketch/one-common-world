import pytest

from ocw_node.agent_device_registry import BFTDeviceRegistry, DeviceRegistryError
from ocw_node.agent_double_ratchet import (
    create_device_credential, create_device_revocation,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


class IdentityRegistry:
    def __init__(self, identity):
        self.identity = identity

    def get_current(self, one_id):
        return self.identity if one_id == self.identity["one_id"] else None


def make_identity():
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id("ai_agent", controller,
        [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)], 2)
    return identity, controller


def digest(command):
    import hashlib
    import rfc8785
    return hashlib.sha256(rfc8785.dumps(command)).hexdigest()


def test_device_enrollment_is_inactive_until_bft_apply(tmp_path):
    identity, controller = make_identity()
    device_key, _ = generate_keypair()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "phone-a", "Phone")
    registry = BFTDeviceRegistry(tmp_path / "device-bft.sqlite3", IdentityRegistry(identity))
    command = {"operation": "identity.device.enroll",
               "identity_document": identity, "credential": credential}
    value_hash = digest(command)
    registry.validate_consensus_command(0, 1, command, value_hash)
    assert registry.status(identity["one_id"], "phone-a")["status"] == "not_registered"
    assert registry.apply_consensus_command(0, 1, command, value_hash)
    assert registry.status(identity["one_id"], "phone-a")["status"] == "active"
    assert not registry.apply_consensus_command(0, 1, command, value_hash)


def test_device_revocation_is_bft_finalized_and_prevents_reenrollment(tmp_path):
    identity, controller = make_identity()
    device_key, _ = generate_keypair()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "phone-b", "Phone")
    revocation = create_device_revocation(identity, controller, "phone-b")
    registry = BFTDeviceRegistry(tmp_path / "device-revoke.sqlite3", IdentityRegistry(identity))
    enroll = {"operation": "identity.device.enroll",
              "identity_document": identity, "credential": credential}
    revoke = {"operation": "identity.device.revoke",
              "identity_document": identity, "revocation": revocation}
    registry.apply_consensus_command(0, 1, enroll, digest(enroll))
    registry.validate_consensus_command(0, 2, revoke, digest(revoke))
    registry.apply_consensus_command(0, 2, revoke, digest(revoke))
    assert registry.status(identity["one_id"], "phone-b")["status"] == "revoked"
    with pytest.raises(DeviceRegistryError, match="revoked device"):
        registry.validate_consensus_command(0, 3, enroll, digest(enroll))


def test_device_revocation_tombstone_prevents_delayed_enrollment(tmp_path):
    identity, controller = make_identity()
    device_key, _ = generate_keypair()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "tablet-late", "Tablet")
    revocation = create_device_revocation(identity, controller, "tablet-late")
    registry = BFTDeviceRegistry(tmp_path / "device-tombstone.sqlite3", IdentityRegistry(identity))
    revoke = {"operation": "identity.device.revoke",
              "identity_document": identity, "revocation": revocation}
    enroll = {"operation": "identity.device.enroll",
              "identity_document": identity, "credential": credential}
    registry.apply_consensus_command(0, 1, revoke, digest(revoke))
    with pytest.raises(DeviceRegistryError, match="revoked device"):
        registry.validate_consensus_command(0, 2, enroll, digest(enroll))


def test_device_registry_rejects_stale_identity_and_conflicting_bft_position(tmp_path):
    identity, controller = make_identity()
    device_key, _ = generate_keypair()
    credential = create_device_credential(
        identity, controller, device_key.public_key(), "laptop", "Laptop")
    registry = BFTDeviceRegistry(tmp_path / "device-conflict.sqlite3", IdentityRegistry(identity))
    command = {"operation": "identity.device.enroll",
               "identity_document": identity, "credential": credential}
    value_hash = digest(command)
    registry.apply_consensus_command(0, 4, command, value_hash)
    changed = dict(command)
    changed["credential"] = dict(credential, label="Modified")
    with pytest.raises(DeviceRegistryError, match="conflicting device command"):
        registry.apply_consensus_command(0, 4, changed, digest(changed))
    stale_identity, _ = make_identity()
    stale = dict(command, identity_document=stale_identity)
    with pytest.raises(DeviceRegistryError, match="current BFT-registered"):
        registry.validate_consensus_command(0, 5, stale, digest(stale))


def test_list_active_devices_returns_only_bft_finalized_public_credentials(tmp_path):
    identity, controller = make_identity()
    active_key, _ = generate_keypair()
    revoked_key, _ = generate_keypair()
    active = create_device_credential(
        identity, controller, active_key.public_key(), "active-phone", "Phone")
    revoked = create_device_credential(
        identity, controller, revoked_key.public_key(), "revoked-tablet", "Tablet")
    registry = BFTDeviceRegistry(tmp_path / "device-list.sqlite3", IdentityRegistry(identity))
    enroll_active = {"operation": "identity.device.enroll",
                     "identity_document": identity, "credential": active}
    enroll_revoked = {"operation": "identity.device.enroll",
                      "identity_document": identity, "credential": revoked}
    registry.apply_consensus_command(0, 1, enroll_active, digest(enroll_active))
    registry.apply_consensus_command(0, 2, enroll_revoked, digest(enroll_revoked))
    revocation = create_device_revocation(identity, controller, "revoked-tablet")
    revoke = {"operation": "identity.device.revoke",
              "identity_document": identity, "revocation": revocation}
    registry.apply_consensus_command(0, 3, revoke, digest(revoke))
    listed = registry.list_active(identity["one_id"])
    assert len(listed) == 1
    assert listed[0]["device_id"] == "active-phone"
    assert listed[0]["credential"] == active
    assert listed[0]["status"] == "active"
