"""Independent BFT proof verification for the one-time Mainnet creator reward.

Each validator pins the same network-genesis manifest out of band and verifies
both the genesis and Mainnet activation certificates against its locally
verified historical validator-set chain. No RPC response or operator callback
is treated as a trust root.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Mapping


from .bft import value_digest
from .commit_sync import verify_commit_certificate_for_members
from .genesis_ceremony import GenesisCeremonyError, verify_genesis_ceremony_certificate
from .crypto import raw_public_key_bytes
import base64


class CreatorRewardVerificationError(ValueError):
    """Creator reward evidence is missing, untrusted, or inconsistent."""


_REQUIRED_GENESIS_FIELDS = {
    "network_id", "genesis_hash", "original_creator_one_id",
    "genesis_command_digest",
}
_HEX_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def certificate_digest(certificate: Mapping[str, Any]) -> str:
    """Digest the certified command, independent of which valid quorum subset is archived."""
    value_hash = certificate.get("value_hash") if isinstance(certificate, Mapping) else None
    if not isinstance(value_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", value_hash):
        raise CreatorRewardVerificationError("certificate has no valid command hash")
    return "sha256:" + value_hash


class MainnetCreatorRewardVerifier:
    """Verify the pinned network genesis and BFT-finalized Mainnet activation.

    trusted_genesis is an operator-pinned configuration object, not data fetched
    from peers. Its genesis certificate digest commits to the original creator
    ONE ID and network genesis hash. The certificate archive is evidence only;
    signatures are checked against EpochTransitionStore's anchored validator
    history on every invocation.
    """

    def __init__(self, certificate_store, epoch_store,
                 trusted_genesis: Mapping[str, Any]):
        if certificate_store is None or epoch_store is None:
            raise ValueError("certificate_store and epoch_store are required")
        if not isinstance(trusted_genesis, Mapping) or set(trusted_genesis) != _REQUIRED_GENESIS_FIELDS:
            raise ValueError("trusted genesis manifest has an invalid schema")
        manifest = dict(trusted_genesis)
        for key in ("network_id", "original_creator_one_id"):
            if not isinstance(manifest[key], str) or not manifest[key].strip():
                raise ValueError("trusted genesis manifest contains an empty " + key)
        for key in ("genesis_hash", "genesis_command_digest"):
            if not isinstance(manifest[key], str) or not _HEX_DIGEST.fullmatch(manifest[key]):
                raise ValueError("trusted genesis manifest contains an invalid " + key)
        self.certificate_store = certificate_store
        self.epoch_store = epoch_store
        self.trusted_genesis = manifest

    def _find_certificate(self, expected_digest: str) -> dict[str, Any]:
        if not isinstance(expected_digest, str) or not _HEX_DIGEST.fullmatch(expected_digest):
            raise CreatorRewardVerificationError("invalid certificate digest")
        database = getattr(self.certificate_store, "database", None)
        if not isinstance(database, (str, Path)):
            raise CreatorRewardVerificationError("certificate archive is unavailable")
        matches = []
        try:
            with sqlite3.connect(str(database)) as db:
                rows = db.execute(
                    "SELECT epoch,height,certificate_json FROM commit_certificates ORDER BY epoch,height"
                ).fetchall()
            for epoch, height, encoded in rows:
                certificate = json.loads(encoded)
                if certificate_digest(certificate) != expected_digest:
                    continue
                members = self.epoch_store.validator_set_for_epoch(epoch)
                verify_commit_certificate_for_members(certificate, members)
                if certificate.get("epoch") != epoch or certificate.get("height") != height:
                    raise CreatorRewardVerificationError("certificate archive index mismatch")
                matches.append(certificate)
        except CreatorRewardVerificationError:
            raise
        except Exception as exc:
            raise CreatorRewardVerificationError("historical BFT certificate verification failed") from exc
        # A certificate digest must resolve to one unique archived consensus slot.
        slots = {(item["epoch"], item["height"], item["value_hash"]) for item in matches}
        if len(slots) != 1 or not matches:
            raise CreatorRewardVerificationError("certificate is missing or ambiguously archived")
        return matches[0]

    def _verify_genesis(self) -> dict[str, Any]:
        manifest = self.trusted_genesis
        certificate = self._find_certificate(manifest["genesis_command_digest"])
        genesis_epoch = self.epoch_store.genesis_set.epoch
        if certificate["epoch"] != genesis_epoch or certificate["height"] != 0:
            raise CreatorRewardVerificationError("network genesis certificate is not at the trusted genesis slot")
        command = certificate.get("value")
        if not isinstance(command, Mapping) or set(command) != {
            "operation", "network_id", "genesis_hash", "original_creator_one_id",
            "ceremony_certificate",
        }:
            raise CreatorRewardVerificationError("network genesis command schema is invalid")
        expected = {
            "operation": "network.genesis",
            "network_id": manifest["network_id"],
            "genesis_hash": manifest["genesis_hash"],
            "original_creator_one_id": manifest["original_creator_one_id"],
            "ceremony_certificate": command.get("ceremony_certificate"),
        }
        if dict(command) != expected:
            raise CreatorRewardVerificationError("network genesis does not match the locally pinned manifest")
        try:
            ceremony = verify_genesis_ceremony_certificate(command["ceremony_certificate"])
            genesis = command["ceremony_certificate"]["genesis"]
        except (GenesisCeremonyError, TypeError, ValueError, KeyError) as exc:
            raise CreatorRewardVerificationError("unanimous Genesis ceremony certificate is invalid") from exc
        members = self.epoch_store.genesis_set
        pinned_validators = {
            validator_id: base64.urlsafe_b64encode(raw_public_key_bytes(public_key)).rstrip(b"=").decode("ascii")
            for validator_id, public_key in sorted(members.validators.items())
        }
        if (ceremony["genesis_hash"] != manifest["genesis_hash"]
                or genesis["network_id"] != manifest["network_id"]
                or genesis["original_creator_one_id"] != manifest["original_creator_one_id"]
                or command["ceremony_certificate"]["initial_validators"] != pinned_validators
                or genesis["validator_fault_tolerance"] != members.fault_tolerance):
            raise CreatorRewardVerificationError("Genesis ceremony differs from the operator-pinned initial validator set")
        return certificate

    def validate_genesis_command(self, command: Mapping[str, Any], epoch: int, height: int) -> bool:
        try:
            if not isinstance(command, Mapping) or set(command) != {
                "operation", "network_id", "genesis_hash", "original_creator_one_id",
                "ceremony_certificate",
            }:
                return False
            self._verify_genesis_ceremony_command(command)
        except Exception:
            return False
        expected = {
            "operation": "network.genesis",
            "network_id": self.trusted_genesis["network_id"],
            "genesis_hash": self.trusted_genesis["genesis_hash"],
            "original_creator_one_id": self.trusted_genesis["original_creator_one_id"],
            "ceremony_certificate": command["ceremony_certificate"],
        }
        return (epoch == self.epoch_store.genesis_set.epoch and height == 0
                and dict(command) == expected
                and "sha256:" + value_digest(command) == self.trusted_genesis["genesis_command_digest"])

    def _verify_genesis_ceremony_command(self, command: Mapping[str, Any]) -> None:
        ceremony = verify_genesis_ceremony_certificate(command["ceremony_certificate"])
        genesis = command["ceremony_certificate"]["genesis"]
        members = self.epoch_store.genesis_set
        pinned_validators = {
            validator_id: base64.urlsafe_b64encode(raw_public_key_bytes(public_key)).rstrip(b"=").decode("ascii")
            for validator_id, public_key in sorted(members.validators.items())
        }
        if (ceremony["genesis_hash"] != self.trusted_genesis["genesis_hash"]
                or genesis["network_id"] != self.trusted_genesis["network_id"]
                or genesis["original_creator_one_id"] != self.trusted_genesis["original_creator_one_id"]
                or command.get("initial_validators", command["ceremony_certificate"]["initial_validators"]) != pinned_validators
                or genesis["validator_fault_tolerance"] != members.fault_tolerance):
            raise CreatorRewardVerificationError("Genesis ceremony differs from trusted validator set")

    def validate_activation_command(self, command: Mapping[str, Any]) -> bool:
        """Validate activation against pinned genesis and reject a second activation."""
        try:
            self._verify_genesis()
            expected = {
                "operation": "network.mainnet.activated",
                "network_id": self.trusted_genesis["network_id"],
                "genesis_hash": self.trusted_genesis["genesis_hash"],
                "original_creator_one_id": self.trusted_genesis["original_creator_one_id"],
            }
            if not isinstance(command, Mapping) or dict(command) != expected:
                return False
            database = getattr(self.certificate_store, "database", None)
            with sqlite3.connect(str(database)) as db:
                rows = db.execute("SELECT certificate_json FROM commit_certificates").fetchall()
            for (encoded,) in rows:
                existing = json.loads(encoded).get("value")
                if isinstance(existing, Mapping) and existing.get("operation") == "network.mainnet.activated":
                    return False
            return True
        except Exception:
            return False
    def verify_payload(self, payload: Mapping[str, Any]) -> bool:
        try:
            if not isinstance(payload, Mapping):
                return False
            if (payload.get("reward_type") != "ORIGINAL_CREATOR_MAINNET"
                    or payload.get("source_id") != "one-common-world:mainnet-creator-reward:v1"
                    or payload.get("beneficiary_role") != "ORIGINAL_CREATOR"
                    or payload.get("amount_atomic") != "10000000000000"
                    or payload.get("registered_coauthor_one_ids") != []
                    or payload.get("beneficiary_one_id") != self.trusted_genesis["original_creator_one_id"]):
                return False

            genesis_certificate = self._verify_genesis()
            activation_digest = payload.get("eligibility_proof_digest")
            if self.activation_certificate_digest() != activation_digest:
                return False
            activation = self._find_certificate(activation_digest)
            if ((activation["epoch"], activation["height"])
                    <= (genesis_certificate["epoch"], genesis_certificate["height"])):
                return False
            command = activation.get("value")
            expected = {
                "operation": "network.mainnet.activated",
                "network_id": self.trusted_genesis["network_id"],
                "genesis_hash": self.trusted_genesis["genesis_hash"],
                "original_creator_one_id": self.trusted_genesis["original_creator_one_id"],
            }
            return isinstance(command, Mapping) and dict(command) == expected
        except Exception:
            return False

    def activation_certificate_digest(self) -> str:
        """Return the digest of the unique finalized Mainnet activation proof."""
        self._verify_genesis()
        database = getattr(self.certificate_store, "database", None)
        if not isinstance(database, (str, Path)):
            raise CreatorRewardVerificationError("certificate archive is unavailable")
        matches = []
        with sqlite3.connect(str(database)) as db:
            rows = db.execute(
                "SELECT epoch,height,certificate_json FROM commit_certificates ORDER BY epoch,height"
            ).fetchall()
        expected = {
            "operation": "network.mainnet.activated",
            "network_id": self.trusted_genesis["network_id"],
            "genesis_hash": self.trusted_genesis["genesis_hash"],
            "original_creator_one_id": self.trusted_genesis["original_creator_one_id"],
        }
        for epoch, height, encoded in rows:
            certificate = json.loads(encoded)
            command = certificate.get("value")
            if not isinstance(command, Mapping) or command.get("operation") != "network.mainnet.activated":
                continue
            members = self.epoch_store.validator_set_for_epoch(epoch)
            verify_commit_certificate_for_members(certificate, members)
            if certificate.get("epoch") != epoch or certificate.get("height") != height:
                raise CreatorRewardVerificationError("activation certificate archive index mismatch")
            if dict(command) != expected:
                raise CreatorRewardVerificationError("conflicting Mainnet activation record")
            if (epoch, height) <= (self.epoch_store.genesis_set.epoch, 0):
                raise CreatorRewardVerificationError("Mainnet activation precedes network genesis")
            matches.append(certificate)
        if len(matches) != 1:
            raise CreatorRewardVerificationError("Mainnet activation must have exactly one finalized certificate")
        return certificate_digest(matches[0])

    def __call__(self, payload: Mapping[str, Any]) -> bool:
        return self.verify_payload(payload)
