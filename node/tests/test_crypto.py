import json
from pathlib import Path

import pytest
import rfc8785

from ocw_node.crypto import (
    DuplicateJSONMemberError,
    OCWCryptoError,
    canonicalize_event,
    generate_keypair,
    private_key_from_seed,
    public_key_from_raw,
    raw_public_key_bytes,
    sign_event,
    strict_json_loads,
    validate_event,
    verify_event,
)

ROOT = Path(__file__).resolve().parents[2]
VECTOR_PATH = ROOT / "tests" / "vectors" / "ed25519-event-vector-001.json"
SCHEMA_PATH = ROOT / "protocol" / "schemas" / "event.schema.json"


def load_vector():
    return json.loads(VECTOR_PATH.read_text(encoding="utf-8"))


def test_published_vector_verifies_and_matches_jcs():
    vector = load_vector()
    event = vector["event_without_signature"]
    seed = bytes.fromhex(vector["private_seed_hex_test_only"])
    private_key = private_key_from_seed(seed)
    public_key = private_key.public_key()

    assert len(raw_public_key_bytes(public_key)) == 32
    assert canonicalize_event(event).decode("utf-8") == vector["canonical_json"]
    assert canonicalize_event(event) == rfc8785.dumps(event)

    signed = sign_event(event, private_key)
    assert signed["signature"]["value"] == vector["signature_base64url_nopad"]
    assert verify_event(signed, public_key)


def test_tampering_with_payload_invalidates_signature():
    vector = load_vector()
    private_key = private_key_from_seed(
        bytes.fromhex(vector["private_seed_hex_test_only"])
    )
    signed = sign_event(vector["event_without_signature"], private_key)
    signed["payload"]["display_name"] = "Changed Participant"
    assert not verify_event(signed, private_key.public_key())


def test_wrong_public_key_does_not_verify():
    vector = load_vector()
    private_key = private_key_from_seed(
        bytes.fromhex(vector["private_seed_hex_test_only"])
    )
    signed = sign_event(vector["event_without_signature"], private_key)
    _, other_public_key = generate_keypair()
    assert not verify_event(signed, other_public_key)


def test_signature_field_is_excluded_from_canonicalization():
    event = {"event_id": "e1", "payload": {"x": 1}}
    with_signature = {**event, "signature": {"value": "ignored"}}
    assert canonicalize_event(event) == canonicalize_event(with_signature)


def test_duplicate_json_members_are_rejected():
    with pytest.raises(DuplicateJSONMemberError):
        strict_json_loads('{"role":"user","role":"admin"}')


def test_jcs_numbers_and_unsafe_integers():
    assert canonicalize_event({"amount": 1.25}) == b'{"amount":1.25}'
    with pytest.raises(OCWCryptoError):
        canonicalize_event({"amount": 2**53})


def test_malformed_signature_encoding_is_rejected():
    vector = load_vector()
    private_key = private_key_from_seed(
        bytes.fromhex(vector["private_seed_hex_test_only"])
    )
    signed = sign_event(vector["event_without_signature"], private_key)
    signed["signature"]["value"] = "!" * 86
    with pytest.raises(OCWCryptoError):
        verify_event(signed, private_key.public_key())


def test_event_schema_accepts_signed_vector_event():
    vector = load_vector()
    private_key = private_key_from_seed(
        bytes.fromhex(vector["private_seed_hex_test_only"])
    )
    signed = sign_event(vector["event_without_signature"], private_key)
    validate_event(signed, SCHEMA_PATH)


def test_event_schema_rejects_missing_required_field():
    vector = load_vector()
    private_key = private_key_from_seed(
        bytes.fromhex(vector["private_seed_hex_test_only"])
    )
    signed = sign_event(vector["event_without_signature"], private_key)
    del signed["issuer"]
    with pytest.raises(OCWCryptoError, match="schema validation failed"):
        validate_event(signed, SCHEMA_PATH)


def test_generated_keypair_signs_and_verifies():
    private_key, public_key = generate_keypair()
    event = {
        "protocol": "ocw",
        "protocol_version": "0.1.0",
        "event_id": "evt-local-001",
        "event_type": "profile.updated",
        "issuer": "one:local-test",
        "created_at": "2026-12-12T12:00:00Z",
        "key_id": "key-local-001",
        "payload": {"display_name": "Local Test"},
    }
    signed = sign_event(event, private_key)
    assert verify_event(signed, public_key)
    assert raw_public_key_bytes(public_key) == raw_public_key_bytes(
        private_key.public_key()
    )

def test_default_schema_path_resolves_from_installed_package():
    vector = load_vector()
    private_key = private_key_from_seed(
        bytes.fromhex(vector["private_seed_hex_test_only"])
    )
    signed = sign_event(vector["event_without_signature"], private_key)
    # This test is run from the repository checkout; the default lookup must
    # resolve to the repository protocol schema directory.
    validate_event(signed)
