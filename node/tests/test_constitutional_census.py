import pytest

from ocw_node.constitutional_census import (
    CensusError, census_root, create_inclusion_proof, verify_inclusion_proof,
)


def test_census_merkle_membership_roundtrip():
    entries = [
        {"one_id": "one:a", "revision": 1, "document_hash": "a" * 64, "eligibility": "eligible"},
        {"one_id": "one:b", "revision": 3, "document_hash": "b" * 64, "eligibility": "eligible"},
        {"one_id": "one:c", "revision": 1, "document_hash": "c" * 64, "eligibility": "eligible"},
    ]
    root = census_root(entries)
    for index, entry in enumerate(entries):
        proof = create_inclusion_proof(entries, index)
        assert verify_inclusion_proof(entry, proof, root)


def test_census_rejects_tampered_entry_and_proof():
    entries = [
        {"one_id": "one:a", "revision": 1, "document_hash": "a" * 64, "eligibility": "eligible"},
        {"one_id": "one:b", "revision": 1, "document_hash": "b" * 64, "eligibility": "eligible"},
    ]
    proof = create_inclusion_proof(entries, 0)
    changed = dict(entries[0], revision=2)
    with pytest.raises(CensusError):
        verify_inclusion_proof(changed, proof, census_root(entries))
    bad_proof = dict(proof, count=3)
    with pytest.raises(CensusError):
        verify_inclusion_proof(entries[0], bad_proof, census_root(entries))


def test_census_rejects_wrong_proof_direction_and_index():
    entries = [
        {"one_id": "one:a", "revision": 1, "document_hash": "a" * 64, "eligibility": "eligible"},
        {"one_id": "one:b", "revision": 1, "document_hash": "b" * 64, "eligibility": "eligible"},
    ]
    proof = create_inclusion_proof(entries, 0)
    proof["siblings"][0]["side"] = "left"
    with pytest.raises(CensusError):
        verify_inclusion_proof(entries[0], proof, census_root(entries))
    with pytest.raises(CensusError):
        create_inclusion_proof(entries, 2)


def test_empty_census_has_stable_domain_separated_root():
    assert census_root([]) == census_root([])
    assert len(census_root([])) == 64
