import pytest

from ocw_node.crypto import generate_keypair
from ocw_node.developer_account import DeveloperAccountError, DeveloperAccountStore
from ocw_node.one_id import create_one_id


def founder_identity():
    controller, _ = generate_keypair()
    guardians = {f"guardian-{i}": generate_keypair()[0] for i in range(3)}
    document = create_one_id(
        "human", controller,
        [(name, key.public_key()) for name, key in guardians.items()],
        recovery_threshold=2, display_name="ONE COMMON WORLD Founder",
    )
    return document


def test_founder_account_authenticates_only_genesis_pinned_creator(tmp_path):
    document = founder_identity()
    store = DeveloperAccountStore(tmp_path / "developer.sqlite3", document["one_id"])
    account = store.create("Old_doomer", "correct horse battery staple 2026!", document)
    assert account["one_id"] == document["one_id"]
    assert account["role"] == "founder_developer"
    assert store.authenticate("Old_doomer", "correct horse battery staple 2026!") == account
    with pytest.raises(DeveloperAccountError, match="invalid login or password"):
        store.authenticate("other-login", "correct horse battery staple 2026!")
    with pytest.raises(DeveloperAccountError, match="invalid login or password"):
        store.authenticate("Old_doomer", "wrong password value")


def test_account_rejects_another_one_id_and_ai_agent(tmp_path):
    founder = founder_identity()
    other = founder_identity()
    store = DeveloperAccountStore(tmp_path / "developer.sqlite3", founder["one_id"])
    with pytest.raises(DeveloperAccountError, match="Genesis-pinned"):
        store.create("creator", "correct horse battery staple 2026!", other)

    controller, _ = generate_keypair()
    guardians = {f"g{i}": generate_keypair()[0] for i in range(3)}
    agent = create_one_id(
        "ai_agent", controller,
        [(name, key.public_key()) for name, key in guardians.items()],
        recovery_threshold=2,
    )
    with pytest.raises(DeveloperAccountError, match="human ONE ID"):
        store.create("creator", "correct horse battery staple 2026!", agent)


def test_account_requires_strong_password_and_single_founder_slot(tmp_path):
    document = founder_identity()
    store = DeveloperAccountStore(tmp_path / "developer.sqlite3", document["one_id"])
    with pytest.raises(DeveloperAccountError, match="14"):
        store.create("creator", "short", document)
    store.create("creator", "correct horse battery staple 2026!", document)
    with pytest.raises(DeveloperAccountError, match="already exists"):
        store.create("founder2", "another secure password 2026!", document)


def test_failed_logins_trigger_temporary_lockout(tmp_path):
    document = founder_identity()
    store = DeveloperAccountStore(tmp_path / "developer.sqlite3", document["one_id"])
    store.create("creator", "correct horse battery staple 2026!", document)
    for _ in range(5):
        with pytest.raises(DeveloperAccountError, match="invalid login or password"):
            store.authenticate("creator", "wrong password value")
    with pytest.raises(DeveloperAccountError, match="temporarily locked"):
        store.authenticate("creator", "correct horse battery staple 2026!")


def test_password_is_not_returned_or_stored_as_plaintext(tmp_path):
    document = founder_identity()
    database = tmp_path / "developer.sqlite3"
    store = DeveloperAccountStore(database, document["one_id"])
    password = "correct horse battery staple 2026!"
    account = store.create("creator", password, document)
    assert password not in repr(account)
    import sqlite3
    with sqlite3.connect(database) as db:
        row = db.execute("SELECT salt,password_hash FROM developer_account").fetchone()
    assert password.encode() not in row[0]
    assert password.encode() not in row[1]
    assert len(row[1]) == 32
