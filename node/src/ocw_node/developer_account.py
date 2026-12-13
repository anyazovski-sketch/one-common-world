"""Local developer login bound to the genesis-pinned creator ONE ID.

Passwords are scrypt-hashed and never stored or returned. This module is a
local authentication adapter; it does not claim to be a distributed account
registry or a production web session service.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any, Mapping

from .one_id import verify_one_id

_LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
_SCRYPT_N = 1 << 15
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_MAX_FAILED_ATTEMPTS = 5
_LOCK_SECONDS = 900


class DeveloperAccountError(ValueError):
    """Invalid developer account or authentication operation."""


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=_SCRYPT_N,
        r=_SCRYPT_R, p=_SCRYPT_P, dklen=_SCRYPT_DKLEN, maxmem=64 * 1024 * 1024,
    )


def _public_account(row) -> dict[str, Any]:
    return {
        "login": row[0],
        "one_id": row[1],
        "role": "founder_developer",
        "created_at": row[2],
    }


class DeveloperAccountStore:
    """Single-node SQLite account store with a Genesis-pinned founder identity."""

    def __init__(self, database: str | Path, creator_one_id: str):
        if not isinstance(creator_one_id, str) or not creator_one_id.startswith("one:"):
            raise DeveloperAccountError("a genesis-pinned creator ONE ID is required")
        self.database = str(database)
        self.creator_one_id = creator_one_id
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.database) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS developer_account (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    login TEXT NOT NULL UNIQUE,
                    one_id TEXT NOT NULL UNIQUE,
                    role TEXT NOT NULL CHECK(role='founder_developer'),
                    salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    created_at INTEGER NOT NULL,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until INTEGER NOT NULL DEFAULT 0
                )
            """)
        try:
            os.chmod(self.database, 0o600)
        except OSError:
            pass

    def create(self, login: str, password: str, one_id_document: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(login, str) or not login.isascii() or not _LOGIN_RE.fullmatch(login):
            raise DeveloperAccountError("login must be 3..32 ASCII letters (either case), digits, dot, underscore or hyphen")
        if not isinstance(password, str) or len(password) < 14 or len(password) > 1024:
            raise DeveloperAccountError("password must contain 14..1024 characters")
        if password.strip() != password:
            raise DeveloperAccountError("password must not begin or end with whitespace")
        if not isinstance(one_id_document, Mapping) or not verify_one_id(one_id_document):
            raise DeveloperAccountError("creator ONE ID document signature is invalid")
        if one_id_document.get("participant_type") != "human":
            raise DeveloperAccountError("founder developer account requires a human ONE ID")
        if one_id_document.get("one_id") != self.creator_one_id:
            raise DeveloperAccountError("ONE ID is not the Genesis-pinned original creator identity")
        salt = os.urandom(16)
        digest = _hash_password(password, salt)
        created = int(time.time())
        try:
            with sqlite3.connect(self.database, timeout=30) as db:
                db.execute(
                    "INSERT INTO developer_account(singleton,login,one_id,role,salt,password_hash,created_at) "
                    "VALUES(1,?,?, 'founder_developer',?,?,?)",
                    (login, self.creator_one_id, salt, digest, created),
                )
                db.commit()
        except sqlite3.IntegrityError as exc:
            raise DeveloperAccountError("the founder developer account already exists") from exc
        return self.get_account()

    def authenticate(self, login: str, password: str) -> dict[str, Any]:
        with sqlite3.connect(self.database, timeout=30) as db:
            row = db.execute(
                "SELECT login,one_id,created_at,salt,password_hash,failed_attempts,locked_until "
                "FROM developer_account WHERE singleton=1 AND login=?",
                (login,),
            ).fetchone()
            if row is None:
                _hash_password(password if isinstance(password, str) else "", b"OCW-dummy-salt!!")
                raise DeveloperAccountError("invalid login or password")
            now = int(time.time())
            if row[6] > now:
                raise DeveloperAccountError("account temporarily locked after repeated failed logins")
            try:
                candidate = _hash_password(password if isinstance(password, str) else "", row[3])
            except (TypeError, ValueError):
                candidate = b"\0" * _SCRYPT_DKLEN
            if not hmac.compare_digest(candidate, row[4]):
                failures = row[5] + 1
                locked_until = now + _LOCK_SECONDS if failures >= _MAX_FAILED_ATTEMPTS else 0
                db.execute(
                    "UPDATE developer_account SET failed_attempts=?,locked_until=? WHERE singleton=1",
                    (0 if locked_until else failures, locked_until),
                )
                db.commit()
                raise DeveloperAccountError("invalid login or password")
            db.execute(
                "UPDATE developer_account SET failed_attempts=0,locked_until=0 WHERE singleton=1"
            )
            db.commit()
        return {"login": row[0], "one_id": row[1], "role": "founder_developer", "created_at": row[2]}

    def get_account(self) -> dict[str, Any]:
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT login,one_id,created_at FROM developer_account WHERE singleton=1"
            ).fetchone()
        if row is None:
            return None
        return {"login": row[0], "one_id": row[1], "role": "founder_developer", "created_at": row[2]}


def main() -> int:
    parser = argparse.ArgumentParser(description="ONE COMMON WORLD founder developer account")
    sub = parser.add_subparsers(dest="action", required=True)
    setup = sub.add_parser("setup", help="create the Genesis-pinned founder login")
    setup.add_argument("--database", required=True, help="path to the local private SQLite account database")
    setup.add_argument("--creator-one-id", required=True, help="original creator ONE ID pinned in Genesis")
    setup.add_argument("--one-id-document", required=True, help="signed public ONE ID JSON document")
    login_parser = sub.add_parser("login", help="authenticate a founder developer account")
    login_parser.add_argument("--database", required=True)
    login_parser.add_argument("--creator-one-id", required=True)
    args = parser.parse_args()
    try:
        store = DeveloperAccountStore(args.database, args.creator_one_id)
        if args.action == "setup":
            document = json.loads(Path(args.one_id_document).read_text(encoding="utf-8"))
            login = input("Developer login [Old_doomer]: ").strip() or "Old_doomer"
            password = getpass.getpass("Create password (minimum 14 characters): ")
            confirmation = getpass.getpass("Repeat password: ")
            if password != confirmation:
                raise DeveloperAccountError("passwords do not match")
            account = store.create(login, password, document)
            print(json.dumps(account, indent=2))
            print("Password saved as a scrypt hash only. Keep the database and ONE ID controller key private.")
            return 0
        login = input("Developer login: ").strip()
        password = getpass.getpass("Password: ")
        account = store.authenticate(login, password)
        print(json.dumps({"authenticated": True, **account}, indent=2))
        return 0
    except (DeveloperAccountError, OSError, ValueError, json.JSONDecodeError) as exc:
        print("Account operation failed: " + str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
