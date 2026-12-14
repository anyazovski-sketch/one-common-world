"""Durable public prekey directory with atomic one-time-prekey claiming.

Only public keys are stored here. Private X25519 keys remain on the owning
participant's device and must be kept in its encrypted local key store.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Mapping

import rfc8785

from .agent_x3dh import verify_prekey_bundle


class PrekeyStoreError(ValueError):
    pass


class AgentPrekeyDirectory:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS agent_prekey_bundles(
                one_id TEXT PRIMARY KEY, revision INTEGER NOT NULL,
                bundle_json TEXT NOT NULL, identity_json TEXT NOT NULL,
                published_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS agent_one_time_prekeys(
                one_id TEXT NOT NULL, revision INTEGER NOT NULL, key_id TEXT NOT NULL,
                public_key TEXT NOT NULL, claimed_at REAL,
                claim_id TEXT, PRIMARY KEY(one_id, revision, key_id));
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def publish(self, bundle: Mapping[str, Any],
                identity_document: Mapping[str, Any]) -> dict:
        if not verify_prekey_bundle(bundle, identity_document):
            raise PrekeyStoreError("invalid signed ONE ID prekey bundle")
        one_id, revision = bundle["one_id"], bundle["revision"]
        bundle_json = rfc8785.dumps(dict(bundle)).decode("utf-8")
        identity_json = rfc8785.dumps(dict(identity_document)).decode("utf-8")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT revision,bundle_json FROM agent_prekey_bundles WHERE one_id=?",
                (one_id,)).fetchone()
            if prior and revision < prior["revision"]:
                raise PrekeyStoreError("stale prekey bundle revision")
            if prior and revision == prior["revision"] and bundle_json != prior["bundle_json"]:
                raise PrekeyStoreError("conflicting prekey bundle at the same revision")
            if prior and revision == prior["revision"]:
                db.commit()
                return {"one_id": one_id, "revision": revision, "published": True,
                        "duplicate": True}
            db.execute("""INSERT INTO agent_prekey_bundles VALUES(?,?,?,?,?)
                ON CONFLICT(one_id) DO UPDATE SET revision=excluded.revision,
                bundle_json=excluded.bundle_json, identity_json=excluded.identity_json,
                published_at=excluded.published_at""",
                (one_id, revision, bundle_json, identity_json, time.time()))
            # Keep claimed history for old revisions; replace only the new revision inventory.
            db.executemany("""INSERT INTO agent_one_time_prekeys
                (one_id,revision,key_id,public_key,claimed_at,claim_id)
                VALUES(?,?,?,?,NULL,NULL)""",
                [(one_id, revision, item["key_id"], item["public_key"])
                 for item in bundle["one_time_prekeys"]])
            db.commit()
        return {"one_id": one_id, "revision": revision, "published": True,
                "duplicate": False}

    def get(self, one_id: str) -> dict | None:
        with self._connect() as db:
            row = db.execute("""SELECT bundle_json,identity_json FROM agent_prekey_bundles
                WHERE one_id=?""", (one_id,)).fetchone()
            if row is None:
                return None
            bundle, identity = json.loads(row["bundle_json"]), json.loads(row["identity_json"])
            claimed = {r["key_id"] for r in db.execute("""SELECT key_id
                FROM agent_one_time_prekeys WHERE one_id=? AND revision=? AND claimed_at IS NOT NULL""",
                (one_id, bundle["revision"])).fetchall()}
        if not verify_prekey_bundle(bundle, identity):
            raise PrekeyStoreError("stored prekey bundle signature verification failed")
        public_bundle = dict(bundle)
        public_bundle["one_time_prekeys"] = [
            item for item in bundle["one_time_prekeys"] if item["key_id"] not in claimed]
        # The original signature authenticates the complete inventory. Do not re-sign a
        # filtered bundle; expose claimed IDs separately and retain the signed bundle intact.
        return {"bundle": bundle, "identity_document": identity,
                "available_one_time_prekey_ids": sorted(
                    item["key_id"] for item in public_bundle["one_time_prekeys"])}

    def claim(self, one_id: str, revision: int, key_id: str, claim_id: str) -> dict:
        if (not isinstance(one_id, str) or not one_id or len(one_id) > 256
                or isinstance(revision, bool) or not isinstance(revision, int) or revision < 1
                or not isinstance(key_id, str) or not key_id or len(key_id) > 128
                or not isinstance(claim_id, str) or not 16 <= len(claim_id) <= 128):
            raise PrekeyStoreError("invalid one-time prekey claim")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("""SELECT public_key,claimed_at,claim_id
                FROM agent_one_time_prekeys WHERE one_id=? AND revision=? AND key_id=?""",
                (one_id, revision, key_id)).fetchone()
            if row is None:
                raise PrekeyStoreError("one-time prekey does not exist")
            if row["claimed_at"] is not None:
                if row["claim_id"] == claim_id:
                    db.commit()
                    return {"one_id": one_id, "revision": revision, "key_id": key_id,
                            "public_key": row["public_key"], "claimed": True, "duplicate": True}
                raise PrekeyStoreError("one-time prekey was already consumed")
            db.execute("""UPDATE agent_one_time_prekeys SET claimed_at=?,claim_id=?
                WHERE one_id=? AND revision=? AND key_id=? AND claimed_at IS NULL""",
                (time.time(), claim_id, one_id, revision, key_id))
            db.commit()
        return {"one_id": one_id, "revision": revision, "key_id": key_id,
                "public_key": row["public_key"], "claimed": True, "duplicate": False}
