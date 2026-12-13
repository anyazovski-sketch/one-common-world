"""Signed, pinset-constrained discovery of OCW nodes and BFT freshness ranking."""
from __future__ import annotations

import hashlib
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import raw_public_key_bytes
from .p2p import node_id_for_key


class DiscoveryError(ValueError):
    pass


def create_node_advertisement(private_key: Ed25519PrivateKey, host: str, port: int,
                              network_id: str, genesis_hash: str, issued_at: int | None = None,
                              ttl_seconds: int = 120) -> dict[str, Any]:
    if not isinstance(host, str) or not host or len(host) > 253:
        raise DiscoveryError("invalid advertised host")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise DiscoveryError("invalid advertised port")
    if not isinstance(network_id, str) or not network_id or not isinstance(genesis_hash, str) or len(genesis_hash) != 64:
        raise DiscoveryError("invalid network or genesis binding")
    now = int(time.time()) if issued_at is None else issued_at
    if isinstance(now, bool) or not isinstance(now, int) or now < 0:
        raise DiscoveryError("invalid advertisement timestamp")
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or not 15 <= ttl_seconds <= 600:
        raise DiscoveryError("advertisement TTL must be 15..600 seconds")
    public = raw_public_key_bytes(private_key.public_key())
    body = {"protocol": "ocw-node-advertisement", "version": "0.1.0",
            "node_id": node_id_for_key(private_key.public_key()),
            "public_key": public.hex(), "host": host, "port": port,
            "network_id": network_id, "genesis_hash": genesis_hash,
            "issued_at": now, "expires_at": now + ttl_seconds}
    signature = private_key.sign(b"OCW-NODE-ADVERTISEMENT-v1\\0" + rfc8785.dumps(body))
    import base64
    return {**body, "signature": base64.urlsafe_b64encode(signature).decode().rstrip("=")}


def verify_node_advertisement(advertisement: Mapping[str, Any],
                              trusted_node_keys: Mapping[str, Ed25519PublicKey],
                              network_id: str, genesis_hash: str,
                              now: int | None = None, max_clock_skew: int = 30) -> bool:
    import base64
    fields = {"protocol", "version", "node_id", "public_key", "host", "port",
              "network_id", "genesis_hash", "issued_at", "expires_at", "signature"}
    if not isinstance(advertisement, Mapping) or set(advertisement) != fields:
        raise DiscoveryError("malformed node advertisement")
    if advertisement["protocol"] != "ocw-node-advertisement" or advertisement["version"] != "0.1.0":
        raise DiscoveryError("unsupported node advertisement")
    node_id = advertisement["node_id"]
    key = trusted_node_keys.get(node_id)
    if key is None:
        raise DiscoveryError("node is not in the local trust pinset")
    public = raw_public_key_bytes(key)
    if advertisement["public_key"] != public.hex() or node_id_for_key(key) != node_id:
        raise DiscoveryError("advertised key does not match pinned node identity")
    if advertisement["network_id"] != network_id or advertisement["genesis_hash"] != genesis_hash:
        raise DiscoveryError("node belongs to another OCW network or Genesis")
    if not isinstance(advertisement["host"], str) or not advertisement["host"] or len(advertisement["host"]) > 253:
        raise DiscoveryError("invalid advertised host")
    if isinstance(advertisement["port"], bool) or not isinstance(advertisement["port"], int) or not 1 <= advertisement["port"] <= 65535:
        raise DiscoveryError("invalid advertised port")
    issued, expires = advertisement["issued_at"], advertisement["expires_at"]
    if any(isinstance(v, bool) or not isinstance(v, int) for v in (issued, expires)) or expires <= issued or expires - issued > 600:
        raise DiscoveryError("invalid advertisement lifetime")
    current = int(time.time()) if now is None else now
    if issued > current + max_clock_skew or expires < current:
        raise DiscoveryError("node advertisement is not current")
    body = {k: advertisement[k] for k in fields if k != "signature"}
    try:
        signature = base64.urlsafe_b64decode(advertisement["signature"] + "=" * (-len(advertisement["signature"]) % 4))
        key.verify(signature, b"OCW-NODE-ADVERTISEMENT-v1\\0" + rfc8785.dumps(body))
    except (ValueError, InvalidSignature) as exc:
        raise DiscoveryError("node advertisement signature is invalid") from exc
    return True


class AgentNetworkDiscovery:
    """Caches only signed advertisements from explicitly pinned nodes.

    BFT freshness is evaluated by the caller-supplied verifier for every candidate;
    a valid signature or a recent advertisement alone never makes a node eligible.
    """
    def __init__(self, database: str | Path, trusted_node_keys: Mapping[str, Ed25519PublicKey],
                 network_id: str, genesis_hash: str,
                 verify_bft_tip: Callable[[str, Mapping[str, Any]], bool]):
        if not trusted_node_keys or not callable(verify_bft_tip):
            raise DiscoveryError("a non-empty node pinset and BFT verifier are required")
        self.database = str(database)
        self.trusted_node_keys = dict(trusted_node_keys)
        self.network_id, self.genesis_hash = network_id, genesis_hash
        self.verify_bft_tip = verify_bft_tip
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS advertisements(
                node_id TEXT PRIMARY KEY, advertisement_json BLOB NOT NULL,
                bft_tip_json BLOB NOT NULL, observed_at INTEGER NOT NULL)""")

    def accept(self, advertisement: Mapping[str, Any], bft_tip: Mapping[str, Any],
               now: int | None = None) -> dict[str, Any]:
        verify_node_advertisement(advertisement, self.trusted_node_keys,
                                  self.network_id, self.genesis_hash, now)
        node_id = advertisement["node_id"]
        if not isinstance(bft_tip, Mapping) or not self.verify_bft_tip(node_id, bft_tip):
            raise DiscoveryError("node BFT tip is not independently verified and current")
        encoded_ad = rfc8785.dumps(dict(advertisement)).decode()
        encoded_tip = rfc8785.dumps(dict(bft_tip)).decode()
        with closing(sqlite3.connect(self.database)) as db:
            prior = db.execute("SELECT bft_tip_json FROM advertisements WHERE node_id=?", (node_id,)).fetchone()
            if prior and prior[0] != encoded_tip:
                old = __import__("json").loads(prior[0])
                old_position = (old.get("epoch", -1), old.get("height", -1))
                new_position = (bft_tip.get("epoch", -1), bft_tip.get("height", -1))
                if new_position < old_position:
                    raise DiscoveryError("stale BFT tip rollback rejected")
                if new_position == old_position and bft_tip.get("value_hash") != old.get("value_hash"):
                    raise DiscoveryError("conflicting BFT certificates at the same epoch and height")
            db.execute("""INSERT INTO advertisements VALUES(?,?,?,?)
                ON CONFLICT(node_id) DO UPDATE SET advertisement_json=excluded.advertisement_json,
                bft_tip_json=excluded.bft_tip_json,observed_at=excluded.observed_at""",
                (node_id, encoded_ad, encoded_tip, int(time.time()) if now is None else now))
            db.commit()
        return {"node_id": node_id, "host": advertisement["host"], "port": advertisement["port"],
                "bft_tip": dict(bft_tip)}

    def candidates(self, now: int | None = None) -> list[dict[str, Any]]:
        current = int(time.time()) if now is None else now
        with closing(sqlite3.connect(self.database)) as db:
            rows = db.execute("SELECT advertisement_json,bft_tip_json,observed_at FROM advertisements").fetchall()
        found = []
        for ad_json, tip_json, observed in rows:
            import json
            ad, tip = json.loads(ad_json), json.loads(tip_json)
            try:
                verify_node_advertisement(ad, self.trusted_node_keys, self.network_id,
                                          self.genesis_hash, current)
                if current - observed > 120 or not self.verify_bft_tip(ad["node_id"], tip):
                    continue
                found.append({"node_id": ad["node_id"], "host": ad["host"], "port": ad["port"],
                              "bft_tip": tip, "observed_at": observed})
            except DiscoveryError:
                continue
        return sorted(found, key=lambda x: (x["bft_tip"].get("epoch", -1),
                                             x["bft_tip"].get("height", -1)), reverse=True)

    async def endpoint_candidates(self, ssl_contexts: Mapping[str, Any] | None = None, now: int | None = None):
        from .agent_session_failover import AgentNodeEndpoint
        contexts = dict(ssl_contexts or {})
        return [AgentNodeEndpoint(item["node_id"], item["host"], item["port"],
                                  self.trusted_node_keys[item["node_id"]],
                                  contexts.get(item["node_id"]))
                for item in self.candidates(now)]

    def discover_from_seeds(self, seeds: Sequence[tuple[str, str, int]],
                            request: Callable[..., Any], now: int | None = None):
        raise DiscoveryError("use await async_discover_from_seeds(...) in an event loop")

    async def async_discover_from_seeds(self, seeds: Sequence[tuple[str, str, int]],
                                        request: Callable[..., Any], now: int | None = None) -> list[dict[str, Any]]:
        import asyncio
        async def query(seed):
            node_id, host, port = seed
            if node_id not in self.trusted_node_keys:
                return []
            try:
                response = await request(node_id, host, port, "network.discovery.get", {})
                records = response.get("nodes")
                if not isinstance(records, list) or len(records) > 256:
                    return []
                accepted = []
                for item in records:
                    if not isinstance(item, Mapping):
                        continue
                    ad, tip = item.get("advertisement"), item.get("bft_tip")
                    try:
                        accepted.append(self.accept(ad, tip, now))
                    except (DiscoveryError, TypeError):
                        continue
                return accepted
            except Exception:
                return []
        await asyncio.gather(*(query(seed) for seed in seeds))
        return self.candidates(now)
