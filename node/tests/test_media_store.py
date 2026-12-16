import asyncio
import hashlib
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ocw_node.p2p import P2PNode, node_id_for_key

import pytest

from ocw_node.media_store import ContentAddressedMediaStore, MediaStoreError


PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def test_content_addressed_image_store_deduplicates_and_verifies(tmp_path):
    store = ContentAddressedMediaStore(tmp_path / "media")
    first = store.put(PNG, "image/png")
    second = store.put(PNG, "image/png")
    assert first == second
    assert first["sha256"] == hashlib.sha256(PNG).hexdigest()
    assert store.get(first["sha256"]) == (PNG, "image/png")


def test_media_store_rejects_mime_mismatch_invalid_bytes_and_tampering(tmp_path):
    store = ContentAddressedMediaStore(tmp_path / "media")
    with pytest.raises(MediaStoreError, match="does not match"):
        store.put(PNG, "image/jpeg")
    with pytest.raises(MediaStoreError, match="only JPEG"):
        store.put(b"not an image")
    item = store.put(PNG, "image/png")
    path = store._path(item["sha256"])
    path.write_bytes(b"tampered")
    with pytest.raises(MediaStoreError, match="content hash"):
        store.get(item["sha256"])


def test_replica_import_checks_content_address(tmp_path):
    store = ContentAddressedMediaStore(tmp_path / "media")
    with pytest.raises(MediaStoreError, match="do not match"):
        store.import_replica("0" * 64, PNG, "image/png")
    result = store.import_replica(hashlib.sha256(PNG).hexdigest(), PNG, "image/png")
    assert result["size"] == len(PNG)


@pytest.mark.asyncio
async def test_media_blob_replication_requires_two_verified_peer_copies():
    from types import SimpleNamespace
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ocw_node.p2p import P2PNode, node_id_for_key

    data = PNG
    digest = hashlib.sha256(data).hexdigest()
    keys = [Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()]
    peer_ids = [node_id_for_key(key.public_key()) for key in keys]
    calls = []

    async def request(peer_id, host, port, message_type, payload, timeout=10):
        calls.append((peer_id, message_type, payload["sha256"]))
        return {"stored": True, "sha256": digest}

    fake_node = SimpleNamespace(
        consensus_peers={"validator-a": ("127.0.0.1", 18001),
                         "validator-b": ("127.0.0.1", 18002)},
        consensus_engine=SimpleNamespace(members=SimpleNamespace(
            validators={"validator-a": keys[0].public_key(),
                        "validator-b": keys[1].public_key()})),
        trusted_peers={peer_ids[0]: keys[0].public_key(),
                       peer_ids[1]: keys[1].public_key()},
        request=request,
    )
    result = await P2PNode.replicate_media_blob(
        fake_node, digest, data, "image/png", required_replicas=3)
    assert result["replicas"] == 3
    assert len(calls) == 2
    assert all(call[1] == "media.put" and call[2] == digest for call in calls)


@pytest.mark.asyncio
async def test_media_blob_replication_fails_closed_without_required_replicas():
    from types import SimpleNamespace
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from ocw_node.p2p import P2PError, P2PNode, node_id_for_key

    data = PNG
    digest = hashlib.sha256(data).hexdigest()
    key = Ed25519PrivateKey.generate()
    peer_id = node_id_for_key(key.public_key())

    async def request(*args, **kwargs):
        return {"stored": False, "sha256": digest}

    fake_node = SimpleNamespace(
        consensus_peers={"validator-a": ("127.0.0.1", 18001)},
        consensus_engine=SimpleNamespace(members=SimpleNamespace(
            validators={"validator-a": key.public_key()})),
        trusted_peers={peer_id: key.public_key()},
        request=request,
    )
    with pytest.raises(P2PError, match="replication quorum"):
        await P2PNode.replicate_media_blob(
            fake_node, digest, data, "image/png", required_replicas=2)


def test_p2p_media_replication_requires_a_pinned_peer_ack(tmp_path):
    data = PNG
    digest = hashlib.sha256(data).hexdigest()
    validator = Ed25519PrivateKey.generate().public_key()
    peer_id = node_id_for_key(validator)
    fake = SimpleNamespace(
        consensus_engine=SimpleNamespace(members=SimpleNamespace(validators={"validator-1": validator})),
        consensus_peers={"validator-1": ("127.0.0.1", 18765)},
        trusted_peers={peer_id},
    )
    async def accepted_request(requested_peer, host, port, message_type, payload, timeout=10):
        assert requested_peer == peer_id and message_type == "media.put"
        assert hashlib.sha256(__import__("base64").urlsafe_b64decode(
            payload["data"] + "=" * ((4-len(payload["data"])%4)%4))).hexdigest() == digest
        return {"stored": True, "sha256": digest}
    fake.request = accepted_request
    result = asyncio.run(P2PNode.replicate_media_blob(fake, digest, data, "image/png", 2))
    assert result["replicas"] == 2
    assert result["replica_nodes"] == [peer_id]

    async def rejected_request(*args, **kwargs):
        return {"stored": False}
    fake.request = rejected_request
    with pytest.raises(Exception, match="replication quorum not reached"):
        asyncio.run(P2PNode.replicate_media_blob(fake, digest, data, "image/png", 2))
