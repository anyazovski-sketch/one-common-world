import hashlib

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
