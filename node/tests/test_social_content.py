import base64
import hashlib

import rfc8785
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.one_id import create_one_id
from ocw_node.bft import value_digest
from ocw_node.social_content import (
    BFTSocialContentRegistry, POST_DOMAIN, REPOST_DOMAIN, PROFILE_DOMAIN,
    SocialContentError,
)


class Registry:
    def __init__(self, document):
        self.document = document
    def get_current(self, one_id):
        return self.document if self.document["one_id"] == one_id else None


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def identity():
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", controller,
        [(f"guardian-{i}", key.public_key()) for i, key in enumerate(guardians)],
        recovery_threshold=2, display_name="Social tester")
    return document, controller


def signed_event(controller, domain, event):
    unsigned = dict(event)
    unsigned["signature"] = b64(controller.sign(domain + rfc8785.dumps(event)))
    return unsigned


def command(document, event, operation, command_id):
    return {"operation": operation, "command_id": command_id,
            "event": event, "identity_document": document}


def test_bft_social_post_and_repost_are_immutable_and_preserve_original_author(tmp_path):
    document, key = identity()
    store = BFTSocialContentRegistry(tmp_path / "social.sqlite3", Registry(document))
    post = signed_event(key, POST_DOMAIN, {
        "protocol":"ocw-social-event","version":1,"kind":"post",
        "post_id":"post_identifier_0001","author_one_id":document["one_id"],
        "created_at":100,"body":"Hello OCW","attachments":[],"visibility":"public"})
    cmd = command(document, post, "social.post.publish", "command_identifier_0001")
    digest = value_digest(cmd)
    assert store.validate_consensus_command(1, 1, cmd, digest)
    result = store.apply_consensus_command(1, 1, cmd, digest)
    assert result["status"] == "applied"
    assert store.get_event(post["post_id"])["event"] == post

    repost = signed_event(key, REPOST_DOMAIN, {
        "protocol":"ocw-social-event","version":1,"kind":"repost",
        "repost_id":"repost_identifier_0001","author_one_id":document["one_id"],
        "original_post_id":post["post_id"],"created_at":101,"commentary":"Поддерживаю"})
    repost_cmd = command(document, repost, "social.post.repost", "command_identifier_0002")
    repost_digest = value_digest(repost_cmd)
    store.apply_consensus_command(1, 2, repost_cmd, repost_digest)
    feed = store.feed()
    assert [item["event"]["kind"] for item in feed] == ["repost", "post"]
    assert feed[0]["event"]["original_post_id"] == post["post_id"]


def test_social_registry_rejects_bad_signature_and_stale_identity(tmp_path):
    document, key = identity()
    store = BFTSocialContentRegistry(tmp_path / "social.sqlite3", Registry(document))
    event = signed_event(key, POST_DOMAIN, {
        "protocol":"ocw-social-event","version":1,"kind":"post",
        "post_id":"post_identifier_0002","author_one_id":document["one_id"],
        "created_at":100,"body":"Hello","attachments":[],"visibility":"public"})
    event["body"] = "tampered"
    cmd = command(document, event, "social.post.publish", "command_identifier_0003")
    with pytest.raises(SocialContentError, match="signature"):
        store.validate_consensus_command(1, 1, cmd, value_digest(cmd))

    other, _ = identity()
    stale = command(other, signed_event(key, POST_DOMAIN, {
        "protocol":"ocw-social-event","version":1,"kind":"post",
        "post_id":"post_identifier_0003","author_one_id":other["one_id"],
        "created_at":100,"body":"Hello","attachments":[],"visibility":"public"}),
        "social.post.publish","command_identifier_0004")
    with pytest.raises(SocialContentError, match="current BFT"):
        store.validate_consensus_command(1, 1, stale, value_digest(stale))


def test_social_profile_revisions_are_distinct(tmp_path):
    document, key = identity()
    store = BFTSocialContentRegistry(tmp_path / "social.sqlite3", Registry(document))
    for revision, name in [(1,"First"),(2,"Second")]:
        event = signed_event(key, PROFILE_DOMAIN, {
            "protocol":"ocw-social-event","version":1,"kind":"profile",
            "author_one_id":document["one_id"],"revision":revision,
            "display_name":name,"bio":"","avatar":None,"updated_at":100+revision})
        cmd=command(document,event,"social.profile.update",f"command_identifier_000{revision+4}")
        store.apply_consensus_command(1,revision,cmd,value_digest(cmd))
    assert store.profile_events(document["one_id"])["event"]["display_name"] == "Second"
