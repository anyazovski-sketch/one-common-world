import base64
import hashlib

import rfc8785
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.one_id import create_one_id
from ocw_node.bft import value_digest
from ocw_node.media_store import ContentAddressedMediaStore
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
    assert feed[0]["original"]["event"] == post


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


def test_bft_community_creation_open_membership_and_member_publication(tmp_path):
    creator, creator_key = identity()
    member, member_key = identity()
    class MultiRegistry:
        def get_current(self, one_id):
            return {creator["one_id"]: creator, member["one_id"]: member}.get(one_id)
    store = BFTSocialContentRegistry(tmp_path / "communities.sqlite3", MultiRegistry())

    created = signed_event(creator_key, b"OCW-COMMUNITY-CREATE-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_create",
        "community_id": "community_identifier_001", "author_one_id": creator["one_id"],
        "created_at": 100, "name": "Open Commons", "description": "A public community",
        "rules": {"visibility": "public", "join_policy": "open", "governance": "creator_admin"}})
    create_cmd = command(creator, created, "community.create", "community_command_0001")
    store.apply_consensus_command(1, 1, create_cmd, value_digest(create_cmd))

    joined = signed_event(member_key, b"OCW-COMMUNITY-MEMBER-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_member",
        "membership_id": "membership_identifier_001", "community_id": created["community_id"],
        "author_one_id": member["one_id"], "target_one_id": member["one_id"],
        "action": "join", "role": "member", "revision": 1, "created_at": 101})
    join_cmd = command(member, joined, "community.membership", "community_command_0002")
    store.apply_consensus_command(1, 2, join_cmd, value_digest(join_cmd))
    assert {row["member_one_id"] for row in store.community_members(created["community_id"])} == {
        creator["one_id"], member["one_id"]}

    post = signed_event(member_key, b"OCW-COMMUNITY-POST-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_post",
        "post_id": "community_post_identifier_1", "community_id": created["community_id"],
        "author_one_id": member["one_id"], "created_at": 102,
        "body": "Hello community", "attachments": []})
    post_cmd = command(member, post, "community.post.publish", "community_command_0003")
    store.apply_consensus_command(1, 3, post_cmd, value_digest(post_cmd))
    assert store.community_feed(created["community_id"])[0]["event"] == post
    assert len(store.communities_feed()) == 1
    global_feed = store.feed()
    assert global_feed[0]["community"]["name"] == "Open Commons"


def test_nonmember_cannot_publish_to_community(tmp_path):
    creator, creator_key = identity()
    outsider, outsider_key = identity()
    class MultiRegistry:
        def get_current(self, one_id):
            return {creator["one_id"]: creator, outsider["one_id"]: outsider}.get(one_id)
    store = BFTSocialContentRegistry(tmp_path / "communities.sqlite3", MultiRegistry())
    created = signed_event(creator_key, b"OCW-COMMUNITY-CREATE-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_create",
        "community_id": "community_identifier_002", "author_one_id": creator["one_id"],
        "created_at": 100, "name": "Members Only", "description": "",
        "rules": {"visibility": "public", "join_policy": "invite", "governance": "creator_admin"}})
    cmd = command(creator, created, "community.create", "community_command_0011")
    store.apply_consensus_command(1, 1, cmd, value_digest(cmd))
    post = signed_event(outsider_key, b"OCW-COMMUNITY-POST-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_post",
        "post_id": "community_post_identifier_2", "community_id": created["community_id"],
        "author_one_id": outsider["one_id"], "created_at": 101,
        "body": "Unauthorized", "attachments": []})
    cmd = command(outsider, post, "community.post.publish", "community_command_0012")
    with pytest.raises(SocialContentError, match="active community members"):
        store.validate_consensus_command(1, 2, cmd, value_digest(cmd))


def test_community_membership_requires_sequential_revisions_and_admin_governance(tmp_path):
    creator, creator_key = identity()
    member, member_key = identity()
    class MultiRegistry:
        def get_current(self, one_id):
            return {creator["one_id"]: creator, member["one_id"]: member}.get(one_id)
    store = BFTSocialContentRegistry(tmp_path / "community-revisions.sqlite3", MultiRegistry())

    created = signed_event(creator_key, b"OCW-COMMUNITY-CREATE-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_create",
        "community_id": "community_revision_test_01", "author_one_id": creator["one_id"],
        "created_at": 100, "name": "Governed Community", "description": "",
        "rules": {"visibility": "public", "join_policy": "approval", "governance": "creator_admin"}})
    store.apply_consensus_command(1, 1, command(
        creator, created, "community.create", "community_revision_cmd_01"),
        value_digest(command(creator, created, "community.create", "community_revision_cmd_01")))

    def membership(action, revision, command_id, role="member"):
        event = signed_event(member_key if action == "join" else creator_key,
            b"OCW-COMMUNITY-MEMBER-V1\n", {
                "protocol": "ocw-social-event", "version": 1, "kind": "community_member",
                "membership_id": "membership_revision_" + command_id[-2:],
                "community_id": created["community_id"],
                "author_one_id": member["one_id"] if action == "join" else creator["one_id"],
                "target_one_id": member["one_id"], "action": action, "role": role,
                "revision": revision, "created_at": 100 + revision})
        document = member if action == "join" else creator
        cmd = command(document, event, "community.membership", command_id)
        return cmd, value_digest(cmd)

    join, join_digest = membership("join", 1, "community_revision_cmd_02")
    store.apply_consensus_command(1, 2, join, join_digest)
    assert next(row for row in store.community_members(created["community_id"])
                if row["member_one_id"] == member["one_id"])["status"] == "pending"

    stale, stale_digest = membership("approve", 1, "community_revision_cmd_03")
    with pytest.raises(SocialContentError, match="revision"):
        store.validate_consensus_command(1, 3, stale, stale_digest)

    approve, approve_digest = membership("approve", 2, "community_revision_cmd_04")
    store.apply_consensus_command(1, 3, approve, approve_digest)
    promote, promote_digest = membership("promote", 3, "community_revision_cmd_05", "moderator")
    store.apply_consensus_command(1, 4, promote, promote_digest)
    promoted_member = next(row for row in store.community_members(created["community_id"])
                           if row["member_one_id"] == member["one_id"])
    assert promoted_member["role"] == "moderator"
    assert promoted_member["revision"] == 3

    remove_creator_event = signed_event(creator_key, b"OCW-COMMUNITY-MEMBER-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_member",
        "membership_id": "membership_revision_06", "community_id": created["community_id"],
        "author_one_id": creator["one_id"], "target_one_id": creator["one_id"],
        "action": "remove", "role": "member", "revision": 2, "created_at": 102})
    remove_creator = command(creator, remove_creator_event, "community.membership",
                             "community_revision_cmd_06")
    with pytest.raises(SocialContentError, match="creator membership is immutable"):
        store.validate_consensus_command(1, 5, remove_creator, value_digest(remove_creator))


def test_private_community_posts_are_hidden_and_cannot_be_reposted(tmp_path):
    creator, creator_key = identity()
    outsider, outsider_key = identity()
    class MultiRegistry:
        def get_current(self, one_id):
            return {creator["one_id"]: creator, outsider["one_id"]: outsider}.get(one_id)
    store = BFTSocialContentRegistry(tmp_path / "private-community.sqlite3", MultiRegistry())
    created = signed_event(creator_key, b"OCW-COMMUNITY-CREATE-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_create",
        "community_id": "private_community_identifier_01", "author_one_id": creator["one_id"],
        "created_at": 100, "name": "Private Space", "description": "",
        "rules": {"visibility": "private", "join_policy": "invite", "governance": "creator_admin"}})
    create_cmd = command(creator, created, "community.create", "private_community_cmd_01")
    store.apply_consensus_command(1, 1, create_cmd, value_digest(create_cmd))
    post = signed_event(creator_key, b"OCW-COMMUNITY-POST-V1\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_post",
        "post_id": "private_community_post_01", "community_id": created["community_id"],
        "author_one_id": creator["one_id"], "created_at": 101,
        "body": "Private message", "attachments": []})
    post_cmd = command(creator, post, "community.post.publish", "private_community_cmd_02")
    store.apply_consensus_command(1, 2, post_cmd, value_digest(post_cmd))
    assert all(item["event"]["post_id"] != post["post_id"] for item in store.feed())
    repost = signed_event(outsider_key, REPOST_DOMAIN, {
        "protocol": "ocw-social-event", "version": 1, "kind": "repost",
        "repost_id": "private_repost_identifier_01", "author_one_id": outsider["one_id"],
        "original_post_id": post["post_id"], "created_at": 102, "commentary": ""})
    repost_cmd = command(outsider, repost, "social.post.repost", "private_community_cmd_03")
    with pytest.raises(SocialContentError, match="public community"):
        store.validate_consensus_command(1, 3, repost_cmd, value_digest(repost_cmd))



def test_end_to_end_alice_community_bob_photo_post_alice_repost_second_node_fetch(tmp_path):
    """Cross-component social scenario with two independent media-node stores."""
    alice, alice_key = identity()
    bob, bob_key = identity()

    class MultiRegistry:
        def get_current(self, one_id):
            return {alice["one_id"]: alice, bob["one_id"]: bob}.get(one_id)

    social = BFTSocialContentRegistry(tmp_path / "social-e2e.sqlite3", MultiRegistry())
    node_a_media = ContentAddressedMediaStore(tmp_path / "node-a-media")
    node_b_media = ContentAddressedMediaStore(tmp_path / "node-b-media")

    # Alice uploads an image to node A; the BFT community post references its digest.
    photo = b"\\xff\\xd8\\xff" + b"OCW-E2E-JPEG-FIXTURE"
    uploaded = node_a_media.put(photo, "image/jpeg")
    digest = uploaded["sha256"]
    assert node_a_media.get(digest) == (photo, "image/jpeg")

    community = signed_event(alice_key, b"OCW-COMMUNITY-CREATE-V1\\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_create",
        "community_id": "alice_community_e2e_0001", "author_one_id": alice["one_id"],
        "created_at": 1000, "name": "Alice's OCW Community", "description": "E2E test",
        "rules": {"visibility": "public", "join_policy": "open", "governance": "creator_admin"}})
    create_cmd = command(alice, community, "community.create", "alice_e2e_create_0001")
    social.apply_consensus_command(1, 1, create_cmd, value_digest(create_cmd))

    joined = signed_event(bob_key, b"OCW-COMMUNITY-MEMBER-V1\\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_member",
        "membership_id": "bob_community_e2e_join_01", "community_id": community["community_id"],
        "author_one_id": bob["one_id"], "target_one_id": bob["one_id"],
        "action": "join", "role": "member", "revision": 1, "created_at": 1001})
    join_cmd = command(bob, joined, "community.membership", "bob_e2e_join_0001")
    social.apply_consensus_command(1, 2, join_cmd, value_digest(join_cmd))

    attachment = {"sha256": digest, "mime": "image/jpeg", "size": len(photo)}
    bob_post = signed_event(bob_key, b"OCW-COMMUNITY-POST-V1\\n", {
        "protocol": "ocw-social-event", "version": 1, "kind": "community_post",
        "post_id": "bob_photo_news_e2e_0001", "community_id": community["community_id"],
        "author_one_id": bob["one_id"], "created_at": 1002,
        "body": "Bob's first photo news in Alice's community", "attachments": [attachment]})
    post_cmd = command(bob, bob_post, "community.post.publish", "bob_e2e_post_0001")
    social.apply_consensus_command(1, 3, post_cmd, value_digest(post_cmd))

    repost = signed_event(alice_key, REPOST_DOMAIN, {
        "protocol": "ocw-social-event", "version": 1, "kind": "repost",
        "repost_id": "alice_repost_bob_photo_e2e_01", "author_one_id": alice["one_id"],
        "original_post_id": bob_post["post_id"], "created_at": 1003,
        "commentary": "Sharing Bob's news"})
    repost_cmd = command(alice, repost, "social.post.repost", "alice_e2e_repost_0001")
    social.apply_consensus_command(1, 4, repost_cmd, value_digest(repost_cmd))

    feed = social.feed()
    assert [item["event"]["kind"] for item in feed[:2]] == ["repost", "community_post"]
    assert feed[0]["original"]["event"] == bob_post
    assert feed[0]["original"]["event"]["attachments"][0]["sha256"] == digest
    assert feed[0]["original"]["community"]["name"] == "Alice's OCW Community"

    # Simulate the authenticated media.put transfer into a genuinely separate node store.
    raw, mime = node_a_media.get(digest)
    replica = node_b_media.import_replica(digest, raw, mime)
    assert replica["sha256"] == digest
    fetched, fetched_mime = node_b_media.get(digest)
    assert hashlib.sha256(fetched).hexdigest() == digest
    assert fetched == photo and fetched_mime == "image/jpeg"
