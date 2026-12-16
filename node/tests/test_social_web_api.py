from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.error
import urllib.request

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.one_id import create_one_id
from ocw_node.web_api import IdentityLoginService, create_server


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _signed_request(key, one_id, path, body, nonce, access_token):
    timestamp = int(time.time())
    body_hash = _b64(hashlib.sha256(rfc8785.dumps(body)).digest())
    statement = {
        "one_id": one_id, "method": "POST", "path": path,
        "body_sha256": body_hash, "timestamp": timestamp, "nonce": nonce,
    }
    signature = _b64(key.sign(
        IdentityLoginService.REQUEST_DOMAIN + rfc8785.dumps(statement)))
    return {
        "Authorization": "Bearer " + access_token,
        "Content-Type": "application/json",
        "X-OCW-Request-Method": "POST",
        "X-OCW-Request-Path": path,
        "X-OCW-Request-Timestamp": str(timestamp),
        "X-OCW-Request-Nonce": nonce,
        "X-OCW-Request-Signature": signature,
    }


def test_social_http_routes_require_one_id_session_and_signed_request():
    global token
    controller = Ed25519PrivateKey.generate()
    guardians = [Ed25519PrivateKey.generate() for _ in range(3)]
    document = create_one_id(
        "human", controller,
        [(f"guardian-{index}", key.public_key()) for index, key in enumerate(guardians)],
        recovery_threshold=2, display_name="Social API tester")
    class Registry:
        def get_current(self, one_id):
            return document if one_id == document["one_id"] else None
    auth = IdentityLoginService(Registry(), freshness_provider=lambda: {"fresh": True})
    challenge = auth.create_challenge(document["one_id"])
    token = auth.verify_challenge(
        challenge["challenge_id"],
        _b64(controller.sign(
            auth.DOMAIN + rfc8785.dumps(challenge["challenge"]))))["access_token"]

    published = []
    media_bytes = b"\\xff\\xd8\\xff" + b"api-media-fixture"
    media_digest = hashlib.sha256(media_bytes).hexdigest()
    class Social:
        def publish(self, one_id, event):
            published.append((one_id, event))
            return {"status": "finalized", "event_id": event["post_id"], "height": 12}
        def feed(self, limit=50, before_height=None):
            return {"items": [{"event": {"kind": "post", "post_id": "post_identifier_0001"},
                               "commit": {"height": 12}}],
                    "source": "bft_finalized_social_projection"}
        def profile(self, one_id):
            return {"identity": document, "profile": None}
        def communities(self, requester_one_id, limit=50):
            return {"items": [{"community_id": "community_api_test_01",
                               "event": {"name": "API Community"}, "members": 1}],
                    "source": "bft_finalized_community_projection"}
        def community_members(self, community_id, requester_one_id):
            return {"items": [{"member_one_id": requester_one_id,
                               "role": "admin", "status": "active", "revision": 1}],
                    "source": "bft_finalized_community_membership"}
        def community_feed(self, community_id, limit=50, requester_one_id=None):
            return {"items": [{"event": {"kind": "community_post",
                                         "community_id": community_id,
                                         "post_id": "community_post_api_01"},
                               "commit": {"height": 13}}],
                    "source": "bft_finalized_community_posts"}
        def upload_media(self, encoded, mime):
            raw = base64.urlsafe_b64decode(encoded + "=" * ((4 - len(encoded) % 4) % 4))
            assert raw == media_bytes and mime == "image/jpeg"
            return {"sha256": media_digest, "mime": mime, "size": len(raw),
                    "uri": "ocw-media://sha256/" + media_digest,
                    "replicas": 2, "replica_nodes": ["validator-b"]}
        def media_bytes(self, digest):
            return (media_bytes, "image/jpeg") if digest == media_digest else None
    server = create_server(port=0, identity_auth=auth, social=Social())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        def post(path, body, nonce):
            headers = _signed_request(controller, document["one_id"], path, body, nonce, token)
            request = urllib.request.Request(
                f"http://127.0.0.1:{server.server_port}{path}",
                data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
            try:
                with urllib.request.urlopen(request, timeout=3) as response:
                    return response.status, json.loads(response.read())
            except urllib.error.HTTPError as error:
                return error.code, json.loads(error.read())

        event = {"protocol": "ocw-social-event", "version": 1, "kind": "post",
                 "post_id": "post_identifier_0001", "author_one_id": document["one_id"],
                 "created_at": int(time.time()), "body": "Hello from OCW",
                 "attachments": [], "visibility": "public"}
        event["signature"] = _b64(controller.sign(
            b"OCW-SOCIAL-POST-V1\n" + rfc8785.dumps(event)))
        status, result = post("/v1/social/events/publish", {"event": event},
                              "social-publish-nonce-0001")
        assert status == 201 and result["status"] == "finalized"
        assert published == [(document["one_id"], event)]

        feed_body = {"limit": 25}
        feed_headers = _signed_request(
            controller, document["one_id"], "/v1/social/feed", feed_body,
            "social-feed-nonce-0002", token)
        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/social/feed",
            data=json.dumps(feed_body).encode("utf-8"),
            headers=feed_headers, method="POST")
        with urllib.request.urlopen(request, timeout=3) as response:
            feed = json.loads(response.read())
            assert response.status == 200
            assert feed["source"] == "bft_finalized_social_projection"
            assert feed["items"][0]["commit"]["height"] == 12
        status, communities = post("/v1/communities/list", {"limit": 20},
                                    "community-list-nonce-0003")
        assert status == 200 and communities["items"][0]["community_id"] == "community_api_test_01"
        status, members = post("/v1/communities/members",
                               {"community_id": "community_api_test_01"},
                               "community-members-nonce-0004")
        assert status == 200 and members["items"][0]["revision"] == 1
        status, community_feed = post("/v1/communities/feed",
                                      {"community_id": "community_api_test_01", "limit": 20},
                                      "community-feed-nonce-0005")
        assert status == 200 and community_feed["items"][0]["commit"]["height"] == 13
        media_payload = {"data": _b64(media_bytes), "mime": "image/jpeg"}
        status, uploaded = post("/v1/media/upload", media_payload, "media-upload-nonce-0006")
        assert status == 201 and uploaded["sha256"] == media_digest and uploaded["replicas"] == 2
        with urllib.request.urlopen(
                f"http://127.0.0.1:{server.server_port}/v1/media/{media_digest}", timeout=3) as response:
            assert response.status == 200
            assert response.headers["Content-Type"] == "image/jpeg"
            assert response.read() == media_bytes

        request = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/v1/social/feed",
            data=json.dumps(feed_body).encode("utf-8"),
            headers=feed_headers, method="POST")
        try:
            urllib.request.urlopen(request, timeout=3)
            assert False, "replayed social request must be rejected"
        except urllib.error.HTTPError as error:
            assert error.code == 401
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
