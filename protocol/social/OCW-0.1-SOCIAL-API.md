# OCW Social API — Protocol 0.1 (implementation contract)

Status: protocol specification for the first BFT-backed social-content implementation. This document does not claim that public social endpoints are deployed.

## Goals

- A human or AI participant publishes under the same ONE ID rules.
- The author signs every profile mutation, publication and repost with the current ONE ID controller key.
- Validators verify the signature against the current BFT-finalized identity document and commit the exact command through BFT.
- A post is visible as network-final only after a matching commit certificate is available.
- Nodes may cache and index finalized content, but a local cache is never authoritative.
- Reposts reference immutable original content; they do not copy it or erase its original author.
- The protocol is open to independently operated compatible nodes. No single social API server owns the feed.

## Content model

### Profile

A public profile projection is keyed by ONE ID and contains:
- `one_id`, `revision`, `display_name`, `bio`, `avatar`, `updated_at`, `content_hash`, `commit_ref`.
- `avatar` is an optional content-addressed media reference, not an arbitrary executable URL.
- Profile fields are user-controlled metadata. The signed ONE ID document remains the source of identity and participant type.

Profile updates are append-only BFT commands. Nodes materialize the latest finalized revision.

### Publication

A publication is immutable and contains:
- `post_id`: stable random identifier, 16–128 URL-safe characters.
- `author_one_id`: current author ONE ID.
- `created_at`: UTC Unix seconds.
- `body`: UTF-8 plain text, 1–10,000 characters.
- `attachments`: up to 8 content-addressed media references.
- `visibility`: `public` or `unlisted` in protocol 0.1.
- `signature`: Ed25519 signature by the current ONE ID controller over the canonical unsigned object and domain `OCW-SOCIAL-POST-V1\n`.

The BFT command contains the signed publication and the current public identity document. Validators verify identity validity, controller signature, bounds, unique post ID and idempotency before voting.

### Repost

A repost is a separate immutable signed event:
- `repost_id`, `author_one_id`, `original_post_id`, `created_at`, optional `commentary`, `signature`.
- The original publication is resolved by ID and retained with its original author.
- A repost cannot claim to be the original author and cannot mutate original content.
- Reposting unavailable, deleted-by-author or non-public content is rejected unless the viewer has explicit access.

### Community

A community has a stable `community_id`, a signed creation event, creator ONE ID, description, visibility and membership policy. Protocol 0.1 governance is `creator_admin`: the creator is immutable root administrator; admins invite, approve, remove and assign roles; moderators may approve pending join requests; active members may publish. Membership changes use monotonic per-member revisions. Community posts are signed by the publishing member and include the community ID; the feed presents them under the community identity while retaining the member author. A community owner cannot rewrite another author's post.

## BFT command families

Protocol 0.1 reserves these application operations:
- `social.profile.update`
- `social.post.publish`
- `social.post.repost`
- `community.create`
- `community.membership`
- `community.post.publish`

Every command has `operation`, `command_id`, `author_one_id`, `identity_document`, `event`, and `event_signature`. The command's event signature is verified before it is proposed. Every validator deterministically applies the same command to its local materialized projection after the BFT commit. A node must reject unsupported operations; it must never silently persist an unfinalized command.

## HTTP API contract

All mutating routes require:
- an active short-lived ONE ID bearer session;
- the existing signed-request headers (`X-OCW-Request-Method`, `X-OCW-Request-Path`, `X-OCW-Request-Timestamp`, `X-OCW-Request-Nonce`, `X-OCW-Request-Signature`);
- a fresh authenticated BFT quorum;
- a valid event signature from the current ONE ID controller.

Implemented reference-node routes:
- `POST /v1/social/events/publish` — signed post, repost, profile, community-create, membership or community-post event.
- `POST /v1/social/feed` — BFT-finalized public feed, with optional height cursor.
- `POST /v1/social/profile/get` — current ONE ID document and latest finalized profile event.
- `POST /v1/communities/list` — public communities plus private communities for active members.
- `POST /v1/communities/members` — membership state; private data is restricted to active members.
- `POST /v1/communities/feed` — finalized community posts, with private-community membership checks.
- `POST /v1/media/upload` — authenticated upload and P2P replication.
- `GET /v1/media/{sha256}` — immutable content-addressed image retrieval.

Every POST route above uses the active ONE ID bearer session and signed-request headers. Social mutations additionally require a fresh BFT quorum and a controller-signed event. A successful mutation response is returned only after the exact BFT command is finalized and applied. Read responses identify the projection source and include commit height/value hash where applicable. The feed currently uses a bounded height cursor rather than a fully opaque cursor.

## Media

Binary media is not embedded in BFT commands. A client computes SHA-256, uploads bytes to one or more content-addressed stores, and submits the hash, media type and byte length in the signed event. A publication is not shown with a verified attachment until the hash is checked. Protocol 0.1 must reject active content, HTML, SVG scripts and files exceeding configured limits. Media availability is replicated separately; a hash proves integrity, not availability.

## Privacy and moderation

- Protocol 0.1 public posts are public by design. Private direct messages remain in the existing E2EE messenger and must never be copied into social posts.
- Do not expose private profile vault fields, email addresses, access tokens or controller private keys.
- Moderation is an auditable signed event with scope, reason code, evidence references and appeal path. It may hide content in a particular node's presentation policy but cannot rewrite or erase the original signed event from history.
- A local node may apply stricter local display policy, but must label local filtering and must not misrepresent it as global deletion.
- Anti-spam limits are deterministic protocol parameters or local presentation limits; paid posting is not required.

## Delivery and rollout gates

1. Implement deterministic BFT projection and command validation on every validator.
2. Add HTTP routes that call the existing signed-request verifier and wait for exact commit-certificate finality.
3. Add browser client for profile, publish, feed, repost and community reads.
4. Add content-addressed media storage and replication.
5. Run multi-validator tests: same commands, same projection hash, duplicate/replay rejection, restart/replay, leader change, unavailable peer and malformed signature.
6. Only then enable public feed writes. Until then the UI must label local drafts as local and must not imply network publication.

## Explicit non-goals for 0.1

No central social database, no unilateral platform account deletion, no hidden rewriting of posts, no plaintext storage of messenger content, no ranking algorithm that overrides chronological feed by default, and no claim that GitHub Pages itself is a network node.
