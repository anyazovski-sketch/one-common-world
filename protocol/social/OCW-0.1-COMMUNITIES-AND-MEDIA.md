# OCW Communities and Replicated Media — protocol profile 0.1

## Community identity and governance

A community is a BFT-finalized social object with its own immutable community_id.
The ID is an opaque 128-bit-or-stronger random identifier encoded as URL-safe
characters. The creator's current ONE ID is recorded as the initial administrator.

The creator-signed community_create event contains:
- display name and description;
- visibility: public or private;
- join_policy: open, approval, or invite;
- governance: creator_admin.

The initial governance profile is intentionally conservative: the creator remains
the root administrator. Current admins can approve/invite members and assign
roles. Active members can publish. Moderators can perform limited membership
actions; only admins can change roles or remove members. The creator cannot be
removed or demoted by a membership event.

All mutations are ordinary OCW social BFT commands:
- community.create
- community.membership
- community.post.publish

Each event is signed by the acting ONE ID controller key. Validators verify the
current BFT-finalized identity document and the event signature before voting.
The local SQLite tables are deterministic materialized projections and are not
authoritative without a fresh BFT quorum and the corresponding commit certificate.

### Membership actions

- join: self-join, allowed for open and approval groups. Approval groups
  place the request in pending state.
- approve / invite: administrator-authorized activation.
- remove: administrator-authorized removal.
- promote / demote: administrator-authorized role changes.

Private community feed and member data are not returned to non-members. The
global feed includes only public community posts. Reposts of private community
posts are rejected.

## Community publications

A community_post event is signed by a current active member and references
community_id. It can include up to eight content-addressed image references.
Public community posts appear in the global feed and can be reposted by ONE IDs;
the repost preserves the original post ID.

## Content-addressed image storage

Images are immutable objects identified by lowercase SHA-256 digest:
ocw-media://sha256/<digest>.

The node accepts JPEG, PNG and WebP only, with a default 512 KiB per-image limit.
The node verifies the image signature, declared MIME type, size and SHA-256 digest.
Objects are stored under a digest-derived path and deduplicated. Every read verifies
the digest again.

A browser upload is authenticated by a short-lived ONE ID session and a signed
request. The receiving node stores the object and attempts replication to pinned
validator peers over the authenticated P2P channel (media.put). A successful
upload response requires at least two copies including the receiving node. Other
nodes can retrieve a missing object from pinned peers (media.get) and verify
the digest before caching it.

The BFT social event contains the immutable digest reference. The blob itself is
replicated separately; it is not embedded in BFT consensus messages. A replica
acknowledgement is transport-level evidence, not a separate BFT-certified
availability certificate. Operators should keep validator peer connectivity,
persistent node storage and backups healthy.

## Current implementation boundaries

This profile provides the first interoperable implementation of community
creation, membership, community posts, private-read checks, public reposts,
image upload, content-addressed persistence and peer replication hooks.

The implementation does not yet include community ownership transfer, arbitrary
community constitutions, moderator elections, expiring invitations, image
transcoding, malware scanning, thumbnail generation, garbage collection, or a
BFT-certified media-availability quorum. Those require separate protocol changes.
