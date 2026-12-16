"""Deterministic BFT materialized projection for public OCW social events.

This registry is a projection only: callers must invoke validate_consensus_command
before voting and apply_consensus_command only after a certified BFT commit.
"""
from __future__ import annotations

import base64
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .bft import value_digest
from .one_id import _b64d, verify_one_id

POST_DOMAIN = b"OCW-SOCIAL-POST-V1\n"
REPOST_DOMAIN = b"OCW-SOCIAL-REPOST-V1\n"
PROFILE_DOMAIN = b"OCW-SOCIAL-PROFILE-V1\n"
COMMUNITY_CREATE_DOMAIN = b"OCW-COMMUNITY-CREATE-V1\n"
COMMUNITY_MEMBER_DOMAIN = b"OCW-COMMUNITY-MEMBER-V1\n"
COMMUNITY_POST_DOMAIN = b"OCW-COMMUNITY-POST-V1\n"
OPERATIONS = {
    "social.post.publish": ("post", POST_DOMAIN),
    "social.post.repost": ("repost", REPOST_DOMAIN),
    "social.profile.update": ("profile", PROFILE_DOMAIN),
    "community.create": ("community_create", COMMUNITY_CREATE_DOMAIN),
    "community.membership": ("community_member", COMMUNITY_MEMBER_DOMAIN),
    "community.post.publish": ("community_post", COMMUNITY_POST_DOMAIN),
}
_ID = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


class SocialContentError(ValueError):
    """Invalid or inconsistent BFT social-content command."""


class BFTSocialContentRegistry:
    OPERATIONS = OPERATIONS

    def __init__(self, database: str | Path, identity_registry):
        if identity_registry is None or not callable(getattr(identity_registry, "get_current", None)):
            raise SocialContentError("current BFT ONE ID registry is required")
        self.database = str(database)
        self.identity_registry = identity_registry
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS social_events(
              event_id TEXT PRIMARY KEY, kind TEXT NOT NULL, author_one_id TEXT NOT NULL,
              event_json TEXT NOT NULL, epoch INTEGER NOT NULL, height INTEGER NOT NULL,
              value_hash TEXT NOT NULL, UNIQUE(epoch,height));
            CREATE INDEX IF NOT EXISTS social_events_feed
              ON social_events(kind, height DESC, event_id);
            CREATE TABLE IF NOT EXISTS communities(community_id TEXT PRIMARY KEY, creator_one_id TEXT NOT NULL, event_json TEXT NOT NULL, created_epoch INTEGER NOT NULL, created_height INTEGER NOT NULL);\n            CREATE TABLE IF NOT EXISTS community_members(community_id TEXT NOT NULL, member_one_id TEXT NOT NULL, role TEXT NOT NULL, status TEXT NOT NULL, updated_epoch INTEGER NOT NULL, updated_height INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(community_id,member_one_id));\n            CREATE TABLE IF NOT EXISTS social_commands(
              command_id TEXT PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,
              epoch INTEGER NOT NULL, height INTEGER NOT NULL, value_hash TEXT NOT NULL);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(community_members)")}
            if "revision" not in columns:
                db.execute("ALTER TABLE community_members ADD COLUMN revision INTEGER NOT NULL DEFAULT 1")

    def _connect(self):
        db=sqlite3.connect(self.database,timeout=30,isolation_level=None)
        db.row_factory=sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @staticmethod
    def _decode_signature(value):
        if not isinstance(value,str) or not re.fullmatch(r"[A-Za-z0-9_-]{86}",value):
            raise SocialContentError("event signature must be canonical base64url Ed25519")
        raw=base64.urlsafe_b64decode(value+"==")
        if len(raw)!=64 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode()!=value:
            raise SocialContentError("event signature encoding is invalid")
        return raw

    @staticmethod
    def _validate_attachments(attachments):
        for item in attachments:
            if (not isinstance(item,Mapping) or not re.fullmatch(r"[0-9a-f]{64}",str(item.get("sha256","")))
                    or item.get("mime") not in {"image/jpeg","image/png","image/webp"}
                    or isinstance(item.get("size"),bool) or not isinstance(item.get("size"),int)
                    or not 1<=item["size"]<=524288):
                raise SocialContentError("attachment must be a replicated content-addressed image reference")

    def _verify_event(self, event, identity):
        if not isinstance(event,Mapping) or event.get("protocol")!="ocw-social-event" or event.get("version")!=1:
            raise SocialContentError("unsupported social event")
        kind=event.get("kind")
        if kind not in {"post","repost","profile","community_create","community_member","community_post"}:
            raise SocialContentError("unsupported social event kind")
        if event.get("author_one_id") != identity.get("one_id"):
            raise SocialContentError("event author does not match ONE ID")
        event_id = event.get({"post":"post_id","repost":"repost_id","profile":"author_one_id","community_create":"community_id","community_member":"membership_id","community_post":"post_id"}[kind])
        if kind == "profile":
            event_id = f"{event_id}:profile:{event.get('revision')}"
        if kind != "profile" and (not isinstance(event_id,str) or not _ID.fullmatch(event_id)):
            raise SocialContentError("event identifier is invalid")
        if kind=="post":
            if (not isinstance(event.get("body"),str) or not 1<=len(event["body"])<=10000
                    or event.get("visibility") not in {"public","unlisted"}
                    or not isinstance(event.get("attachments"),list) or len(event["attachments"])>8):
                raise SocialContentError("post fields are invalid")
            self._validate_attachments(event["attachments"])
        elif kind=="community_create":
            rules=event.get("rules")
            if (not isinstance(event.get("name"),str) or not 2<=len(event["name"])<=80
                    or not isinstance(event.get("description",""),str) or len(event.get("description",""))>500
                    or not isinstance(rules,Mapping) or rules.get("visibility") not in {"public","private"}
                    or rules.get("join_policy") not in {"open","approval","invite"}
                    or rules.get("governance")!="creator_admin"):
                raise SocialContentError("community creation fields or governance rules are invalid")
        elif kind=="community_member":
            if (not isinstance(event.get("community_id"),str) or not _ID.fullmatch(event["community_id"])
                    or not isinstance(event.get("target_one_id"),str) or not 4<=len(event["target_one_id"])<=128
                    or event.get("action") not in {"join","approve","invite","remove","promote","demote"}
                    or event.get("role","member") not in {"member","moderator","admin"}
                    or isinstance(event.get("revision"),bool) or isinstance(event.get("revision"),bool) or not isinstance(event.get("revision"),int) or event["revision"]<1):
                raise SocialContentError("community membership fields are invalid")
        elif kind=="community_post":
            if (not isinstance(event.get("community_id"),str) or not _ID.fullmatch(event["community_id"])
                    or not isinstance(event.get("body"),str) or not 1<=len(event["body"])<=10000
                    or not isinstance(event.get("attachments"),list) or len(event["attachments"])>8):
                raise SocialContentError("community publication fields are invalid")
            self._validate_attachments(event["attachments"])
        elif kind=="repost":
            if (not isinstance(event.get("original_post_id"),str)
                    or not _ID.fullmatch(event["original_post_id"])
                    or not isinstance(event.get("commentary",""),str)
                    or len(event.get("commentary",""))>2000):
                raise SocialContentError("repost fields are invalid")
        else:
            if (isinstance(event.get("revision"),bool) or not isinstance(event.get("revision"),int)
                    or event["revision"]<1 or (event.get("avatar") is not None and not re.fullmatch(r"[0-9a-f]{64}",str(event.get("avatar"))))
                    or not isinstance(event.get("display_name"),str)
                    or not 1<=len(event["display_name"])<=128
                    or not isinstance(event.get("bio"),str) or len(event["bio"])>280):
                raise SocialContentError("profile fields are invalid")
        domain={"post":POST_DOMAIN,"repost":REPOST_DOMAIN,"profile":PROFILE_DOMAIN,"community_create":COMMUNITY_CREATE_DOMAIN,"community_member":COMMUNITY_MEMBER_DOMAIN,"community_post":COMMUNITY_POST_DOMAIN}[kind]
        unsigned={key:value for key,value in event.items() if key!="signature"}
        try:
            public=Ed25519PublicKey.from_public_bytes(_b64d(identity["controller"]["public_key"],32))
            public.verify(self._decode_signature(event.get("signature")),domain+rfc8785.dumps(unsigned))
        except (InvalidSignature,KeyError,TypeError,ValueError) as exc:
            raise SocialContentError("social event controller signature is invalid") from exc
        return kind, str(event_id)

    def validate_consensus_command(self, epoch: int, height: int,
                                   command: Mapping[str,Any], digest: str):
        if not isinstance(command,Mapping) or set(command)!={"operation","command_id","event","identity_document"}:
            raise SocialContentError("social BFT command has missing or unknown fields")
        operation=command["operation"]
        if operation not in OPERATIONS:
            raise SocialContentError("unsupported social BFT operation")
        if not isinstance(command["command_id"],str) or not _ID.fullmatch(command["command_id"]):
            raise SocialContentError("social command ID is invalid")
        if value_digest(dict(command))!=digest:
            raise SocialContentError("social command digest mismatch")
        identity=command["identity_document"]
        if not isinstance(identity,Mapping) or not verify_one_id(dict(identity)):
            raise SocialContentError("social command identity document is invalid")
        current=self.identity_registry.get_current(identity["one_id"])
        if not isinstance(current,Mapping) or dict(current)!=dict(identity):
            raise SocialContentError("social command must use the current BFT-finalized ONE ID")
        kind,event_id=self._verify_event(command["event"],identity)
        if OPERATIONS[operation][0]!=kind:
            raise SocialContentError("social event kind does not match BFT operation")
        event=command["event"]
        if kind=="community_create":
            with self._connect() as db:
                if db.execute("SELECT 1 FROM communities WHERE community_id=?",
                              (event["community_id"],)).fetchone():
                    raise SocialContentError("community ID already exists")
        elif kind in {"community_member","community_post"}:
            with self._connect() as db:
                group=db.execute("SELECT creator_one_id,event_json FROM communities WHERE community_id=?",
                                 (event["community_id"],)).fetchone()
                if group is None:
                    raise SocialContentError("community does not exist")
                actor=event["author_one_id"]
                actor_row=db.execute("SELECT role,status FROM community_members WHERE community_id=? AND member_one_id=?",
                                     (event["community_id"],actor)).fetchone()
                if kind=="community_post":
                    if actor_row is None or actor_row["status"]!="active":
                        raise SocialContentError("only active community members may publish")
                else:
                    action=event["action"];target=event["target_one_id"]
                    rules=json.loads(group["event_json"])["rules"]
                    target_row=db.execute("SELECT role,status,revision FROM community_members WHERE community_id=? AND member_one_id=?",
                                           (event["community_id"],target)).fetchone()
                    expected_revision=(target_row["revision"] if target_row else 0)+1
                    if event["revision"]!=expected_revision:
                        raise SocialContentError("community membership revision is stale or out of sequence")
                    actor_is_admin=actor==group["creator_one_id"] or (
                        actor_row is not None and actor_row["status"]=="active" and actor_row["role"]=="admin")
                    actor_is_moderator=(actor_row is not None and actor_row["status"]=="active"
                                        and actor_row["role"]=="moderator")
                    if event["revision"]!=expected_revision:
                        raise SocialContentError("community membership revision is stale or out of sequence")
                    if target==group["creator_one_id"] and action in {"remove","demote","promote"}:
                        raise SocialContentError("community creator membership is immutable")
                    if action=="join":
                        if target!=actor or rules["join_policy"] not in {"open","approval"}:
                            raise SocialContentError("self-join is only allowed for open or approval communities")
                        if target_row is not None and target_row["status"]!="removed":
                            raise SocialContentError("participant already has a community membership")
                    elif action=="approve":
                        if not (actor_is_admin or actor_is_moderator):
                            raise SocialContentError("approving a join request requires an administrator or moderator")
                        if target_row is None or target_row["status"]!="pending":
                            raise SocialContentError("only pending membership requests can be approved")
                    elif action=="invite":
                        if not actor_is_admin:
                            raise SocialContentError("inviting members requires an administrator")
                        if target_row is not None and target_row["status"]!="removed":
                            raise SocialContentError("participant already has a community membership")
                    elif action in {"promote","demote","remove"}:
                        if not actor_is_admin:
                            raise SocialContentError("member role changes require an administrator")
                        if target_row is None or target_row["status"]!="active":
                            raise SocialContentError("membership role changes require an active member")
                        if action=="promote" and event.get("role") not in {"moderator","admin"}:
                            raise SocialContentError("promotion must assign moderator or admin role")
                        if action=="promote" and event.get("role")=="admin" and actor!=group["creator_one_id"]:
                            raise SocialContentError("only the community creator may appoint another admin")
                    if action in {"join","approve","invite","demote","remove"} and event.get("role","member")!="member":
                        raise SocialContentError("this membership action must use the member role")
                    if self.identity_registry.get_current(target) is None:
                        raise SocialContentError("community member target is not a current ONE ID")
        if kind=="repost":
            with self._connect() as db:
                original=db.execute("SELECT event_json FROM social_events WHERE event_id=?",(command["event"]["original_post_id"],)).fetchone()
            if original is None:
                raise SocialContentError("repost target is not a finalized publication")
            original_event=json.loads(original["event_json"])
            if original_event.get("visibility")!="public":
                if original_event.get("kind")!="community_post":
                    raise SocialContentError("only public posts may be reposted")
                with self._connect() as db:
                    group=db.execute("SELECT event_json FROM communities WHERE community_id=?",
                                     (original_event.get("community_id"),)).fetchone()
                if group is None or json.loads(group["event_json"])["rules"]["visibility"]!="public":
                    raise SocialContentError("only public community posts may be reposted")
        with self._connect() as db:
            if db.execute("SELECT 1 FROM social_events WHERE event_id=?",(event_id,)).fetchone():
                raise SocialContentError("social event ID already exists")
            if db.execute("SELECT 1 FROM social_commands WHERE command_id=?",(command["command_id"],)).fetchone():
                raise SocialContentError("social command ID already exists")
        return True

    def apply_consensus_command(self, epoch: int, height: int,
                                command: Mapping[str,Any], digest: str):
        self.validate_consensus_command(epoch,height,command,digest)
        event=command["event"]
        kind,event_id=self._verify_event(event,command["identity_document"])
        encoded=rfc8785.dumps(dict(event)).decode("utf-8")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO social_events VALUES(?,?,?,?,?,?,?)",
                (event_id,kind,event["author_one_id"],encoded,epoch,height,digest))
            if kind=="community_create":
                db.execute("INSERT INTO communities VALUES(?,?,?,?,?)",
                    (event["community_id"],event["author_one_id"],encoded,epoch,height))
                db.execute("INSERT INTO community_members(community_id,member_one_id,role,status,updated_epoch,updated_height,revision) VALUES(?,?,?,?,?,?,?)",
                    (event["community_id"],event["author_one_id"],"admin","active",epoch,height,1))
            elif kind=="community_member":
                action=event["action"];target=event["target_one_id"]
                group=db.execute("SELECT event_json FROM communities WHERE community_id=?",
                                 (event["community_id"],)).fetchone()
                policy=json.loads(group["event_json"])["rules"]["join_policy"]
                status=("removed" if action=="remove" else
                        "pending" if action=="join" and policy=="approval" else "active")
                role="member" if action in {"join","approve","invite","demote","remove"} else event.get("role","member")
                db.execute("INSERT INTO community_members(community_id,member_one_id,role,status,updated_epoch,updated_height,revision) "
                           "VALUES(?,?,?,?,?,?,?) ON CONFLICT(community_id,member_one_id) DO UPDATE SET "
                           "role=excluded.role,status=excluded.status,updated_epoch=excluded.updated_epoch,"
                           "updated_height=excluded.updated_height,revision=excluded.revision",
                           (event["community_id"],target,role,status,epoch,height,event["revision"]))
            db.execute("INSERT INTO social_commands VALUES(?,?,?,?,?)",
                (command["command_id"],event_id,epoch,height,digest))
            db.commit()
        return {"status":"applied","event_id":event_id,"kind":kind,
                "epoch":epoch,"height":height,"value_hash":digest}

    def get_event(self,event_id: str):
        with self._connect() as db:
            row=db.execute("SELECT event_json,epoch,height,value_hash FROM social_events WHERE event_id=?",(event_id,)).fetchone()
        if row is None:return None
        return {"event":json.loads(row["event_json"]),"commit":{"epoch":row["epoch"],"height":row["height"],"value_hash":row["value_hash"]}}

    def feed(self, limit: int=50, before_height: int|None=None):
        if isinstance(limit,bool) or not isinstance(limit,int) or not 1<=limit<=100:
            raise SocialContentError("feed limit must be between 1 and 100")
        query=("SELECT event_json,epoch,height,value_hash FROM social_events WHERE ("
               "kind IN ('post','repost') OR (kind='community_post' AND "
               "json_extract(event_json,'$.community_id') IN "
               "(SELECT community_id FROM communities WHERE json_extract(event_json,'$.rules.visibility')='public')))")
        params=[]
        if before_height is not None:
            if isinstance(before_height,bool) or not isinstance(before_height,int) or before_height<1:
                raise SocialContentError("feed cursor height is invalid")
            query+=" AND height<?";params.append(before_height)
        query+=" ORDER BY height DESC,event_id DESC LIMIT ?";params.append(limit)
        with self._connect() as db:
            rows=db.execute(query,params).fetchall()
            items=[]
            for row in rows:
                event=json.loads(row["event_json"])
                item={"event":event,"commit":{"epoch":row["epoch"],"height":row["height"],"value_hash":row["value_hash"]}}
                if event.get("kind")=="repost":
                    original=db.execute(
                        "SELECT event_json,epoch,height,value_hash FROM social_events WHERE event_id=?",
                        (event.get("original_post_id"),)).fetchone()
                    if original is not None:
                        item["original"]={"event":json.loads(original["event_json"]),
                            "commit":{"epoch":original["epoch"],"height":original["height"],
                                      "value_hash":original["value_hash"]}}
                        original_event=item["original"]["event"]
                        if original_event.get("kind")=="community_post":
                            community=db.execute("SELECT event_json FROM communities WHERE community_id=?",
                                (original_event.get("community_id"),)).fetchone()
                            if community is not None:
                                item["original"]["community"]={"community_id":original_event["community_id"],
                                    "name":json.loads(community["event_json"])["name"]}
                if event.get("kind")=="community_post":
                    community=db.execute("SELECT event_json FROM communities WHERE community_id=?",
                        (event.get("community_id"),)).fetchone()
                    if community is not None:
                        item["community"]={"community_id":event["community_id"],
                            "name":json.loads(community["event_json"])["name"]}
                items.append(item)
        return items

    def profile_events(self, one_id: str):
        with self._connect() as db:
            rows=db.execute("SELECT event_json,epoch,height,value_hash FROM social_events WHERE author_one_id=? AND kind='profile' ORDER BY height DESC LIMIT 1",(one_id,)).fetchall()
        if not rows:return None
        r=rows[0]
        return {"event":json.loads(r["event_json"]),"commit":{"epoch":r["epoch"],"height":r["height"],"value_hash":r["value_hash"]}}


    def communities_feed(self, limit: int = 50, requester_one_id: str | None = None):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SocialContentError("community feed limit must be between 1 and 100")
        with self._connect() as db:
            rows = db.execute(
                "SELECT c.community_id,c.creator_one_id,c.event_json,c.created_height,"
                "(SELECT COUNT(*) FROM community_members m WHERE m.community_id=c.community_id AND m.status='active') AS members "
                "FROM communities c WHERE json_extract(c.event_json,'$.rules.visibility')='public' "
                "OR EXISTS (SELECT 1 FROM community_members m WHERE m.community_id=c.community_id "
                "AND m.member_one_id=? AND m.status='active') "
                "ORDER BY c.created_height DESC LIMIT ?", (requester_one_id or "", limit)).fetchall()
        return [{"community_id": r["community_id"], "creator_one_id": r["creator_one_id"],
                 "event": json.loads(r["event_json"]), "members": r["members"],
                 "height": r["created_height"]} for r in rows]

    def community_members(self, community_id: str):
        with self._connect() as db:
            rows = db.execute(
                "SELECT member_one_id,role,status,revision FROM community_members "
                "WHERE community_id=? ORDER BY member_one_id", (community_id,)).fetchall()
        return [dict(row) for row in rows]

    def community_feed(self, community_id: str, limit: int = 50):
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise SocialContentError("community feed limit must be between 1 and 100")
        with self._connect() as db:
            rows = db.execute(
                "SELECT event_json,epoch,height,value_hash FROM social_events "
                "WHERE kind='community_post' AND json_extract(event_json,'$.community_id')=? "
                "ORDER BY height DESC LIMIT ?", (community_id, limit)).fetchall()
        return [{"event": json.loads(r["event_json"]),
                 "commit": {"epoch": r["epoch"], "height": r["height"], "value_hash": r["value_hash"]}}
                for r in rows]


    def community_details(self, community_id: str):
        with self._connect() as db:
            row = db.execute(
                "SELECT community_id,creator_one_id,event_json,created_height FROM communities WHERE community_id=?",
                (community_id,)).fetchone()
        if row is None:
            return None
        return {"community_id": row["community_id"], "creator_one_id": row["creator_one_id"],
                "event": json.loads(row["event_json"]), "height": row["created_height"]}
