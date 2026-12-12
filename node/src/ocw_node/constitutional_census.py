"""Quorum-certified Constitutional Identity Census for OCW."""
from __future__ import annotations
import base64, hashlib, json, sqlite3
from pathlib import Path
from typing import Any, Mapping
import rfc8785
from cryptography.exceptions import InvalidSignature
from .state_checkpoint import _merkle_root, _validate_snapshot_contents, _validator_set_hash

CENSUS_DOMAIN = b"OCW-CONSTITUTIONAL-CENSUS-V1\n"
LEAF_DOMAIN = b"OCW-CENSUS-LEAF-V1\n"
NODE_DOMAIN = b"OCW-CENSUS-NODE-V1\n"
EMPTY_DOMAIN = b"OCW-CENSUS-EMPTY-V1\n"

class CensusError(ValueError):
    """Invalid census, proof, checkpoint, or validator certificate."""

def _b64e(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def _b64d(value):
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4-len(value)%4)%4))
    except (ValueError, TypeError) as exc:
        raise CensusError("invalid signature encoding") from exc
    if _b64e(raw) != value:
        raise CensusError("non-canonical signature encoding")
    return raw

def _leaf(entry):
    return hashlib.sha256(LEAF_DOMAIN + rfc8785.dumps(dict(entry))).digest()

def census_root(entries):
    level = [_leaf(x) for x in entries]
    if not level:
        return hashlib.sha256(EMPTY_DOMAIN).hexdigest()
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(NODE_DOMAIN+level[i]+level[i+1]).digest()
                 for i in range(0,len(level),2)]
    return level[0].hex()

def create_inclusion_proof(entries, index):
    if isinstance(index,bool) or not isinstance(index,int) or not 0 <= index < len(entries):
        raise CensusError("proof index out of range")
    level=[_leaf(x) for x in entries]; cursor=index; siblings=[]
    while len(level)>1:
        if len(level)%2: level.append(level[-1])
        sibling=cursor^1
        siblings.append({"side":"left" if sibling<cursor else "right","hash":level[sibling].hex()})
        level=[hashlib.sha256(NODE_DOMAIN+level[i]+level[i+1]).digest()
               for i in range(0,len(level),2)]
        cursor//=2
    return {"index":index,"count":len(entries),"siblings":siblings}

def verify_inclusion_proof(entry, proof, expected_root):
    if not isinstance(proof,Mapping) or set(proof)!={"index","count","siblings"}:
        raise CensusError("malformed inclusion proof")
    i,n,siblings=proof["index"],proof["count"],proof["siblings"]
    if (isinstance(i,bool) or not isinstance(i,int) or isinstance(n,bool)
        or not isinstance(n,int) or n<1 or not 0<=i<n or not isinstance(siblings,list)):
        raise CensusError("invalid proof index/count")
    depth=0; width=n
    while width>1: depth+=1; width=(width+1)//2
    if len(siblings)!=depth: raise CensusError("invalid proof path length")
    node=_leaf(entry); cursor=i; width=n
    for item in siblings:
        if not isinstance(item,Mapping) or set(item)!={"side","hash"}:
            raise CensusError("malformed proof sibling")
        try: sibling=bytes.fromhex(item["hash"])
        except (ValueError,TypeError) as exc: raise CensusError("invalid sibling hash") from exc
        if len(sibling)!=32 or item["hash"]!=sibling.hex(): raise CensusError("invalid sibling hash")
        side="left" if cursor%2 else "right"
        if width%2 and cursor==width-1:
            side="right"
            if sibling!=node: raise CensusError("invalid duplicated sibling")
        if item["side"]!=side: raise CensusError("proof direction mismatch")
        node=(hashlib.sha256(NODE_DOMAIN+sibling+node).digest() if side=="left"
              else hashlib.sha256(NODE_DOMAIN+node+sibling).digest())
        cursor//=2; width=(width+1)//2
    if node.hex()!=expected_root: raise CensusError("proof root mismatch")
    return True

def derive_eligible_entries(snapshot, eligible_statuses=("active",)):
    """All active valid ONE IDs at the certified height; humans and AI are equal."""
    _validate_snapshot_contents(snapshot)
    entries=[]
    for row in snapshot["tables"]["identities"]:
        if not isinstance(row,list) or len(row)!=5: raise CensusError("invalid identity row")
        one_id,revision,digest,document_json,status=row
        if status not in eligible_statuses: continue
        document=json.loads(document_json)
        if document.get("one_id")!=one_id or document.get("revision")!=revision:
            raise CensusError("identity row/document mismatch")
        entries.append({"one_id":one_id,"revision":revision,
                        "document_hash":digest,"eligibility":"eligible"})
    entries.sort(key=lambda x:x["one_id"])
    if len({x["one_id"] for x in entries})!=len(entries):
        raise CensusError("duplicate ONE ID")
    return entries

def _validate_entry(entry):
    if not isinstance(entry, Mapping) or set(entry) != {
        "one_id", "revision", "document_hash", "eligibility"
    }:
        raise CensusError("malformed census entry")
    if (not isinstance(entry["one_id"], str) or not entry["one_id"].startswith("one:")
            or isinstance(entry["revision"], bool) or not isinstance(entry["revision"], int)
            or entry["revision"] < 1 or entry["eligibility"] != "eligible"):
        raise CensusError("invalid census entry identity/revision/eligibility")
    digest = entry["document_hash"]
    try:
        raw = bytes.fromhex(digest)
    except (ValueError, TypeError) as exc:
        raise CensusError("invalid census document hash") from exc
    if len(raw) != 32 or digest != digest.lower():
        raise CensusError("invalid census document hash")
    return dict(entry)


def _statement(value):
    fields={"protocol","protocol_version","census_id","epoch","height","state_root",
            "validator_set_hash","ruleset_hash","entry_count","census_root"}
    if not isinstance(value,Mapping) or set(value)!=fields:
        raise CensusError("malformed census statement")
    if value["protocol"]!="ocw-constitutional-census" or value["protocol_version"]!="0.1.0":
        raise CensusError("unsupported census protocol")
    for key in ("epoch","height","entry_count"):
        x=value[key]
        if isinstance(x,bool) or not isinstance(x,int) or x<0: raise CensusError("invalid "+key)
    for key in ("state_root","validator_set_hash","ruleset_hash","census_root"):
        x=value[key]
        try: raw=bytes.fromhex(x)
        except (ValueError,TypeError): raise CensusError("invalid "+key)
        if len(raw)!=32 or x!=x.lower(): raise CensusError("invalid "+key)
    if not isinstance(value["census_id"],str) or not value["census_id"]:
        raise CensusError("invalid census_id")
    expected_id = hashlib.sha256(b"OCW-CENSUS-ID-V1\\n" + rfc8785.dumps({
        "epoch": value["epoch"], "height": value["height"],
        "state_root": value["state_root"], "ruleset_hash": value["ruleset_hash"],
    })).hexdigest()
    if value["census_id"] != expected_id:
        raise CensusError("census_id does not match its checkpoint/ruleset binding")
    return dict(value)

class ConstitutionalIdentityCensus:
    """Local census builder/store; BFT votes certify a deterministic full-registry census."""
    def __init__(self,database: str|Path,checkpoint_manager,rules_engine=None):
        self.database=str(database); self.checkpoint_manager=checkpoint_manager
        self.rules_engine=rules_engine
        self.admission_gate=None
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS census_certificates(
                census_id TEXT PRIMARY KEY,epoch INTEGER NOT NULL,height INTEGER NOT NULL,
                census_root TEXT NOT NULL,certificate_json BLOB NOT NULL,entries_json BLOB NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS census_vote_locks(
                epoch INTEGER NOT NULL,height INTEGER NOT NULL,ruleset_hash TEXT NOT NULL,
                census_root TEXT NOT NULL,vote_json BLOB NOT NULL,
                PRIMARY KEY(epoch,height,ruleset_hash))""")

    def build_vote(self,checkpoint_certificate,snapshot,ruleset_hash=None):
        if self.admission_gate is not None:
            self.admission_gate()
        if self.rules_engine is not None:
            self.rules_engine.require_bootstrap_verified()
        manager=self.checkpoint_manager; manager.verify_certificate(checkpoint_certificate)
        if self.rules_engine is not None:
            try:
                active_hash = self.rules_engine.hash_at(
                    checkpoint_certificate["epoch"], checkpoint_certificate["height"])
                if ruleset_hash is not None and ruleset_hash != active_hash:
                    raise CensusError("caller-supplied ruleset hash is not active at the checkpoint")
                ruleset_hash = active_hash
                rules = self.rules_engine.get_by_hash(active_hash)["rules"]
                eligible_statuses = rules["census"]["eligible_statuses"]
                if rules["census"]["one_vote_per_one_id"] is not True:
                    raise CensusError("active ruleset does not enforce one vote per ONE ID")
            except Exception as exc:
                raise CensusError("cannot resolve certified constitutional ruleset: " + str(exc)) from exc
        else:
            if not isinstance(ruleset_hash, str) or len(ruleset_hash) != 64:
                raise CensusError("ruleset_hash is required when no Constitutional Rules Engine is configured")
            eligible_statuses = ["active"]
        if (snapshot.get("epoch")!=checkpoint_certificate["epoch"]
            or snapshot.get("height")!=checkpoint_certificate["height"]
            or snapshot.get("state_root")!=checkpoint_certificate["state_root"]
            or _merkle_root(snapshot)!=checkpoint_certificate["state_root"]):
            raise CensusError("snapshot is not the certified checkpoint state")
        entries=derive_eligible_entries(snapshot, eligible_statuses); members=manager.engine.members
        statement={
            "protocol":"ocw-constitutional-census","protocol_version":"0.1.0",
            "census_id":hashlib.sha256(b"OCW-CENSUS-ID-V1\n"+rfc8785.dumps({
                "epoch":checkpoint_certificate["epoch"],"height":checkpoint_certificate["height"],
                "state_root":checkpoint_certificate["state_root"],"ruleset_hash":ruleset_hash})).hexdigest(),
            "epoch":checkpoint_certificate["epoch"],"height":checkpoint_certificate["height"],
            "state_root":checkpoint_certificate["state_root"],
            "validator_set_hash":_validator_set_hash(members),"ruleset_hash":ruleset_hash,
            "entry_count":len(entries),"census_root":census_root(entries)}
        statement=_statement(statement)
        signature=manager.engine.private_key.sign(CENSUS_DOMAIN+rfc8785.dumps(statement))
        vote={**statement,"validator_id":manager.engine.validator_id,"signature":_b64e(signature)}
        with sqlite3.connect(self.database) as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT census_root,vote_json FROM census_vote_locks WHERE epoch=? AND height=? AND ruleset_hash=?",
                           (statement["epoch"],statement["height"],ruleset_hash)).fetchone()
            if row:
                if row[0]!=statement["census_root"]: raise CensusError("census vote lock conflict")
                db.commit(); return json.loads(row[1])
            db.execute("INSERT INTO census_vote_locks VALUES(?,?,?,?,?)",
                       (statement["epoch"],statement["height"],ruleset_hash,statement["census_root"],
                        rfc8785.dumps(vote)))
            db.commit()
        return vote

    def assemble_certificate(self,votes,epoch=None):
        if not votes: raise CensusError("votes required")
        statement=_statement({k:v for k,v in votes[0].items() if k not in {"validator_id","signature"}})
        target_epoch = statement["epoch"] if epoch is None else epoch
        members=self.checkpoint_manager.members_for_epoch(target_epoch)
        if statement["validator_set_hash"]!=_validator_set_hash(members):
            raise CensusError("validator set mismatch")
        signers=set()
        for vote in votes:
            if not isinstance(vote,Mapping) or set(vote)!=set(statement)|{"validator_id","signature"}:
                raise CensusError("malformed census vote")
            if {k:vote[k] for k in statement}!=statement: raise CensusError("votes disagree")
            signer=vote["validator_id"]
            if signer in signers: raise CensusError("duplicate validator signer")
            key=members.validators.get(signer)
            if key is None: raise CensusError("unknown census signer")
            try: key.verify(_b64d(vote["signature"]),CENSUS_DOMAIN+rfc8785.dumps(statement))
            except (InvalidSignature,ValueError) as exc: raise CensusError("invalid census signature") from exc
            signers.add(signer)
        if len(signers)<members.quorum_size: raise CensusError("census certificate below BFT quorum")
        return {"statement":statement,"votes":[dict(v) for v in votes]}

    def verify_certificate(self,certificate,checkpoint_certificate):
        if not isinstance(certificate,Mapping) or set(certificate)!={"statement","votes"}:
            raise CensusError("malformed census certificate")
        statement=_statement(certificate["statement"])
        self.checkpoint_manager.verify_certificate(checkpoint_certificate)
        if any(statement[k]!=checkpoint_certificate[v] for k,v in
               (("epoch","epoch"),("height","height"),("state_root","state_root"))):
            raise CensusError("census/checkpoint binding mismatch")
        if self.rules_engine is not None:
            try:
                self.rules_engine.verify_checkpoint_ruleset(
                    statement["epoch"], statement["height"], statement["ruleset_hash"])
            except Exception as exc:
                raise CensusError("census uses an unknown, stale or unratified ruleset: " + str(exc)) from exc
        if self.assemble_certificate(certificate["votes"], epoch=statement["epoch"])["statement"]!=statement:
            raise CensusError("certificate statement mismatch")
        return True

    def store(self,certificate,entries,checkpoint_certificate):
        self.verify_certificate(certificate,checkpoint_certificate)
        statement=certificate["statement"]
        entries=[_validate_entry(x) for x in entries]
        if entries!=sorted(entries,key=lambda x:x["one_id"]): raise CensusError("entries not sorted")
        if len({x["one_id"] for x in entries}) != len(entries): raise CensusError("duplicate ONE ID in census roster")
        if len(entries)!=statement["entry_count"] or census_root(entries)!=statement["census_root"]:
            raise CensusError("entries do not match certified census root")
        encoded=rfc8785.dumps(certificate)
        with sqlite3.connect(self.database) as db:
            db.execute("BEGIN IMMEDIATE")
            old=db.execute("SELECT census_root,certificate_json FROM census_certificates WHERE census_id=?",
                           (statement["census_id"],)).fetchone()
            if old:
                if old[0]!=statement["census_root"] or bytes(old[1])!=encoded:
                    raise CensusError("conflicting census_id")
                db.commit(); return False
            db.execute("INSERT INTO census_certificates VALUES(?,?,?,?,?,?)",
                       (statement["census_id"],statement["epoch"],statement["height"],
                        statement["census_root"],encoded,rfc8785.dumps(entries)))
            db.commit()
        return True

    def proof_for(self,census_id,one_id):
        with sqlite3.connect(self.database) as db:
            row=db.execute("SELECT entries_json FROM census_certificates WHERE census_id=?",(census_id,)).fetchone()
        if row is None: raise CensusError("unknown census")
        entries=json.loads(row[0])
        for i,entry in enumerate(entries):
            if entry["one_id"]==one_id: return {"entry":entry,"proof":create_inclusion_proof(entries,i)}
        raise CensusError("ONE ID is not in this census")

    def verify_member(self,entry,proof,certificate,checkpoint_certificate):
        self.verify_certificate(certificate,checkpoint_certificate)
        statement=certificate["statement"]
        entry = _validate_entry(entry)
        verify_inclusion_proof(entry,proof,statement["census_root"])
        if proof["count"]!=statement["entry_count"]: raise CensusError("proof count mismatch")
        return True


    def entries_for(self, census_id: str) -> list[dict[str, Any]]:
        """Return the locally verified roster committed by a stored census certificate."""
        with sqlite3.connect(self.database) as db:
            row = db.execute(
                "SELECT entries_json FROM census_certificates WHERE census_id=?",
                (census_id,)).fetchone()
        if row is None:
            raise CensusError("unknown census")
        return json.loads(row[0])
