"""RIC 0.2 offline simulator. Standard library only; no transport, no real identities."""
from __future__ import annotations
import copy, hashlib, json, re, unicodedata
from dataclasses import dataclass

SCHEMA = "ric/0.2-offline"
MAX_INT = 2**53 - 1
MAX_BYTES = 32_768
MAX_DEPTH = 24
MAX_NODES = 4096
MAX_SESSION_EVENTS = 512  # bounded disposable fixture session, no rotation/recovery
MAX_SKEW = 2  # fictional clock tolerance in seconds; expiry is exclusive
MAX_REUSE_WINDOW = 86_400  # seconds, measured from earlier reported offer clock
ZERO = "0" * 64
ID = re.compile(r"DEMO-[A-Z0-9-]{1,50}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
KEY = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
METHODS = {"sum_integers", "count_zero"}
ROLES = {"producer", "reproducer"}
VERDICTS = {"PASS", "FAIL", "UNVERIFIED"}

class Invalid(ValueError): pass
class Hold(ValueError): pass
class ReuseClockHold(Hold):
    def __init__(self, reason, reuse_id):
        super().__init__(reason)
        self.reuse_id=reuse_id

class ClockHold(Hold):
    def __init__(self, reason, key):
        super().__init__(reason)
        self.key=key

def require(cond, message):
    if not cond: raise Invalid(message)

def gate(cond, message):
    if not cond: raise Hold(message)

def integer(x):
    return type(x) is int and -MAX_INT <= x <= MAX_INT

def stamp(x):
    require(integer(x) and x >= 0, "invalid_clock")
    return x

def sid(x):
    require(type(x) is str and ID.fullmatch(x), "invalid_synthetic_id")
    return x

def hex64(x):
    require(type(x) is str and HEX.fullmatch(x), "invalid_digest")
    return x

def fields(obj, names):
    require(type(obj) is dict and set(obj) == set(names.split()), "wrong_fields")

JOIN_CONTROLS={"\u200c","\u200d"}  # legitimate joining in scripts/emoji; no bidi controls
def unsafe_text_char(ch):
    return unicodedata.category(ch) in {"Cc","Cf","Zl","Zp"} and ch not in JOIN_CONTROLS

def textval(s, limit=300):
    require(type(s) is str and 0 < len(s) <= limit, "invalid_text")
    # Human approval text is deliberately single-line, visible text in this fixture.
    # Reject controls, except the two script/emoji join controls. No bidi overrides.
    require(not any(unsafe_text_char(ch) for ch in s),
            "unsafe_approval_text")
    # Join controls/variation selectors alone must not form an apparently blank approval field.
    require(any(unicodedata.category(ch)[0] in {"L","N","P","S"} for ch in s),"invalid_text")
    return s

def ids(xs, nonempty=True):
    require(type(xs) is list and (not nonempty or len(xs)>0) and len(xs)<=100, "invalid_scope")
    for x in xs: sid(x)
    require(len(set(xs)) == len(xs), "duplicate_scope")
    require(xs == sorted(xs), "scope_must_be_sorted")
    return xs

def _string_size(value, remaining):
    """Exact compact JSON string byte length, after a cheap character-count bound."""
    require(len(value)+2<=remaining, "message_too_large")
    require(unicodedata.normalize("NFC",value)==value, "non_nfc")
    size=2
    for ch in value:
        n=ord(ch)
        require(not 0xD800<=n<=0xDFFF,"surrogate")
        if n<32: size+=2 if ch in "\b\t\n\f\r" else 6
        elif ch in ('"',chr(92)): size+=2
        else: size+=1 if n<128 else 2 if n<2048 else 3 if n<65536 else 4
        require(size<=remaining,"message_too_large")
    return size

def validate_tree(value,command_text=False):
    """Iterative bounded preflight BEFORE deepcopy/serialization (no recursive traversal)."""
    stack=[(value,0)]; seen=0; used=0
    while stack:
        val,depth=stack.pop(); seen+=1
        require(depth<=MAX_DEPTH and seen<=MAX_NODES,"json_complexity")
        if val is None: used+=4
        elif type(val) is bool: used+=4 if val else 5
        elif type(val) is int:
            require(integer(val),"unsafe_integer"); used+=len(str(val))
        elif type(val) is str:
            used+=_string_size(val,MAX_BYTES-used)
            if command_text:
                # Never retain literal invisible controls in command telemetry. Allow JSON
                # whitespace here; textval still rejects linebreaks in approval fields.
                require(not any(unsafe_text_char(ch) and ch not in "\r\n\t" for ch in val),"unsafe_approval_text")
        elif type(val) is list or type(val) is dict:
            n=len(val)
            require(seen+len(stack)+n<=MAX_NODES,"json_complexity")
            require(not n or depth<MAX_DEPTH,"json_complexity")
            used+=2+max(0,n-1)
            require(used<=MAX_BYTES,"message_too_large")
            if type(val) is dict:
                for k,v in val.items():
                    require(type(k) is str and len(k)<=64 and KEY.fullmatch(k),"invalid_key")
                    used+=len(k)+3 # quotes and colon
                    require(used<=MAX_BYTES,"message_too_large")
                    stack.append((v,depth+1))
            else:
                stack.extend((v,depth+1) for v in val)
        else: raise Invalid("unsupported_json_type")
        require(used<=MAX_BYTES,"message_too_large")
    return used

def canon(value,command_text=False):
    expected=validate_tree(value,command_text=command_text)
    raw=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")
    require(len(raw)==expected and len(raw)<=MAX_BYTES,"canonical_size_mismatch")
    return raw

def _pairs(pairs):
    d={}
    for k,v in pairs:
        require(k not in d, "duplicate_key")
        d[k]=v
    return d

def _reject_num(_):
    raise Invalid("float_or_nonfinite")

def load(raw):
    require(type(raw) is str,"not_text")
    # Length guard BEFORE UTF-8 encoding; scan nesting outside quoted strings before parsing.
    require(len(raw)<=MAX_BYTES,"message_too_large")
    require(len(raw.encode("utf-8",errors="surrogatepass"))<=MAX_BYTES,"message_too_large")
    depth=0; quoted=False; escaped=False
    for ch in raw:
        if quoted:
            if escaped: escaped=False
            elif ch==chr(92): escaped=True
            elif ch=='"': quoted=False
        elif ch=='"': quoted=True
        elif ch in "[{":
            depth+=1; require(depth<=MAX_DEPTH+1,"json_complexity")
        elif ch in "]}": depth-=1; require(depth>=0,"malformed_json")
    try:
        v=json.loads(raw,object_pairs_hook=_pairs,parse_float=_reject_num,parse_constant=_reject_num)
    except (json.JSONDecodeError,RecursionError,UnicodeError,ValueError) as e:
        if isinstance(e,Invalid): raise
        raise Invalid("malformed_json") from e
    canon(v)
    return v

def digest(obj):
    return hashlib.sha256(canon(obj)).hexdigest()

def fingerprint(h):
    hex64(h)
    return h[:8]+"…"+h[-8:]

def envelope(payload):
    return canon({"payload":payload,"digest":digest(payload)}).decode("utf-8")

def packet(raw):
    p=load(raw)
    fields(p,"payload digest"); hex64(p["digest"])
    gate(digest(p["payload"])==p["digest"], "digest_mismatch_possible_discretion_hold")
    return p["payload"],p["digest"]

def result(method, rows, scope):
    values={row["unit"]:row["value"] for row in rows}
    selected=[{"unit":u,"value":values[u]} for u in scope]
    total=sum(r["value"] for r in selected) if method=="sum_integers" else sum(r["value"]==0 for r in selected)
    require(integer(total), "unsafe_result")
    return {"rows":selected, "value":total}

def offer_payload(p):
    fields(p,"schema kind mode contract_id revision origin recipient investigation role scope input_manifest input_digest method required_blind reviewer_ids expires limits sharing")
    require(p["schema"]==SCHEMA and p["kind"]=="offer", "unsupported_schema")
    require(p["mode"]=="simulation_only", "not_simulation")
    for k in ("contract_id","origin","recipient","investigation"): sid(p[k])
    require(p["origin"]!=p["recipient"],"same_party")
    require(integer(p["revision"]) and p["revision"]>=1,"invalid_revision")
    require(p["role"] in ROLES and p["method"] in METHODS,"unsupported_role_or_method")
    ids(p["scope"])
    fields(p["input_manifest"],"source rows")
    require(p["input_manifest"]["source"]=="synthetic_fixture_only","nonfictional_input")
    rows=p["input_manifest"]["rows"]
    require(type(rows) is list and 0<len(rows)<=100,"invalid_rows")
    for r in rows:
        fields(r,"unit value"); sid(r["unit"]); require(integer(r["value"]), "invalid_value")
    units=ids([r["unit"] for r in rows])
    require(set(p["scope"])<=set(units),"unknown_unit")
    hex64(p["input_digest"]); gate(digest(p["input_manifest"])==p["input_digest"],"input_digest_mismatch")
    require(type(p["required_blind"]) is bool,"invalid_blind_rule")
    ids(p["reviewer_ids"])
    require(not set(p["reviewer_ids"]) & {p["origin"],p["recipient"]},"reviewer_not_separate")
    stamp(p["expires"])
    fields(p["limits"],"simulation_attempts live_dispatch delegation external_network spend")
    require(type(p["limits"]["simulation_attempts"]) is int and p["limits"]["simulation_attempts"]==1
      and all(p["limits"][k] is False for k in ("live_dispatch","delegation","external_network","spend")), "unsafe_limits")
    require(p["sharing"]=="synthetic_private_no_forward","unsafe_sharing")
    result(p["method"], rows, p["scope"])
    return p

def receipt_payload(p):
    fields(p,"schema kind mode contract_id revision contract_digest sender attempt receipt_id input_digest method completed output output_digest limitations")
    require(p["schema"]==SCHEMA and p["kind"]=="receipt" and p["mode"]=="simulation_only","unsupported_receipt")
    for k in ("contract_id","sender","attempt","receipt_id"): sid(p[k])
    require(integer(p["revision"]) and p["revision"]>=1,"invalid_revision")
    for k in ("contract_digest","input_digest","output_digest"): hex64(p[k])
    require(p["method"] in METHODS,"unsupported_method")
    ids(p["completed"]); fields(p["output"],"rows value")
    require(type(p["output"]["rows"]) is list,"invalid_rows")
    units=[]
    for r in p["output"]["rows"]:
        fields(r,"unit value"); units.append(sid(r["unit"])); require(integer(r["value"]),"invalid_value")
    require(units==p["completed"] and integer(p["output"]["value"]),"output_scope_mismatch")
    gate(digest(p["output"])==p["output_digest"],"output_digest_mismatch")
    textval(p["limitations"])
    return p

def review_payload(p):
    fields(p,"schema kind mode contract_id revision contract_digest receipt_digest reviewer review_id verdict blind_claim family method limitations evidence")
    require(p["schema"]==SCHEMA and p["kind"]=="review" and p["mode"]=="simulation_only","unsupported_review")
    for k in ("contract_id","reviewer","review_id"): sid(p[k])
    require(integer(p["revision"]) and p["revision"]>=1,"invalid_revision")
    for k in ("contract_digest","receipt_digest"): hex64(p[k])
    require(p["verdict"] in VERDICTS and type(p["blind_claim"]) is bool,"invalid_review")
    require(p["family"] in ("same","different","unknown","human"),"unsupported_family")
    require(p["method"] in ("deterministic_replay","manual_inspection"),"unsupported_review_method")
    textval(p["limitations"]); textval(p["evidence"])
    return p

def out(status, reason, **extra):
    return {"status":status,"reason":reason,**extra}

@dataclass
class EventLog:
    def __init__(self): self.events=[]
    @property
    def head(self): return self.events[-1]["hash"] if self.events else ZERO
    def append(self, command, response):
        event={"seq":len(self.events)+1,"previous":self.head,"command":command,"response":response}
        event["hash"]=digest(event)
        self.events.append(copy.deepcopy(event))

class Simulator:
    """Commands model local human actions. Actor IDs are fixtures, not authenticated subjects."""
    def __init__(self):
        self.contracts={}; self.policies={}; self.receipts={}; self.reviews={}
        self.acceptances={}; self.credits={}; self.quarantine=[]; self.exposures=set(); self.review_offers={}
        self.log=EventLog()
        self.withdraw_epochs={}; self.reuse_agreements={}; self.review_withdrawals=set()
    def _key(self,cid,revision):
        sid(cid); require(integer(revision) and revision>=1,"invalid_revision")
        return cid,revision
    def _c(self,cid,revision):
        key=self._key(cid,revision)
        gate(key in self.contracts,"unknown_contract")
        return self.contracts[key]
    def _clock(self,c,now,peer):
        stamp(now); stamp(peer)
        key=(c["payload"]["contract_id"],c["payload"]["revision"])
        reason=None
        if abs(now-peer)>MAX_SKEW: reason="clock_disagreement"
        elif max(now,peer)>=c["payload"]["expires"]: reason="expired_or_boundary"
        elif now<c["high_now"] or peer<c["high_peer"]: reason="clock_rollback"
        if reason:
            c["frozen"]=True
            raise ClockHold(reason,key)
        c["high_now"]=now; c["high_peer"]=peer
    def _policy(self,c,now,peer):
        self._clock(c,now,peer)
        p=c["payload"]
        result=[]
        for a,b in [(p["origin"],p["recipient"]),(p["recipient"],p["origin"])]:
            pol=self.policies.get((a,b))
            gate(pol is not None and pol["allow"] is True and max(now,peer)<pol["until"],"standing_policy_denies_or_unknown")
            gate(len(envelope(p).encode())<=pol["max_bytes"],"standing_size_limit")
            result.append(pol["version"])
        return result
    def _actor(self,actor,expected):
        sid(actor); require(actor==expected,"unauthorized_actor")
    def _open(self,c):
        gate(not c["frozen"] and not c["revoked"] and not c["superseded"],"contract_held_or_superseded")
    def _consents(self,c,now,peer):
        self._open(c); versions=self._policy(c,now,peer)
        gate(c["origin_approval"]==versions and c["recipient_approval"]==versions,"per_offer_approval_missing_or_stale")
        gate(c["committed"]==c["digest"] and c["received"],"commitment_or_received_offer_missing")
    def _snapshot(self):
        return copy.deepcopy({k:v for k,v in self.__dict__.items() if k!="log"})
    def _admission_refusal(self,reason):
        require(reason in ADMISSION_REASONS,"invalid_admission_reason")
        return out("REJECT",reason,admission="input_not_retained")
    def _record_refusal(self,reason):
        # A small bounded synthetic telemetry event, not a hash/attestation of rejected bytes.
        if reason not in ADMISSION_REASONS: reason="invalid_command_shape"
        cmd={"operation":"admission_refusal","args":{"reason":reason}}
        response=self._admission_refusal(reason)
        self.log.append(cmd,response)
        return response
    def run(self,operation,**kwargs):
        """Bound untrusted command before copying; serial fail-closed fixture transaction."""
        if len(self.log.events)>=MAX_SESSION_EVENTS:
            return out("HOLD","session_event_limit",admission="session_closed_no_event")
        try:
            require(type(operation) is str and len(operation)<=64 and operation in COMMANDS,"unknown_operation")
            cmd={"operation":operation,"args":kwargs}
            canon(cmd,command_text=True)
            cmd=copy.deepcopy(cmd)
        except (Invalid,TypeError,ValueError,RecursionError,UnicodeError,OverflowError) as e:
            # Avoid re-traversing or retaining arbitrary invalid input; reason codes are fixed.
            return self._record_refusal(str(e) if isinstance(e,Invalid) else "invalid_command_shape")
        before=self._snapshot()
        try:
            response=getattr(self,"_"+operation)(**copy.deepcopy(cmd["args"]))
            canon(response)
        except (Invalid,Hold,KeyError,TypeError,AttributeError,IndexError,OverflowError,RecursionError,UnicodeError) as e:
            for k,v in before.items(): setattr(self,k,v)
            if isinstance(e,ClockHold):
                self.contracts[e.key]["frozen"]=True
            if isinstance(e,ReuseClockHold):
                self.reuse_agreements[e.reuse_id]["blocked"]=True
            code=str(e) if isinstance(e,(Invalid,Hold)) else "invalid_command_shape"
            response=out("HOLD" if isinstance(e,Hold) else "REJECT",code)
        if response["status"]!="DUPLICATE":
            try: self.log.append(cmd,response)
            except (Invalid,RecursionError,UnicodeError,OverflowError):
                # A command and reply may be fine separately but exceed the event budget.
                # Roll back ALL effects, then append only a small refusal event.
                for k,v in before.items(): setattr(self,k,v)
                return self._record_refusal("event_size_or_encoding_limit")
        else:
            for k,v in before.items(): setattr(self,k,v)
        return copy.deepcopy(response)
    def _set_policy(self,owner,other,version,allow,until,max_bytes):
        sid(owner); sid(other); require(owner!=other,"same_party")
        require(integer(version) and version>=1 and type(allow) is bool,"invalid_policy")
        require(integer(max_bytes) and 1<=max_bytes<=MAX_BYTES,"invalid_policy_size"); stamp(until)
        key=(owner,other); new={"version":version,"allow":allow,"until":until,"max_bytes":max_bytes}
        old=self.policies.get(key)
        if old==new: return out("DUPLICATE","same_policy")
        gate(old is None or version>old["version"],"stale_policy_revision")
        self.policies[key]=new
        return out("PASS","synthetic_standing_policy_recorded")
    def _propose(self,payload):
        p=offer_payload(payload); key=self._key(p["contract_id"],p["revision"]); h=digest(p)
        old=self.contracts.get(key)
        if old:
            if old["digest"]==h: return out("DUPLICATE","same_offer")
            self.quarantine.append({"kind":"conflicting_offer","digest":h,"payload":p})
            old["frozen"]=True
            self._reassess(old)
            return out("HOLD","same_revision_conflict")
        earlier=[c for k,c in self.contracts.items() if k[0]==p["contract_id"]]
        if earlier:
            latest=max(earlier,key=lambda c:c["payload"]["revision"])
            gate(p["revision"]==latest["payload"]["revision"]+1,"nonconsecutive_revision")
            require(p["origin"]==latest["payload"]["origin"],"origin_changed")
            # Revision creation does not grant permission; block old revision's future use.
            latest["superseded"]=True
            # A prior started attempt, even on old revision, blocks new grants until reconciliation (not supported).
            if latest["grant"] is not None or latest["ambiguous"]: latest["frozen"]=True
        else: require(p["revision"]==1,"first_revision_required")
        self.contracts[key]={"payload":p,"digest":h,"committed":None,"origin_approval":None,
          "recipient_approval":None,"received":False,"offered":False,"grant":None,"started":False,
          "ambiguous":False,"frozen":False,"revoked":False,"superseded":False,"receipt":None,
          "high_now":0,"high_peer":0}
        return out("PASS","proposed_not_authorized",digest=h,fingerprint=fingerprint(h))
    def _commit(self,cid,revision,actor,expected_digest):
        c=self._c(cid,revision); self._open(c); self._actor(actor,c["payload"]["origin"])
        hex64(expected_digest); gate(expected_digest==c["digest"],"origin_commitment_mismatch")
        if c["committed"]==expected_digest: return out("DUPLICATE","same_commitment")
        c["committed"]=expected_digest
        return out("PASS","simulated_independent_owner_commitment")
    def _approve(self,cid,revision,actor,approved_digest,now,peer):
        c=self._c(cid,revision); self._open(c)
        p=c["payload"]; hex64(approved_digest); gate(approved_digest==c["digest"]==c["committed"],"approval_or_commitment_mismatch")
        versions=self._policy(c,now,peer)
        if actor==p["origin"]: key="origin_approval"
        elif actor==p["recipient"]:
            gate(c["received"],"offer_not_received")
            key="recipient_approval"
        else: raise Invalid("unauthorized_actor")
        if c[key]==versions: return out("DUPLICATE","same_approval")
        c[key]=versions
        return out("PASS","exact_digest_approval_recorded",policy_versions=versions)
    def _offer(self,cid,revision,actor,now,peer,discretion):
        c=self._c(cid,revision); self._open(c); self._actor(actor,c["payload"]["origin"])
        gate(discretion in ("allowed","held","unknown"),"unknown_discretion")
        if discretion!="allowed":
            c["frozen"]=True
            return out("HOLD","discretion_held_or_unknown_no_retry")
        versions=self._policy(c,now,peer)
        gate(c["origin_approval"]==versions and c["committed"]==c["digest"],"origin_approval_missing_or_stale")
        if c["offered"]: return out("DUPLICATE","same_offer_export")
        c["offered"]=True
        return out("PASS","fictional_export_only",packet=envelope(c["payload"]))
    def _reassess(self,c):
        if c["receipt"] is None: return
        direct={aid for aid,a in self.acceptances.items() if a["receipt"]==c["receipt"]}
        for aid,a in self.acceptances.items():
            if (aid in direct or set(a["parents"])&direct) and a["state"]=="accepted": a["state"]="reassess"
    def _receive_offer(self,cid,revision,actor,raw,now,peer):
        c=self._c(cid,revision); self._open(c); self._actor(actor,c["payload"]["recipient"])
        gate(c["offered"],"not_offered")
        versions=self._policy(c,now,peer)
        gate(c["origin_approval"]==versions,"origin_approval_missing_or_stale")
        try:
            p,h=packet(raw); offer_payload(p)
            gate(h==c["committed"]==c["digest"] and p==c["payload"],"independent_commitment_mismatch")
        except (Invalid,Hold) as e:
            self.quarantine.append({"kind":"offer_refusal","raw_sha256":hashlib.sha256(raw.encode("utf-8",errors="surrogatepass")).hexdigest(),"reason":str(e)})
            c["frozen"]=True
            return out("HOLD",str(e))
        if c["received"]: return out("DUPLICATE","same_received_offer")
        c["received"]=True
        return out("PASS","received_not_started")
    def _grant(self,cid,revision,actor,attempt,now,peer):
        c=self._c(cid,revision); self._actor(actor,c["payload"]["origin"]); self._consents(c,now,peer); sid(attempt)
        gate(not any(k[0]==cid and k[1]<revision and (v["grant"] is not None or v["ambiguous"]) for k,v in self.contracts.items()),"prior_attempt_requires_reconciliation")
        if c["grant"]==attempt: return out("DUPLICATE","same_grant")
        gate(c["grant"] is None and not c["ambiguous"],"attempt_limit_or_ambiguous")
        gate(not any(v["grant"]==attempt for v in self.contracts.values()),"attempt_id_reuse")
        c["grant"]=attempt
        return out("PASS","simulated_grant_only")
    def _start(self,cid,revision,actor,attempt,now,peer):
        c=self._c(cid,revision); self._actor(actor,c["payload"]["recipient"]); self._consents(c,now,peer)
        gate(c["grant"]==attempt and attempt is not None and not c["ambiguous"],"no_valid_grant")
        if c["started"]: return out("DUPLICATE","same_simulated_start")
        c["started"]=True
        return out("PASS","recorded_simulated_start_no_execution")
    def _lost_ack(self,cid,revision,actor):
        c=self._c(cid,revision); self._actor(actor,c["payload"]["origin"])
        if c["ambiguous"]: return out("DUPLICATE","already_ambiguous")
        gate(c["offered"],"no_offer")
        c["ambiguous"]=True; c["frozen"]=True
        return out("HOLD","lost_ack_reconcile_before_retry")
    def _cancel(self,cid,revision,actor):
        c=self._c(cid,revision); self._actor(actor,c["payload"]["origin"])
        c["frozen"]=True; c["ambiguous"]=True
        return out("HOLD","cancellation_remote_stop_unverified")
    def _acceptance_key(self,a):
        return a["contract_id"],a["revision"]
    def _pending_reuse(self,key):
        return any(tuple(x["payload"]["contract_key"])==key and not x["finalized"] and not x["blocked"]
                   and x["payload"]["epoch"]==self.withdraw_epochs.get(key,0)
                   for x in self.reuse_agreements.values())
    def _hold_withdrawal(self,direct,reason,root_key):
        # Explicitly traverse accepted reproduction parent links, and hold recognition's
        # active-use projection for reviewers of affected derived receipts as well.
        # Historical records themselves remain immutable.
        affected=set(direct)
        while True:
            linked={aid for aid,a in self.acceptances.items() if set(a["parents"])&affected}
            derived_receipts={self.acceptances[aid]["receipt"] for aid in affected|linked
                              if self.acceptances[aid]["role"]!="reviewer"}
            reviewers={aid for aid,a in self.acceptances.items()
                       if a["role"]=="reviewer" and a["receipt"] in derived_receipts}
            new=affected|linked|reviewers
            if new==affected: break
            affected=new
        keys={root_key}
        for aid in affected:
            a=self.acceptances[aid]; keys.add(self._acceptance_key(a))
            if aid in direct: a["consent_hold"]=reason
            elif not a.get("consent_hold"): a["consent_hold"]="dependency_withdrawal"
        for key in keys:
            # Re-consent can reactivate existing credited use only; it cannot revive
            # old attempt/acceptance authority on any directly or indirectly held revision.
            self.contracts[key]["frozen"]=True
            self.withdraw_epochs[key]=self.withdraw_epochs.get(key,0)+1
        return sorted(affected)
    def _revoke(self,cid,revision,actor):
        c=self._c(cid,revision); key=(cid,revision)
        require(actor in (c["payload"]["origin"],c["payload"]["recipient"]),"unauthorized_actor")
        direct={aid for aid,a in self.acceptances.items() if self._acceptance_key(a)==key}
        if c["revoked"] and not self._pending_reuse(key) and not any(self._active(self.acceptances[aid]) for aid in direct):
            return out("DUPLICATE","already_revoked")
        c["revoked"]=True; c["frozen"]=True
        affected=self._hold_withdrawal(direct,"party_withdrawal",key)
        return out("HOLD","local_revocation_remote_retention_unknown",affected=affected)
    def _revoke_review(self,review_digest,actor):
        hex64(review_digest); gate(review_digest in self.reviews,"unknown_review")
        v=self.reviews[review_digest]["payload"]; self._actor(actor,v["reviewer"])
        key=(v["contract_id"],v["revision"]); c=self._c(*key)
        direct={aid for aid,a in self.acceptances.items() if a["review"]==review_digest}
        if review_digest in self.review_withdrawals and not self._pending_reuse(key) and not any(self._active(self.acceptances[aid]) for aid in direct):
            return out("DUPLICATE","already_review_withdrawn")
        self.review_withdrawals.add(review_digest)
        # No new acceptance or work on that original revision; existing consent reuse only.
        c["frozen"]=True
        affected=self._hold_withdrawal(direct,"reviewer_withdrawal",key)
        return out("HOLD","local_review_withdrawal_remote_retention_unknown",affected=affected)
    def _reuse_candidates(self,key):
        c=self._c(*key)
        # Reconciliation is reuse of already credited and still scientifically accepted
        # evidence, never an attempt retry or a means to mint an unposted credit.
        gate(c["receipt"] in self.receipts and not self.receipts[c["receipt"]]["disputed"],
             "reuse_receipt_missing_or_disputed")
        selected=sorted(aid for aid,a in self.acceptances.items()
          if self._acceptance_key(a)==key and aid in self.credits and a.get("consent_hold"))
        gate(bool(selected),"no_held_historical_credit")
        gate(all(self.acceptances[aid]["state"]=="accepted" for aid in selected),
             "reuse_scientific_reassessment_required")
        # Do not allow reuse of a dependent review while the producer/reproducer's
        # explicitly recorded prerequisite credits are still inactive.
        all_direct=[a for a in self.acceptances.values() if self._acceptance_key(a)==key]
        gate(all(self._active(self.acceptances[parent]) for a in all_direct for parent in a["parents"]),
             "reuse_dependency_still_held")
        return selected
    def _reuse_policies(self,c,signers,now,peer):
        origin=c["payload"]["origin"]
        byte_count=len(envelope(c["payload"]).encode())+len(envelope(self.receipts[c["receipt"]]["payload"]).encode())
        versions=[]
        for other in signers:
            if other==origin: continue
            for a,b in ((origin,other),(other,origin)):
                pol=self.policies.get((a,b))
                gate(pol is not None and pol["allow"] is True and max(now,peer)<pol["until"],
                     "reuse_standing_policy_denies_or_unknown")
                gate(byte_count<=pol["max_bytes"],"reuse_standing_size_limit")
                versions.append({"owner":a,"other":b,"version":pol["version"]})
        return versions
    def _reuse_offer(self,cid,revision,actor,reuse_id,expires,now,peer):
        key=self._key(cid,revision); c=self._c(*key); self._actor(actor,c["payload"]["origin"]); sid(reuse_id)
        stamp(now); stamp(peer); stamp(expires)
        gate(abs(now-peer)<=MAX_SKEW and max(now,peer)<expires,"reuse_clock_or_expiry")
        gate(expires-min(now,peer)<=MAX_REUSE_WINDOW,"reuse_window_too_long")
        selected=self._reuse_candidates(key)
        epoch=self.withdraw_epochs.get(key,0)
        signers=sorted({c["payload"]["origin"],c["payload"]["recipient"]}|
           {self.reviews[self.acceptances[aid]["review"]]["payload"]["reviewer"] for aid in selected})
        versions=self._reuse_policies(c,signers,now,peer)
        payload={"schema":"ric/reuse/0.1-offline","mode":"simulation_only","purpose":"reuse_existing_credit_only",
           "reuse_id":reuse_id,"contract_key":[cid,revision],"contract_digest":c["digest"],
           "receipt_digest":c["receipt"],"epoch":epoch,"expires":expires,"signers":signers,"policy_versions":versions,
           "credits":[{"acceptance_id":aid,"credit_id":self.credits[aid]["credit_id"],
               "review_digest":self.acceptances[aid]["review"],"scope":self.acceptances[aid]["units"],
               "role":self.acceptances[aid]["role"]} for aid in selected],
           "new_work":False,"new_credit":False,"public":False}
        h=digest(payload); old=self.reuse_agreements.get(reuse_id)
        if old is not None:
            if old["digest"]==h: return out("DUPLICATE","same_reuse_offer")
            raise Hold("reuse_id_conflict")
        gate(not any(tuple(x["payload"]["contract_key"])==key and not x["finalized"] and not x["blocked"]
            and x["payload"]["epoch"]==epoch and max(now,peer)<x["payload"]["expires"]
            for x in self.reuse_agreements.values()),"other_reuse_offer_pending")
        self.reuse_agreements[reuse_id]={"payload":payload,"digest":h,"approvals":[],"finalized":False,
                                       "blocked":False,"high_now":now,"high_peer":peer}
        return out("PASS","reuse_offer_only_no_work",reuse_digest=h,packet=envelope(payload))
    def _reuse_current(self,reuse_id,approved_digest,now,peer):
        sid(reuse_id); hex64(approved_digest); stamp(now); stamp(peer)
        gate(reuse_id in self.reuse_agreements,"unknown_reuse_offer")
        a=self.reuse_agreements[reuse_id]; p=a["payload"]; key=tuple(p["contract_key"]); c=self._c(*key)
        gate(a["digest"]==approved_digest,"reuse_digest_mismatch")
        gate(not a["blocked"] and not a["finalized"],"reuse_closed")
        gate(p["epoch"]==self.withdraw_epochs.get(key,0),"reuse_withdrawal_changed")
        if abs(now-peer)>MAX_SKEW or max(now,peer)>=p["expires"] or now<a["high_now"] or peer<a["high_peer"]:
            raise ReuseClockHold("reuse_clock_or_expiry",reuse_id)
        gate(self._reuse_policies(c,p["signers"],now,peer)==p["policy_versions"],"reuse_policy_changed")
        selected=self._reuse_candidates(key)
        gate(selected==[x["acceptance_id"] for x in p["credits"]],"reuse_scope_changed")
        # Check historical pins as well as scope; no credit can be rewritten.
        gate(all(self.credits[x["acceptance_id"]]["credit_id"]==x["credit_id"]
                 and self.acceptances[x["acceptance_id"]]["review"]==x["review_digest"]
                 and self.acceptances[x["acceptance_id"]]["units"]==x["scope"]
                 and self.acceptances[x["acceptance_id"]]["role"]==x["role"] for x in p["credits"]),
             "reuse_credit_changed")
        a["high_now"]=now; a["high_peer"]=peer
        return a,c,selected
    def _reuse_approve(self,reuse_id,actor,approved_digest,now,peer):
        a,c,selected=self._reuse_current(reuse_id,approved_digest,now,peer); sid(actor)
        require(actor in a["payload"]["signers"],"unauthorized_reuse_signer")
        if actor in a["approvals"]: return out("DUPLICATE","same_reuse_approval")
        a["approvals"]=sorted(a["approvals"]+[actor])
        return out("PASS","synthetic_exact_reuse_approval")
    def _reuse_finalize(self,reuse_id,actor,approved_digest,now,peer):
        a,c,selected=self._reuse_current(reuse_id,approved_digest,now,peer)
        self._actor(actor,c["payload"]["origin"])
        gate(a["approvals"]==a["payload"]["signers"],"reuse_approvals_incomplete")
        for aid in selected: self.acceptances[aid].pop("consent_hold",None)
        a["finalized"]=True
        # Keep original contract frozen/revoked; no new attempt or credit is issued.
        return out("PASS","existing_credit_reuse_restored_no_new_work",restored=selected)
    def _forward(self,cid,revision,actor,destination):
        self._c(cid,revision); sid(actor); sid(destination)
        raise Invalid("onward_sharing_prohibited")
    def _receive_receipt(self,cid,revision,actor,raw,now,peer):
        c=self._c(cid,revision); p=c["payload"]; self._actor(actor,p["recipient"])
        try:
            r,h=packet(raw); receipt_payload(r)
            require((r["contract_id"],r["revision"],r["contract_digest"],r["sender"],r["attempt"],r["method"])==(cid,revision,c["digest"],actor,c["grant"],p["method"]),"cross_contract_or_attempt_binding")
            gate(r["input_digest"]==p["input_digest"],"input_digest_mismatch")
            require(set(r["completed"])<=set(p["scope"]),"out_of_scope")
            self._consents(c,now,peer); gate(c["started"],"no_simulated_start")
        except (Invalid,Hold) as e:
            self.quarantine.append({"kind":"receipt_refusal","raw_sha256":hashlib.sha256(raw.encode("utf-8",errors="surrogatepass")).hexdigest(),"reason":str(e)})
            return out("HOLD",str(e))
        if h in self.receipts: return out("DUPLICATE","same_receipt")
        if c["receipt"] is not None or any(v["payload"]["receipt_id"]==r["receipt_id"] for v in self.receipts.values()):
            self.quarantine.append({"kind":"conflicting_receipt","digest":h,"payload":r})
            c["frozen"]=True
            self._reassess(c)
            return out("HOLD","receipt_equivocation")
        self.receipts[h]={"payload":r,"disputed":False}
        c["receipt"]=h
        return out("PASS","receipt_in_quarantine",receipt_digest=h)
    def _expose(self,receipt_digest,reviewer):
        hex64(receipt_digest); sid(reviewer); gate(receipt_digest in self.receipts,"unknown_receipt")
        key=(receipt_digest,reviewer)
        if key in self.exposures: return out("DUPLICATE","exposure_already_recorded")
        self.exposures.add(key)
        # Late disclosure is conservative: suspend affected accepted evidence.
        for h,rv in self.reviews.items():
            if rv["payload"]["receipt_digest"]==receipt_digest and rv["payload"]["reviewer"]==reviewer:
                rv["blind"]=False
                affected={aid for aid,a in self.acceptances.items() if a["review"]==h and a["role"]!="reviewer"}
                for aid,a in self.acceptances.items():
                    if (aid in affected or set(a["parents"])&affected) and a["state"]=="accepted": a["state"]="reassess"
        return out("PASS","exposure_recorded")
    def _review_policy(self,c,reviewer,now,peer):
        self._clock(c,now,peer)
        origin=c["payload"]["origin"]
        versions=[]
        for key in ((origin,reviewer),(reviewer,origin)):
            pol=self.policies.get(key)
            gate(pol is not None and pol["allow"] is True and max(now,peer)<pol["until"],"review_standing_policy_denies_or_unknown")
            # Bound the fictional review packet by offer and quarantined receipt.
            byte_count=len(envelope(c["payload"]).encode())+len(envelope(self.receipts[c["receipt"]]["payload"]).encode())
            gate(byte_count<=pol["max_bytes"],"review_standing_size_limit")
            versions.append(pol["version"])
        return versions
    def _review_offer(self,cid,revision,actor,reviewer,receipt_digest,now,peer):
        c=self._c(cid,revision); self._actor(actor,c["payload"]["origin"]); self._consents(c,now,peer)
        require(reviewer in c["payload"]["reviewer_ids"],"reviewer_not_preapproved")
        gate(receipt_digest==c["receipt"] and receipt_digest in self.receipts,"review_receipt_missing")
        versions=self._review_policy(c,reviewer,now,peer)
        key=(receipt_digest,reviewer)
        record={"contract_digest":c["digest"],"receipt_digest":receipt_digest,"reviewer":reviewer,
                "policy_versions":versions,"approved":False}
        # Digest covers the immutable review offer (not mutable approval).
        review_digest=digest({k:v for k,v in record.items() if k!="approved"})
        record["digest"]=review_digest
        old=self.review_offers.get(key)
        if old and old["digest"]==review_digest: return out("DUPLICATE","same_review_offer",review_offer_digest=review_digest)
        self.review_offers[key]=record
        return out("PASS","synthetic_review_offer_only",review_offer_digest=review_digest)
    def _review_approve(self,cid,revision,actor,receipt_digest,review_offer_digest,now,peer):
        c=self._c(cid,revision); self._consents(c,now,peer)
        require(actor in c["payload"]["reviewer_ids"],"reviewer_not_preapproved")
        gate(receipt_digest==c["receipt"] and receipt_digest in self.receipts,"review_receipt_missing")
        versions=self._review_policy(c,actor,now,peer)
        offer=self.review_offers.get((receipt_digest,actor))
        gate(offer is not None and offer["digest"]==review_offer_digest and offer["policy_versions"]==versions,"review_offer_approval_missing_or_stale")
        if offer["approved"]: return out("DUPLICATE","same_review_approval")
        offer["approved"]=True
        return out("PASS","synthetic_reviewer_exact_offer_approval")
    def _lock_review(self,cid,revision,actor,raw,now,peer):
        c=self._c(cid,revision); self._consents(c,now,peer)
        v,h=packet(raw); review_payload(v); self._actor(actor,v["reviewer"])
        require(actor in c["payload"]["reviewer_ids"] and actor not in (c["payload"]["origin"],c["payload"]["recipient"]),"not_separate_or_preapproved_reviewer")
        require((v["contract_id"],v["revision"],v["contract_digest"],v["receipt_digest"])==(cid,revision,c["digest"],c["receipt"]),"wrong_review_binding")
        gate(c["receipt"] in self.receipts,"missing_receipt")
        gate(not self.receipts[c["receipt"]]["disputed"],"receipt_disputed")
        versions=self._review_policy(c,actor,now,peer)
        offer=self.review_offers.get((c["receipt"],actor))
        gate(offer is not None and offer["approved"] and offer["policy_versions"]==versions,"reviewer_approval_missing_or_stale")
        if h in self.reviews: return out("DUPLICATE","same_locked_review")
        old=[x for x in self.reviews.values() if x["payload"]["receipt_digest"]==c["receipt"]]
        gate(not any(x["payload"]["reviewer"]==actor or x["payload"]["review_id"]==v["review_id"] for x in self.reviews.values() if x["payload"]["receipt_digest"]==c["receipt"]),"reviewer_already_locked")
        receipt=self.receipts[c["receipt"]]["payload"]; p=c["payload"]
        expected=result(p["method"],p["input_manifest"]["rows"],receipt["completed"])
        gate(v["verdict"]!="PASS" or expected==receipt["output"],"pass_conflicts_with_deterministic_replay")
        blind=v["blind_claim"] and (c["receipt"],actor) not in self.exposures
        self.reviews[h]={"payload":v,"blind":blind}
        if any(x["payload"]["verdict"]!=v["verdict"] for x in old):
            c["frozen"]=True
            self._reassess(c)
            return out("HOLD","review_conflict",review_digest=h,blind=blind)
        return out("PASS","review_locked",review_digest=h,blind=blind,assurance="synthetic_declared_attributes_only")
    @staticmethod
    def _active(a):
        return a["state"]=="accepted" and not a.get("consent_hold")
    def _accepted_coverage(self,historical=False):
        coverage=set()
        for a in self.acceptances.values():
            if a["role"]=="producer" and (historical or self._active(a)):
                coverage.update((a["investigation"],a["input_digest"],a["method"],u) for u in a["units"])
        return coverage
    def _accept(self,cid,revision,actor,receipt_digest,review_digest,acceptance_id,role,scope,now,peer):
        c=self._c(cid,revision); p=c["payload"]; self._actor(actor,p["origin"]); self._consents(c,now,peer)
        sid(acceptance_id); hex64(receipt_digest); hex64(review_digest)
        gate(receipt_digest==c["receipt"] and receipt_digest in self.receipts and review_digest in self.reviews,"receipt_or_locked_review_missing")
        r=self.receipts[receipt_digest]; v=self.reviews[review_digest]
        gate(not r["disputed"] and v["payload"]["receipt_digest"]==receipt_digest,"wrong_or_disputed_evidence")
        gate(review_digest not in self.review_withdrawals and not any(a["receipt"]==receipt_digest and a.get("consent_hold") for a in self.acceptances.values()),
             "receipt_or_review_consent_held")
        require(role in ("producer","reproducer","reviewer"),"unsupported_credit_role")
        ids(scope,nonempty=role!="reviewer")
        require(set(scope)<=set(r["payload"]["completed"]),"unaccepted_scope")
        if role=="reviewer": require(scope==[],"review_credit_not_coverage")
        else:
            require(role==p["role"],"contract_role_mismatch")
            gate(v["payload"]["verdict"]=="PASS","verification_not_pass")
            gate(not p["required_blind"] or v["blind"],"blind_required")
        old=self.acceptances.get(acceptance_id)
        identity={"contract_id":cid,"revision":revision,"receipt":receipt_digest,"review":review_digest,
                  "role":role,"requested":scope}
        if old:
            if all(old[k]==val for k,val in identity.items()): return out("DUPLICATE","same_acceptance")
            raise Hold("acceptance_id_conflict")
        if role=="reviewer":
            gate(not any(a["receipt"]==receipt_digest and a["role"]==role and a["review"]==review_digest
                for a in self.acceptances.values()),"duplicate_contribution_acceptance")
        else:
            # Subsequent formal acceptance may name only previously unaccepted units of this receipt.
            earlier=set().union(*(set(a["units"]) for a in self.acceptances.values()
                if a["receipt"]==receipt_digest and a["role"]==role))
            gate(not (set(scope)&earlier),"scope_already_accepted_on_receipt")
        overlap=[]; parents=[]
        if role=="reproducer":
            sources=[(aid,a) for aid,a in self.acceptances.items() if a["role"]=="producer"
                and self._active(a) and a["investigation"]==p["investigation"]
                and a["input_digest"]==p["input_digest"] and a["method"]==p["method"]
                and a["contributor"]!=p["recipient"] and set(a["units"])&set(scope)]
            covered=set().union(*(set(a["units"]) for _,a in sources))
            gate(set(scope)<=covered,"reproduction_baseline_missing_or_same_producer")
            parents=sorted(aid for aid,_ in sources)
            # Same contributor cannot rebrand identical historical reproduction as new credit.
            old_repro=set().union(*(set(a["units"]) for a in self.acceptances.values()
                if a["role"]=="reproducer" and a["contributor"]==p["recipient"]
                and a["investigation"]==p["investigation"] and a["input_digest"]==p["input_digest"]
                and a["method"]==p["method"]))
            gate(not (set(scope)&old_repro),"reproduction_scope_already_accepted")
        if role=="producer":
            # Held or disputed historical reservations do not silently become awardable again.
            covered=self._accepted_coverage(historical=True)
            overlap=[u for u in scope if (p["investigation"],p["input_digest"],p["method"],u) in covered]
        units=[u for u in scope if u not in overlap]
        gate(role=="reviewer" or units,"no_new_scope_to_accept")
        credited_actor=v["payload"]["reviewer"] if role=="reviewer" else p["recipient"]
        self.acceptances[acceptance_id]={**identity,"units":units,"overlap":overlap,"state":"accepted",
          "investigation":p["investigation"],"input_digest":p["input_digest"],"method":p["method"],
          "parents":parents,"contributor":credited_actor,"steward":actor}
        return out("PASS","formal_acceptance",acceptance_id=acceptance_id,accepted_units=units,overlap_units=overlap)
    def _credit(self,acceptance_id,actor,now,peer):
        sid(acceptance_id); gate(acceptance_id in self.acceptances,"acceptance_required")
        a=self.acceptances[acceptance_id]; self._actor(actor,a["steward"])
        c=self._c(a["contract_id"],a["revision"]); self._consents(c,now,peer)
        gate(self._active(a),"acceptance_disputed_or_reassess")
        gate(all(self._active(self.acceptances[parent]) for parent in a["parents"]),"reproduction_parent_reassess")
        if acceptance_id in self.credits: return out("DUPLICATE","same_credit")
        rv=self.reviews[a["review"]]
        self.credits[acceptance_id]={"credit_id":digest({"acceptance_id":acceptance_id,"acceptance":a}),
          "acceptance_id":acceptance_id,"recipient":a["contributor"],"role":a["role"],"units":a["units"].copy(),
          "receipt":a["receipt"],"review":a["review"],"contract_digest":c["digest"],"parent_acceptance_ids":a["parents"].copy(),
          "mode":"simulation_only","public":False,
          "assurance":{"family_declared":rv["payload"]["family"],"method_declared":rv["payload"]["method"],
             "blind_under_fixture_assumptions":rv["blind"],"verdict":rv["payload"]["verdict"],
             "limitations":rv["payload"]["limitations"],"identity":"fictional_not_authenticated"}}
        return out("PASS","simulated_credit_appended",credit_id=self.credits[acceptance_id]["credit_id"])
    def _correct(self,receipt_digest,actor,reason):
        hex64(receipt_digest); textval(reason); gate(receipt_digest in self.receipts,"unknown_receipt")
        r=self.receipts[receipt_digest]; p=r["payload"]; c=self._c(p["contract_id"],p["revision"])
        self._actor(actor,c["payload"]["origin"])
        if r["disputed"]: return out("DUPLICATE","already_disputed")
        r["disputed"]=True; c["frozen"]=True
        affected=[]
        direct={aid for aid,a in self.acceptances.items() if a["receipt"]==receipt_digest}
        for aid,a in self.acceptances.items():
            if a["receipt"]==receipt_digest:
                a["state"]="disputed"; affected.append(aid)
            elif set(a["parents"])&direct:
                a["state"]="reassess"; affected.append(aid)
        return out("PASS","correction_appended_history_preserved",affected=sorted(affected))
    def _publish(self,acceptance_id,actor):
        sid(acceptance_id); sid(actor)
        raise Invalid("public_attribution_not_authorized")
    def _credit_projection(self,aid,credit):
        a=self.acceptances[aid]
        blind=self.reviews[credit["review"]]["blind"]
        prior=credit["assurance"]["blind_under_fixture_assumptions"]
        return {**copy.deepcopy(credit),
                "current_status":a["state"] if a["state"]!="accepted" else
                  ("consent_withdrawn_hold" if a.get("consent_hold")=="party_withdrawal" else
                   "consent_dependency_hold" if a.get("consent_hold")=="dependency_withdrawal" else
                   "reviewer_consent_hold" if a.get("consent_hold")=="reviewer_withdrawal" else "accepted"),
                "scientific_disposition":a["state"],"consent_hold":a.get("consent_hold"),
                "current_review_blind_under_fixture_assumptions":blind,
                "current_assurance_disposition":"reclassified_after_exposure" if prior and not blind else
                    "unchanged_from_issuance"}
    def _recognition_groups(self):
        # Non-public role-specific view. Multiple acceptance segments of one receipt
        # for the same role and contributor are one group, not a higher score.
        grouped={}
        for aid,credit in sorted(self.credits.items()):
            key=(credit["receipt"],credit["role"],credit["recipient"])
            view=grouped.setdefault(key,{"receipt":key[0],"role":key[1],"contributor":key[2],
                 "historical_units":set(),"active_units":set(),"statuses":set(),"public":False})
            view["historical_units"].update(credit["units"])
            if self._active(self.acceptances[aid]): view["active_units"].update(credit["units"])
            view["statuses"].add(self._credit_projection(aid,credit)["current_status"])
        return [{**g,"historical_units":sorted(g["historical_units"]),"active_units":sorted(g["active_units"]),
                 "statuses":sorted(g["statuses"])} for key,g in sorted(grouped.items())]
    def summary(self):
        coverage=sorted(self._accepted_coverage())
        return {"mode":"simulation_only","events":len(self.log.events),"head":self.log.head,
          "credit_count":len(self.credits),"active_credits":sum(self._active(self.acceptances[k]) for k in self.credits),
          "accepted_coverage_count":len(coverage),"coverage":[list(x) for x in coverage],
          "credits":[self._credit_projection(k,v) for k,v in sorted(self.credits.items())],
          "credit_counts_are_internal_audit_only":True,"recognition_groups":self._recognition_groups(),
          "session_event_limit":MAX_SESSION_EVENTS,"quarantined":len(self.quarantine)}

ADMISSION_REASONS={"unknown_operation","message_too_large","json_complexity","invalid_key",
    "non_nfc","surrogate","unsafe_integer","unsupported_json_type","canonical_size_mismatch",
    "invalid_command_shape","event_size_or_encoding_limit","unsafe_approval_text"}
COMMANDS={"set_policy","propose","commit","approve","offer","receive_offer","grant","start",
          "lost_ack","cancel","revoke","revoke_review","reuse_offer","reuse_approve","reuse_finalize","forward","receive_receipt","expose","review_offer","review_approve","lock_review","accept","credit","correct","publish"}

def replay(events,expected_head):
    """Validate full chain AND deterministic state transitions, against a supplied expected head."""
    hex64(expected_head); s=Simulator()
    for e in events:
        require(len(s.log.events)<MAX_SESSION_EVENTS,"session_event_limit")
        fields(e,"seq previous command response hash")
        require(e["seq"]==len(s.log.events)+1 and e["previous"]==s.log.head,"chain_discontinuity")
        require(digest({k:v for k,v in e.items() if k!="hash"})==e["hash"],"event_hash_mismatch")
        fields(e["command"],"operation args")
        if e["command"]["operation"]=="admission_refusal":
            fields(e["command"]["args"],"reason")
            reason=e["command"]["args"]["reason"]
            require(type(reason) is str and reason in ADMISSION_REASONS,"invalid_admission_reason")
            r=s._record_refusal(reason)
        else:
            r=s.run(e["command"]["operation"],**e["command"]["args"])
        require(r==e["response"] and s.log.events and s.log.events[-1]==e,"transition_replay_mismatch")
    require(s.log.head==expected_head,"head_mismatch")
    return s
