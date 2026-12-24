"""All names, data, clocks, and owner actions here are invented fixtures."""
from ric import SCHEMA, Simulator, digest, envelope, result

NOW=100
EXPIRY=200
ORIGIN="DEMO-LAB-A"
PEER="DEMO-LAB-B"
PEER2="DEMO-LAB-C"
REVIEWER="DEMO-REVIEWER-A"
REVIEWER2="DEMO-REVIEWER-B"
INV="DEMO-INVESTIGATION-A"
CID="DEMO-CONTRACT-A"
ATTEMPT="DEMO-ATTEMPT-A"
UNITS=["DEMO-ROW-A","DEMO-ROW-B","DEMO-ROW-C"]

def make_offer(cid=CID,revision=1,peer=PEER,inv=INV,role="producer",scope=None,method="sum_integers",expires=EXPIRY,values=(4,7,2),blind=True):
    manifest={"source":"synthetic_fixture_only","rows":[{"unit":u,"value":v} for u,v in zip(UNITS,values)]}
    return {"schema":SCHEMA,"kind":"offer","mode":"simulation_only","contract_id":cid,
      "revision":revision,"origin":ORIGIN,"recipient":peer,"investigation":inv,"role":role,
      "scope":UNITS.copy() if scope is None else list(scope),"input_manifest":manifest,
      "input_digest":digest(manifest),"method":method,"required_blind":blind,"reviewer_ids":[REVIEWER,REVIEWER2],"expires":expires,
      "limits":{"simulation_attempts":1,"live_dispatch":False,"delegation":False,"external_network":False,"spend":False},
      "sharing":"synthetic_private_no_forward"}

def ok(s,op,**kw):
    r=s.run(op,**kw)
    assert r["status"]=="PASS", (op,r)
    return r

def policy(s,owner,other,version=1,allow=True,until=500,max_bytes=16000):
    return ok(s,"set_policy",owner=owner,other=other,version=version,allow=allow,until=until,max_bytes=max_bytes)

def create(s=None,p=None):
    s=Simulator() if s is None else s
    p=make_offer() if p is None else p
    for a,b in ((p["origin"],p["recipient"]),(p["recipient"],p["origin"])):
        if (a,b) not in s.policies: policy(s,a,b)
    ok(s,"propose",payload=p)
    return s,p

def ck(p): return {"cid":p["contract_id"],"revision":p["revision"]}
def timed(): return {"now":NOW,"peer":NOW}

def prepare_offer(s,p):
    ok(s,"commit",**ck(p),actor=p["origin"],expected_digest=digest(p))
    ok(s,"approve",**ck(p),actor=p["origin"],approved_digest=digest(p),**timed())
    return ok(s,"offer",**ck(p),actor=p["origin"],discretion="allowed",**timed())["packet"]

def prepare(s=None,p=None,attempt=ATTEMPT,do_start=True):
    s,p=create(s,p)
    raw=prepare_offer(s,p)
    ok(s,"receive_offer",**ck(p),actor=p["recipient"],raw=raw,**timed())
    ok(s,"approve",**ck(p),actor=p["recipient"],approved_digest=digest(p),**timed())
    if do_start:
        ok(s,"grant",**ck(p),actor=p["origin"],attempt=attempt,**timed())
        ok(s,"start",**ck(p),actor=p["recipient"],attempt=attempt,**timed())
    return s,p

def make_receipt(p,attempt=ATTEMPT,rid="DEMO-RECEIPT-A",scope=None):
    scope=p["scope"].copy() if scope is None else list(scope)
    output=result(p["method"],p["input_manifest"]["rows"],scope)
    return {"schema":SCHEMA,"kind":"receipt","mode":"simulation_only","contract_id":p["contract_id"],
        "revision":p["revision"],"contract_digest":digest(p),"sender":p["recipient"],
        "attempt":attempt,"receipt_id":rid,"input_digest":p["input_digest"],"method":p["method"],
        "completed":scope,"output":output,"output_digest":digest(output),"limitations":"Synthetic fixture; no external observation."}

def receive(s,p,r=None,**kwargs):
    r=make_receipt(p,**kwargs) if r is None else r
    z=ok(s,"receive_receipt",**ck(p),actor=p["recipient"],raw=envelope(r),**timed())
    return r,z["receipt_digest"]

def make_review(p,h,reviewer=REVIEWER,rid="DEMO-REVIEW-A",verdict="PASS",blind=True,family="same"):
    return {"schema":SCHEMA,"kind":"review","mode":"simulation_only","contract_id":p["contract_id"],
      "revision":p["revision"],"contract_digest":digest(p),"receipt_digest":h,"reviewer":reviewer,
      "review_id":rid,"verdict":verdict,"blind_claim":blind,"family":family,
      "method":"deterministic_replay","limitations":"Synthetic role and exposure; no genuine human independence established.",
      "evidence":"Fixture review assertion; simulator separately checks PASS arithmetic."}

def authorize_reviewer(s,p,h,reviewer=REVIEWER):
    for a,b in ((p["origin"],reviewer),(reviewer,p["origin"])):
        if (a,b) not in s.policies: policy(s,a,b)
    z=ok(s,"review_offer",**ck(p),actor=p["origin"],reviewer=reviewer,receipt_digest=h,**timed())
    ok(s,"review_approve",**ck(p),actor=reviewer,receipt_digest=h,review_offer_digest=z["review_offer_digest"],**timed())

def lock(s,p,h,**kwargs):
    v=make_review(p,h,**kwargs)
    authorize_reviewer(s,p,h,v["reviewer"])
    z=ok(s,"lock_review",**ck(p),actor=v["reviewer"],raw=envelope(v),**timed())
    return v,z["review_digest"]

def accept_credit(s,p,h,j,aid="DEMO-ACCEPT-A",role=None,scope=None):
    role=p["role"] if role is None else role
    scope=([] if role=="reviewer" else p["scope"]) if scope is None else scope
    accepted=ok(s,"accept",**ck(p),actor=p["origin"],receipt_digest=h,review_digest=j,
          acceptance_id=aid,role=role,scope=scope,**timed())
    credit=ok(s,"credit",actor=p["origin"],acceptance_id=aid,**timed())
    return accepted,credit

def complete(s=None,p=None,attempt=ATTEMPT,rid="DEMO-RECEIPT-A",review_id="DEMO-REVIEW-A",aid="DEMO-ACCEPT-A"):
    s,p=prepare(s,p,attempt)
    r,h=receive(s,p,attempt=attempt,rid=rid)
    v,j=lock(s,p,h,rid=review_id)
    accept_credit(s,p,h,j,aid=aid)
    return s,p,r,h,j
