"""Synthetic withdrawal/reuse demonstration; no new work or credit after withdrawal."""
import argparse,copy,json
from pathlib import Path
from ric import canon,load,replay
from fixtures import *

def reuse(s,p,rid):
    offer=ok(s,"reuse_offer",**ck(p),actor=p["origin"],reuse_id=rid,expires=400,now=250,peer=250)
    pay=load(offer["packet"])["payload"]; h=offer["reuse_digest"]
    for actor in pay["signers"]:
        ok(s,"reuse_approve",reuse_id=rid,actor=actor,approved_digest=h,now=250,peer=250)
    z=ok(s,"reuse_finalize",reuse_id=rid,actor=p["origin"],approved_digest=h,now=250,peer=250)
    return {"reuse_offer":pay,"reuse_digest":h,"finalization":z}

def build():
    s,p=prepare()
    r=make_receipt(p);r["limitations"]="Synthetic fixture — می‌خواهم 👨‍👩‍👧‍👦"
    r,h=receive(s,p,r);v,j=lock(s,p,h)
    accept_credit(s,p,h,j,aid="DEMO-ACCEPT-A",scope=UNITS[:1])
    accept_credit(s,p,h,j,aid="DEMO-ACCEPT-REMAINDER",scope=UNITS[1:])
    accept_credit(s,p,h,j,aid="DEMO-ACCEPT-REVIEW-A",role="reviewer")
    q=make_offer(cid="DEMO-CONTRACT-B",peer=PEER2,role="reproducer")
    s,q,r2,h2,j2=complete(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B",review_id="DEMO-REVIEW-B",aid="DEMO-ACCEPT-B")
    accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-REVIEW-B",role="reviewer")
    original=copy.deepcopy(s.credits); grants=sorted(c["grant"] for c in s.contracts.values())
    before=s.summary()
    w=s.run("revoke",**ck(p),actor=PEER)
    held=s.summary()
    first=reuse(s,p,"DEMO-REUSE-A"); first_restored=s.summary()
    second=reuse(s,q,"DEMO-REUSE-B"); fully_restored=s.summary()
    assert s.credits==original
    assert sorted(c["grant"] for c in s.contracts.values())==grants
    assert held["active_credits"]==0 and held["accepted_coverage_count"]==0
    assert first_restored["active_credits"]==3 and first_restored["accepted_coverage_count"]==3
    assert fully_restored["active_credits"]==5 and fully_restored["accepted_coverage_count"]==3
    assert len(fully_restored["recognition_groups"])==4
    assert replay(s.log.events,s.log.head).summary()==fully_restored
    return s,{"mode":"simulation_only","before_withdrawal":before,"withdrawal":w,"held":held,
       "baseline_reconciliation":first,"after_baseline_reuse":first_restored,
       "dependent_reconciliation":second,"after_both_reused":fully_restored,
       "new_credits":0,"new_grants":0}

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--out",type=Path,required=True);a=ap.parse_args()
    a.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    s,summary=build()
    with (a.out/"events.jsonl").open("xb") as f:
        for e in s.log.events:f.write(canon(e)+b"\n")
    with (a.out/"summary.json").open("x",encoding="utf-8") as f:
        json.dump(summary,f,ensure_ascii=False,indent=2,sort_keys=True);f.write("\n")
    print(json.dumps({"events":len(s.log.events),"head":s.log.head,"active_before":summary["before_withdrawal"]["active_credits"],
        "active_held":summary["held"]["active_credits"],"active_restored":summary["after_both_reused"]["active_credits"],
        "coverage_restored":summary["after_both_reused"]["accepted_coverage_count"],"new_grants":0,"new_credits":0},sort_keys=True))
if __name__=="__main__":main()
