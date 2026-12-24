"""Reproduce a fictitious, deterministic end-to-end ledger in a new empty directory."""
import argparse, json
from pathlib import Path
from ric import canon, digest, replay, envelope, fingerprint
from fixtures import *

def demo():
    # A: sum with one separately credited review.
    s,p,r,h,j=complete()
    accept_credit(s,p,h,j,aid="DEMO-ACCEPT-REVIEW-A",role="reviewer")
    # B: null count, which is a valid result.
    null=make_offer(cid="DEMO-CONTRACT-B",inv="DEMO-INVESTIGATION-B",method="count_zero",peer=PEER2)
    s,q,r2,h2,j2=complete(s,null,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B",review_id="DEMO-REVIEW-B",aid="DEMO-ACCEPT-B")
    # C: baseline producer and separate reproduction of its synthetic dataset.
    c=make_offer(cid="DEMO-CONTRACT-C",inv="DEMO-INVESTIGATION-C",values=(5,-2,1))
    s,c,r3,h3,j3=complete(s,c,attempt="DEMO-ATTEMPT-C",rid="DEMO-RECEIPT-C",review_id="DEMO-REVIEW-C",aid="DEMO-ACCEPT-C")
    d=make_offer(cid="DEMO-CONTRACT-D",inv="DEMO-INVESTIGATION-C",values=(5,-2,1),role="reproducer",peer=PEER2)
    s,d,r4,h4,j4=complete(s,d,attempt="DEMO-ATTEMPT-D",rid="DEMO-RECEIPT-D",review_id="DEMO-REVIEW-D",aid="DEMO-ACCEPT-D")
    accept_credit(s,d,h4,j4,aid="DEMO-ACCEPT-REVIEW-D",role="reviewer")
    before=s.summary()
    duplicate=s.run("receive_receipt",**ck(d),actor=PEER2,raw=envelope(r4),**timed())
    assert duplicate["status"]=="DUPLICATE" and s.summary()==before
    reloaded=replay(s.log.events,s.log.head)
    assert reloaded.summary()==before
    correction=ok(s,"correct",receipt_digest=h3,actor=ORIGIN,reason="Fictional baseline correction; dependency review needed.")
    after=s.summary()
    assert before["accepted_coverage_count"]==9 and before["credit_count"]==6
    assert after["accepted_coverage_count"]==6 and after["credit_count"]==6 and after["active_credits"]==4
    assert replay(s.log.events,s.log.head).summary()==after
    return s,{"mode":"simulation_only","investigations":[
        {"id":p["investigation"],"method":p["method"],"result":r["output"]["value"]},
        {"id":q["investigation"],"method":q["method"],"result":r2["output"]["value"]},
        {"id":c["investigation"],"method":c["method"],"result":r3["output"]["value"],"reproduction":r4["output"]["value"]}],
        "fingerprint_example":fingerprint(digest(p)),"full_offer_digest":digest(p),
        "duplicate":duplicate,"before_correction":before,"correction":correction,"after_correction":after}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out",required=True,type=Path,help="new, nonexistent output directory")
    args=ap.parse_args()
    args.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    s,summary=demo()
    for name,obj in (("summary.json",summary),("sample-offer.json",make_offer())):
        with (args.out/name).open("x",encoding="utf-8",newline="\n") as f:
            json.dump(obj,f,ensure_ascii=False,indent=2,sort_keys=True); f.write("\n")
    with (args.out/"events.jsonl").open("xb") as f:
        for event in s.log.events: f.write(canon(event)+b"\n")
    samples=[
       {"z":"café","a":[True,None,-2]},
       {"a":"quote \" and slash / and backslash \\", "z":"\u2028\u2029","i":9007199254740991},
       {"payload":make_offer()}, {"empty":{},"list":[],"zero":0,"astral":"🌿"}
    ]
    vectors=[{"value":v,"canonical_utf8":canon(v).decode(),"sha256":digest(v)} for v in samples]
    with (args.out/"canonical-vectors.json").open("x",encoding="utf-8") as f: json.dump(vectors,f,ensure_ascii=False,indent=2); f.write("\n")
    print(json.dumps({"events":len(s.log.events),"before_credits":summary["before_correction"]["credit_count"],
      "before_coverage":summary["before_correction"]["accepted_coverage_count"],"after_active":summary["after_correction"]["active_credits"],
      "after_coverage":summary["after_correction"]["accepted_coverage_count"],"head":s.log.head},sort_keys=True))
if __name__=="__main__": main()
