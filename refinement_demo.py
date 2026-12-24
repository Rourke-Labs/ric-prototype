"""Additional fictional F1-F4 end-to-end proof separate from the preserved baseline."""
import argparse,json
from pathlib import Path
from ric import canon,digest,envelope,replay
from fixtures import *

def build():
    s,p=prepare()
    rejected=s.run("receive_receipt",**ck(p),actor=PEER,raw="x"*40000,**timed())
    assert rejected["admission"]=="input_not_retained"
    bad=make_receipt(p); bad["limitations"]="Hidden\u202econtrol"
    hygiene=s.run("receive_receipt",**ck(p),actor=PEER,raw=json.dumps({"payload":bad,"digest":digest(bad)},ensure_ascii=True),**timed())
    assert hygiene["reason"]=="unsafe_approval_text"
    r,h=receive(s,p); v,j=lock(s,p,h)
    a,_=accept_credit(s,p,h,j,scope=UNITS[:1])
    b,_=accept_credit(s,p,h,j,aid="DEMO-ACCEPT-B",scope=UNITS[1:])
    before=s.summary()
    revoked=s.run("revoke",**ck(p),actor=PEER)
    after=s.summary()
    assert before["accepted_coverage_count"]==3 and before["credit_count"]==2
    assert after["accepted_coverage_count"]==0 and after["credit_count"]==2 and after["active_credits"]==0
    assert [x["scientific_disposition"] for x in after["credits"]]==["accepted","accepted"]
    assert replay(s.log.events,s.log.head).summary()==after
    return s,{"mode":"simulation_only","oversize_refusal":rejected,"unsafe_text_refusal":hygiene,
      "first_acceptance":a,"remainder_acceptance":b,"before_withdrawal":before,"withdrawal":revoked,"after_withdrawal":after}
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--out",type=Path,required=True); args=ap.parse_args()
    args.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    s,summary=build()
    with (args.out/"events.jsonl").open("xb") as f:
        for event in s.log.events:f.write(canon(event)+b"\n")
    with (args.out/"summary.json").open("x",encoding="utf-8") as f:
        json.dump(summary,f,ensure_ascii=False,indent=2,sort_keys=True); f.write("\n")
    print(json.dumps({"events":len(s.log.events),"head":s.log.head,
        "historical_credits":summary["after_withdrawal"]["credit_count"],
        "active_credits":summary["after_withdrawal"]["active_credits"],
        "prior_coverage":summary["before_withdrawal"]["accepted_coverage_count"],
        "current_coverage":summary["after_withdrawal"]["accepted_coverage_count"]},sort_keys=True))
if __name__=="__main__":main()
