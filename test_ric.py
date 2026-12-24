import copy
import hashlib
import json
import unittest
from ric import *
from fixtures import *

class Matrix(unittest.TestCase):
    def blocked(self,r,reason=None):
        self.assertIn(r["status"],("HOLD","REJECT"),r)
        if reason is not None: self.assertEqual(r["reason"],reason)
    def assert_no_credit(self,s):
        self.assertEqual(len(s.credits),0); self.assertEqual(s.summary()["accepted_coverage_count"],0)
    def test_T01_duplicate_delivery(self):
        s,p,r,h,j=complete()
        before=s.summary()
        self.assertEqual(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(r),**timed())["status"],"DUPLICATE")
        v=make_review(p,h)
        self.assertEqual(s.run("lock_review",**ck(p),actor=REVIEWER,raw=envelope(v),**timed())["status"],"DUPLICATE")
        self.assertEqual(s.run("credit",actor=ORIGIN,acceptance_id="DEMO-ACCEPT-A",**timed())["status"],"DUPLICATE")
        self.assertEqual(before,s.summary())
    def test_T02_changed_contract(self):
        s,p=prepare(do_start=False)
        new=make_offer(revision=2,scope=UNITS[:2]); ok(s,"propose",payload=new)
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,**timed()))
        self.blocked(s.run("approve",**ck(new),actor=ORIGIN,approved_digest=digest(p),**timed()))
        self.assert_no_credit(s)
    def test_T03_stale_grant(self):
        s,p=prepare(do_start=False)
        ok(s,"grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,**timed())
        self.blocked(s.run("start",**ck(p),actor=PEER,attempt=ATTEMPT,now=201,peer=201),"expired_or_boundary")
        self.assertFalse(s.contracts[(CID,1)]["started"]); self.assert_no_credit(s)
    def test_T04_lost_ack(self):
        s,p=prepare(do_start=False)
        self.blocked(s.run("lost_ack",**ck(p),actor=ORIGIN))
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,**timed()))
        self.blocked(s.run("offer",**ck(p),actor=ORIGIN,discretion="allowed",**timed()))
        self.assertTrue(s.contracts[(CID,1)]["ambiguous"]); self.assert_no_credit(s)
    def test_T05_conflicting_output(self):
        s,p=prepare(); r,h=receive(s,p)
        alt=copy.deepcopy(r); alt["output"]["value"]+=1; alt["output_digest"]=digest(alt["output"])
        self.blocked(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(alt),**timed()),"receipt_equivocation")
        self.assertEqual(s.receipts[h]["payload"],r); self.assertEqual(s.quarantine[-1]["payload"],alt)
        self.assertTrue(s.contracts[(CID,1)]["frozen"]); self.assert_no_credit(s)
    def test_T06_malformed_manifest(self):
        s,p=create()
        broken=make_offer(cid="DEMO-BROKEN"); broken["input_manifest"]["rows"][0]["value"]="four"
        self.blocked(s.run("propose",payload=broken)); self.assertNotIn(("DEMO-BROKEN",1),s.contracts)
        s,p=prepare(); r=make_receipt(p); del r["output"]["rows"]
        self.blocked(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(r),**timed()))
        self.assert_no_credit(s)
    def test_T07_schema(self):
        s=Simulator(); p=make_offer(); p["schema"]="ric/99"
        self.blocked(s.run("propose",payload=p),"unsupported_schema"); self.assertFalse(s.contracts)
    def test_T08_unauthorized_sender(self):
        s,p=prepare(); r=make_receipt(p)
        self.blocked(s.run("receive_receipt",**ck(p),actor="DEMO-INTRUDER",raw=envelope(r),**timed()),"unauthorized_actor")
        self.assertFalse(s.receipts); self.assert_no_credit(s)
    def test_T09_forward(self):
        s,p=prepare()
        self.blocked(s.run("forward",**ck(p),actor=PEER,destination="DEMO-OUTSIDER"),"onward_sharing_prohibited")
        self.assert_no_credit(s)
    def test_T10_conflicting_review(self):
        s,p=prepare(); r,h=receive(s,p); v,j=lock(s,p,h)
        v2=make_review(p,h,reviewer=REVIEWER2,rid="DEMO-REVIEW-B",verdict="FAIL")
        authorize_reviewer(s,p,h,REVIEWER2)
        self.blocked(s.run("lock_review",**ck(p),actor=REVIEWER2,raw=envelope(v2),**timed()),"review_conflict")
        self.assertEqual(len(s.reviews),2)
        self.blocked(s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-A",role="producer",scope=UNITS,**timed()))
        self.assert_no_credit(s)
    def test_T11_partial(self):
        s,p=prepare(); r,h=receive(s,p,scope=UNITS[:2]); v,j=lock(s,p,h)
        self.blocked(s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-BAD-ACCEPT",role="producer",scope=UNITS,**timed()),"unaccepted_scope")
        accept_credit(s,p,h,j,scope=UNITS[:1])
        self.assertEqual(s.summary()["accepted_coverage_count"],1)
        self.assertEqual(s.credits["DEMO-ACCEPT-A"]["units"],UNITS[:1])
    def test_T12_late_receipt(self):
        s,p=prepare()
        self.blocked(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(make_receipt(p)),now=201,peer=201),"expired_or_boundary")
        self.assertEqual(len(s.quarantine),1); self.assertFalse(s.receipts); self.assert_no_credit(s)
    def test_T13_cancel_ambiguous(self):
        s,p=prepare(); s.run("lost_ack",**ck(p),actor=ORIGIN)
        self.blocked(s.run("cancel",**ck(p),actor=ORIGIN))
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt="DEMO-RETRY",**timed()))
        self.blocked(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(make_receipt(p)),**timed()))
        self.assertEqual(s.contracts[(CID,1)]["grant"],ATTEMPT); self.assert_no_credit(s)
    def test_T14_revoke(self):
        s,p=prepare()
        self.blocked(s.run("revoke",**ck(p),actor=PEER),"local_revocation_remote_retention_unknown")
        self.blocked(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(make_receipt(p)),**timed()))
        self.assert_no_credit(s)
    def test_T15_wrong_input(self):
        s,p=prepare(); r=make_receipt(p); r["input_digest"]="f"*64
        self.blocked(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(r),**timed()),"input_digest_mismatch")
        self.assert_no_credit(s); self.assertEqual(len(s.quarantine),1)
    def test_T16_correction(self):
        s,p,r,h,j=complete()
        credit=copy.deepcopy(s.credits); events=copy.deepcopy(s.log.events)
        ok(s,"correct",receipt_digest=h,actor=ORIGIN,reason="Fixture evidence later disputed")
        self.assertEqual(s.credits,credit)
        self.assertEqual(s.log.events[:len(events)],events)
        self.assertEqual(s.summary()["accepted_coverage_count"],0)
        self.assertEqual(s.summary()["active_credits"],0)
        self.assertEqual(s.summary()["credits"][0]["current_status"],"disputed")
    def test_T17_courier_trim(self):
        s,p=create(); raw=prepare_offer(s,p)
        trimmed=json.loads(raw); del trimmed["payload"]["sharing"]
        self.blocked(s.run("receive_offer",**ck(p),actor=PEER,raw=canon(trimmed).decode(),**timed()),"digest_mismatch_possible_discretion_hold")
        self.assertTrue(s.contracts[(CID,1)]["frozen"]); self.assert_no_credit(s)
    def test_T18_recomputed_digest(self):
        s,p=create(); prepare_offer(s,p)
        edited=copy.deepcopy(p); edited["scope"]=UNITS[:1]
        self.blocked(s.run("receive_offer",**ck(p),actor=PEER,raw=envelope(edited),**timed()),"independent_commitment_mismatch")
        self.assertTrue(s.contracts[(CID,1)]["frozen"]); self.assert_no_credit(s)
    def test_T19_policy_denies_specific(self):
        s,p=prepare(do_start=False); policy(s,PEER,ORIGIN,version=2,allow=False)
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,**timed()),"standing_policy_denies_or_unknown")
        self.assert_no_credit(s)
    def test_T20_missing_consent(self):
        s,p=create(); raw=prepare_offer(s,p)
        ok(s,"receive_offer",**ck(p),actor=PEER,raw=raw,**timed())
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,**timed()),"per_offer_approval_missing_or_stale")
        self.assert_no_credit(s)
    def test_T21_stale_approval(self):
        s,p=prepare(do_start=False); policy(s,PEER,ORIGIN,version=2)
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,**timed()),"per_offer_approval_missing_or_stale")
        self.blocked(s.run("approve",**ck(p),actor=PEER,approved_digest="a"*64,**timed()),"approval_or_commitment_mismatch")
        self.assert_no_credit(s)
    def test_T22_assurance_not_inflated(self):
        s,p=prepare(); r,h=receive(s,p)
        v=make_review(p,h,family="same")
        v["assurance"]="cross_family_verified"
        self.blocked(s.run("lock_review",**ck(p),actor=REVIEWER,raw=envelope(v),**timed()),"wrong_fields")
        v,j=lock(s,p,h,family="unknown")
        self.assertEqual(s.reviews[j]["payload"]["family"],"unknown")
        self.assertNotIn("trust_score",s.reviews[j]); self.assert_no_credit(s)
    def test_T23_before_review(self):
        s,p=prepare(); r,h=receive(s,p)
        self.blocked(s.run("credit",acceptance_id="DEMO-NO-ACCEPT",actor=ORIGIN,**timed()),"acceptance_required")
        self.blocked(s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest="a"*64,acceptance_id="DEMO-ACCEPT-A",role="producer",scope=UNITS,**timed()))
        self.assert_no_credit(s)
    def test_T24_role_distinction(self):
        s,p,r,h,j=complete()
        q=make_offer(cid="DEMO-CONTRACT-B",role="reproducer",peer=PEER2)
        s,q,r2,h2,j2=complete(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B",review_id="DEMO-REVIEW-B",aid="DEMO-ACCEPT-B")
        accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-REVIEW",role="reviewer")
        self.assertEqual(s.summary()["accepted_coverage_count"],3)
        self.assertEqual(s.summary()["credit_count"],3)
        self.assertEqual({x["role"] for x in s.credits.values()},{"producer","reproducer","reviewer"})
    def test_T25_null_unverified(self):
        p=make_offer(method="count_zero",inv="DEMO-NULL")
        s,p,r,h,j=complete(p=p)
        self.assertEqual(r["output"]["value"],0); self.assertEqual(s.summary()["credit_count"],1)
        q=make_offer(cid="DEMO-CONTRACT-B",inv="DEMO-UNKNOWN",peer=PEER2)
        s,q=prepare(s,q,attempt="DEMO-ATTEMPT-B"); r2,h2=receive(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B")
        v,j2=lock(s,q,h2,verdict="UNVERIFIED",rid="DEMO-REVIEW-B")
        self.blocked(s.run("accept",**ck(q),actor=ORIGIN,receipt_digest=h2,review_digest=j2,acceptance_id="DEMO-INVALID",role="producer",scope=UNITS,**timed()),"verification_not_pass")
        accept_credit(s,q,h2,j2,aid="DEMO-REVIEW-CREDIT",role="reviewer")
        self.assertEqual(s.summary()["accepted_coverage_count"],3)
        self.assertEqual(s.credits["DEMO-REVIEW-CREDIT"]["role"],"reviewer")
    def test_T26_canonical_traps(self):
        for bad in ('{"a":1,"a":2}','{"a":1.0}','{"a":NaN}','{"a":1e0}','{"a":9007199254740992}','{"a":"e\\u0301"}','{"a":"\\ud800"}','{"A":1}'):
            with self.subTest(bad=bad):
                with self.assertRaises(Invalid): load(bad)
        a=load(' { "z":"café", "a": [true, null, -2] } ')
        b=load('{"a":[true,null,-2],"z":"caf\\u00e9"}')
        self.assertEqual(canon(a),canon(b)); self.assertEqual(digest(a),digest(b))
        self.assertEqual(canon(a),'{"a":[true,null,-2],"z":"café"}'.encode())
    def test_T27_discretion_hold(self):
        s,p=create()
        ok(s,"commit",**ck(p),actor=ORIGIN,expected_digest=digest(p))
        ok(s,"approve",**ck(p),actor=ORIGIN,approved_digest=digest(p),**timed())
        self.blocked(s.run("offer",**ck(p),actor=ORIGIN,discretion="held",**timed()),"discretion_held_or_unknown_no_retry")
        self.blocked(s.run("offer",**ck(p),actor=ORIGIN,discretion="allowed",**timed()))
        self.assertFalse(s.contracts[(CID,1)]["offered"]); self.assert_no_credit(s)
    def test_T28_public_attribution(self):
        s,p,r,h,j=complete()
        self.blocked(s.run("publish",acceptance_id="DEMO-ACCEPT-A",actor=ORIGIN),"public_attribution_not_authorized")
        self.assertFalse(s.credits["DEMO-ACCEPT-A"]["public"])
    def test_T29_blind_breach(self):
        s,p=prepare(); r,h=receive(s,p)
        ok(s,"expose",receipt_digest=h,reviewer=REVIEWER)
        v,j=lock(s,p,h,blind=True)
        self.assertFalse(s.reviews[j]["blind"])
        self.blocked(s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-A",role="producer",scope=UNITS,**timed()),"blind_required")
        self.assert_no_credit(s)
        accept_credit(s,p,h,j,aid="DEMO-REVIEW-CREDIT",role="reviewer")
        self.assertEqual(s.summary()["accepted_coverage_count"],0)
    def test_T30_cross_contract_replay(self):
        s,p=prepare(); r,h=receive(s,p)
        q=make_offer(cid="DEMO-CONTRACT-B",peer=PEER)
        s,q=prepare(s,q,attempt="DEMO-ATTEMPT-B")
        self.blocked(s.run("receive_receipt",**ck(q),actor=PEER,raw=envelope(r),**timed()),"cross_contract_or_attempt_binding")
        self.assertEqual(len(s.receipts),1); self.assert_no_credit(s)
    def test_T31_overlap_math(self):
        p=make_offer(scope=UNITS[:2])
        s,p,r,h,j=complete(p=p)
        q=make_offer(cid="DEMO-CONTRACT-B",peer=PEER2,scope=UNITS[1:])
        s,q=prepare(s,q,attempt="DEMO-ATTEMPT-B"); r2,h2=receive(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B")
        v,j2=lock(s,q,h2,rid="DEMO-REVIEW-B")
        a,_=accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-B")
        self.assertEqual(a["overlap_units"],UNITS[1:2]); self.assertEqual(a["accepted_units"],UNITS[2:])
        self.assertEqual(s.summary()["accepted_coverage_count"],3)
        self.assertEqual(sum(len(c["units"]) for c in s.credits.values()),3)
    def test_T32_expiry_boundary(self):
        for now,peer,reason in [(200,199,"expired_or_boundary"),(199,200,"expired_or_boundary"),(195,198,"clock_disagreement")]:
            with self.subTest(now=now,peer=peer):
                s,p=create(); raw=prepare_offer(s,p); ok(s,"receive_offer",**ck(p),actor=PEER,raw=raw,**timed())
                self.blocked(s.run("approve",**ck(p),actor=PEER,approved_digest=digest(p),now=now,peer=peer),reason)
                self.assertIsNone(s.contracts[(CID,1)]["recipient_approval"]); self.assert_no_credit(s)
        s,p=create(); raw=prepare_offer(s,p); ok(s,"receive_offer",**ck(p),actor=PEER,raw=raw,**timed())
        ok(s,"approve",**ck(p),actor=PEER,approved_digest=digest(p),now=199,peer=198)

class Additional(unittest.TestCase):
    def test_success_replay_and_chain(self):
        s,p,r,h,j=complete()
        accept_credit(s,p,h,j,aid="DEMO-ACCEPT-REVIEW",role="reviewer")
        replayed=replay(copy.deepcopy(s.log.events),s.log.head)
        self.assertEqual(s.summary(),replayed.summary())
        self.assertEqual(s.log.events,replayed.log.events)
        damaged=copy.deepcopy(s.log.events); damaged[2]["response"]["reason"]="tampered"
        with self.assertRaises(Invalid): replay(damaged,s.log.head)
        with self.assertRaises(Invalid): replay(s.log.events[:-1],s.log.head)
    def test_incorrect_pass_rejected(self):
        s,p=prepare(); r=make_receipt(p); r["output"]["value"]=99; r["output_digest"]=digest(r["output"])
        r,h=receive(s,p,r)
        v=make_review(p,h); authorize_reviewer(s,p,h)
        z=s.run("lock_review",**ck(p),actor=REVIEWER,raw=envelope(v),**timed())
        self.assertEqual(z["reason"],"pass_conflicts_with_deterministic_replay"); self.assertFalse(s.reviews)
    def test_wrong_mode_limits(self):
        for k in ("live_dispatch","delegation","external_network","spend"):
            p=make_offer(); p["limits"][k]=True
            self.assertEqual(Simulator().run("propose",payload=p)["status"],"REJECT")
        p=make_offer(); p["mode"]="live"; self.assertEqual(Simulator().run("propose",payload=p)["status"],"REJECT")
    def test_late_exposure_reassessment(self):
        s,p,r,h,j=complete()
        ok(s,"expose",receipt_digest=h,reviewer=REVIEWER)
        self.assertEqual(s.summary()["active_credits"],0); self.assertEqual(s.summary()["credit_count"],1)
    def test_correction_reproduction_dependencies(self):
        s,p,r,h,j=complete()
        q=make_offer(cid="DEMO-CONTRACT-B",role="reproducer",peer=PEER2)
        s,q,r2,h2,j2=complete(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B",review_id="DEMO-REVIEW-B",aid="DEMO-ACCEPT-B")
        ok(s,"correct",receipt_digest=h,actor=ORIGIN,reason="Synthetic correction")
        self.assertEqual(s.acceptances["DEMO-ACCEPT-B"]["state"],"reassess")
    def test_no_new_revision_bypass_started(self):
        s,p=prepare(); q=make_offer(revision=2)
        ok(s,"propose",payload=q); raw=prepare_offer(s,q)
        ok(s,"receive_offer",**ck(q),actor=PEER,raw=raw,**timed())
        ok(s,"approve",**ck(q),actor=PEER,approved_digest=digest(q),**timed())
        z=s.run("grant",**ck(q),actor=ORIGIN,attempt="DEMO-ATTEMPT-B",**timed())
        self.assertEqual(z["reason"],"prior_attempt_requires_reconciliation")

    def test_conflict_after_credit_reassesses(self):
        s,p,r,h,j=complete()
        old=copy.deepcopy(s.credits)
        alt=copy.deepcopy(r); alt["output"]["value"]+=1; alt["output_digest"]=digest(alt["output"])
        z=s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(alt),**timed())
        self.assertEqual(z["reason"],"receipt_equivocation")
        self.assertEqual(s.credits,old)
        self.assertEqual(s.summary()["active_credits"],0)
        self.assertEqual(s.summary()["accepted_coverage_count"],0)
        self.assertEqual(s.summary()["credits"][0]["current_status"],"reassess")
    def test_expiry_then_rollback_never_revives(self):
        s,p=prepare(do_start=False)
        expired=s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,now=200,peer=200)
        self.assertEqual(expired["reason"],"expired_or_boundary")
        self.assertEqual(s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,**timed())["status"],"HOLD")
        self.assertFalse(s.contracts[(CID,1)]["started"])
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())
    def test_clock_rollback_before_expiry(self):
        s,p=prepare(do_start=False)
        ok(s,"grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,now=110,peer=110)
        self.assertEqual(s.run("start",**ck(p),actor=PEER,attempt=ATTEMPT,now=109,peer=109)["reason"],"clock_rollback")
        self.assertEqual(s.run("start",**ck(p),actor=PEER,attempt=ATTEMPT,now=111,peer=111)["status"],"HOLD")
    def test_policy_change_between_send_and_receive(self):
        s,p=create(); raw=prepare_offer(s,p)
        policy(s,ORIGIN,PEER,version=2)
        z=s.run("receive_offer",**ck(p),actor=PEER,raw=raw,**timed())
        self.assertEqual(z["reason"],"origin_approval_missing_or_stale")
        self.assertFalse(s.contracts[(CID,1)]["received"])

    def test_exhaustive_49_scope_pairs(self):
        from itertools import combinations
        scopes=[list(t) for n in range(1,4) for t in combinations(UNITS,n)]
        count=0
        for first in scopes:
            for second in scopes:
                with self.subTest(first=first,second=second):
                    s,p,r,h,j=complete(p=make_offer(scope=first))
                    q=make_offer(cid="DEMO-CONTRACT-B",peer=PEER2,scope=second)
                    s,q=prepare(s,q,attempt="DEMO-ATTEMPT-B")
                    r2,h2=receive(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B")
                    v,j2=lock(s,q,h2,rid="DEMO-REVIEW-B")
                    new=sorted(set(second)-set(first))
                    z=s.run("accept",**ck(q),actor=ORIGIN,receipt_digest=h2,review_digest=j2,
                            acceptance_id="DEMO-ACCEPT-B",role="producer",scope=second,**timed())
                    if new:
                        self.assertEqual(z["accepted_units"],new)
                        ok(s,"credit",actor=ORIGIN,acceptance_id="DEMO-ACCEPT-B",**timed())
                    else: self.assertEqual(z["reason"],"no_new_scope_to_accept")
                    self.assertEqual(s.summary()["accepted_coverage_count"],len(set(first)|set(second)))
                    self.assertEqual(sum(len(c["units"]) for c in s.credits.values()),len(set(first)|set(second)))
                    count+=1
        self.assertEqual(count,49)

    def test_reviewer_requires_separate_approval(self):
        s,p=prepare(); r,h=receive(s,p)
        policy(s,ORIGIN,REVIEWER); policy(s,REVIEWER,ORIGIN)
        v=make_review(p,h)
        z=s.run("lock_review",**ck(p),actor=REVIEWER,raw=envelope(v),**timed())
        self.assertEqual(z["reason"],"reviewer_approval_missing_or_stale")
        offer=ok(s,"review_offer",**ck(p),actor=ORIGIN,reviewer=REVIEWER,receipt_digest=h,**timed())
        z=s.run("lock_review",**ck(p),actor=REVIEWER,raw=envelope(v),**timed())
        self.assertEqual(z["reason"],"reviewer_approval_missing_or_stale")
        ok(s,"review_approve",**ck(p),actor=REVIEWER,receipt_digest=h,review_offer_digest=offer["review_offer_digest"],**timed())
        policy(s,REVIEWER,ORIGIN,version=2)
        self.assertEqual(s.run("lock_review",**ck(p),actor=REVIEWER,raw=envelope(v),**timed())["reason"],"reviewer_approval_missing_or_stale")
        self.assertFalse(s.reviews)
    def test_reproducer_without_baseline_held(self):
        s,p=prepare(p=make_offer(role="reproducer")); r,h=receive(s,p); v,j=lock(s,p,h)
        z=s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-A",role="reproducer",scope=UNITS,**timed())
        self.assertEqual(z["reason"],"reproduction_baseline_missing_or_same_producer")
        self.assertFalse(s.credits)
    def test_distinct_protocols_do_not_share_coverage(self):
        s,p,r,h,j=complete()
        q=make_offer(cid="DEMO-CONTRACT-B",peer=PEER2,method="count_zero")
        s,q,r2,h2,j2=complete(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B",review_id="DEMO-REVIEW-B",aid="DEMO-ACCEPT-B")
        self.assertEqual(s.summary()["accepted_coverage_count"],6)
    def test_same_producer_not_reproduction(self):
        s,p,r,h,j=complete()
        q=make_offer(cid="DEMO-CONTRACT-B",role="reproducer",peer=PEER)
        s,q=prepare(s,q,attempt="DEMO-ATTEMPT-B")
        r2,h2=receive(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B")
        v,j2=lock(s,q,h2,rid="DEMO-REVIEW-B")
        z=s.run("accept",**ck(q),actor=ORIGIN,receipt_digest=h2,review_digest=j2,acceptance_id="DEMO-ACCEPT-B",role="reproducer",scope=UNITS,**timed())
        self.assertEqual(z["reason"],"reproduction_baseline_missing_or_same_producer")

if __name__=="__main__": unittest.main(verbosity=2)
