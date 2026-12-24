"""Targeted author regressions for Muse's reported findings; synthetic only."""
import copy, json, unittest
from unittest.mock import patch
from pathlib import Path
import ric
from ric import *
from fixtures import *

class Refinements(unittest.TestCase):
    def refusal(self,s,op,reason=None,**kw):
        before=s._snapshot(); n=len(s.log.events)
        z=s.run(op,**kw)
        self.assertEqual(z["status"],"REJECT",z)
        self.assertEqual(z["admission"],"input_not_retained")
        if reason: self.assertEqual(z["reason"],reason)
        self.assertEqual(s._snapshot(),before)
        self.assertEqual(len(s.log.events),n+1)
        e=s.log.events[-1]
        self.assertEqual(e["command"],{"operation":"admission_refusal","args":{"reason":z["reason"]}})
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())
        return z

    def test_F1_40000_char_raw_no_effect(self):
        s,p=create(); prepare_offer(s,p)
        self.refusal(s,"receive_offer","message_too_large",**ck(p),actor=PEER,raw="x"*40000,**timed())
        self.assertFalse(s.contracts[(CID,1)]["frozen"])
        self.assertNotIn("x"*100,canon(s.log.events[-1]).decode())

    def test_F1_5000_deep_tree_before_copy(self):
        s=Simulator(); deep=[]
        for _ in range(5000): deep=[deep]
        self.refusal(s,"propose","json_complexity",payload=deep)

    def test_F1_5MB_rejected_before_serializing_or_copying(self):
        s=Simulator(); huge="x"*5_000_000
        real_dump=ric.json.dumps; real_copy=ric.copy.deepcopy
        def guard_obj(obj):
            # Huge string can reach neither serializer nor copier in a command.
            if type(obj) is dict:
                raw=obj.get("raw")
                self.assertFalse(type(raw) is str and len(raw)>MAX_BYTES)
                for key in ("args","command","payload"):
                    if key in obj: guard_obj(obj[key])
        def spy_dump(obj,*a,**kw):
            guard_obj(obj); return real_dump(obj,*a,**kw)
        def spy_copy(obj,*a,**kw):
            guard_obj(obj); return real_copy(obj,*a,**kw)
        with patch.object(ric.json,"dumps",side_effect=spy_dump),patch.object(ric.copy,"deepcopy",side_effect=spy_copy):
            self.refusal(s,"receive_offer","message_too_large",raw=huge)
        with self.assertRaisesRegex(Invalid,"message_too_large"): load(huge)

    def test_F1_wide_cycle_cumulative_multibyte_and_unhashable(self):
        s=Simulator()
        loop=[]; loop.append(loop)
        for value,reason in (([0]*5000,"json_complexity"),(loop,"json_complexity"),
           (["é"*9000,"é"*9000],"message_too_large"),(["\u0001"*6000],"message_too_large")):
            with self.subTest(reason=reason):
                self.refusal(s,"propose",reason,payload=value)
        self.refusal(s,{},"unknown_operation")

    def test_F1_raw_nesting_and_quoted_brackets(self):
        with self.assertRaisesRegex(Invalid,"json_complexity"):
            load("["*5000+"0"+"]"*5000)
        raw=json.dumps({"a":'['*3000+'\\\"'+'}'*20})
        self.assertEqual(load(raw),json.loads(raw))
        with self.assertRaises(Invalid): load("["*25+"0"+"]"*25)

    def test_F1_command_event_combined_bound_rolls_back(self):
        s,p=create(); prepare_offer(s,p)
        # Find a bounded command close enough to event limit that command+response will not fit.
        for n in range(32000,32768):
            kw={**ck(p),"actor":PEER,"raw":"x"*n,**timed()}
            try: size=len(canon({"operation":"receive_offer","args":kw}))
            except Invalid: break
            if MAX_BYTES-40<=size<=MAX_BYTES: break
        self.assertGreaterEqual(size,MAX_BYTES-40)
        self.refusal(s,"receive_offer","event_size_or_encoding_limit",**kw)
        self.assertFalse(s.contracts[(CID,1)]["frozen"]); self.assertFalse(s.quarantine)

    def test_F1_exact_byte_budget_and_encoder_escape_equivalence(self):
        self.assertEqual(len(canon("a"*(MAX_BYTES-2))),MAX_BYTES)
        with self.assertRaisesRegex(Invalid,"message_too_large"): canon("a"*(MAX_BYTES-1))
        strings=["", "\b\t\n\f\r", "\x00\x01\x1f","é","🌿", "\u2028\u2029",'\"\\', "a"*3000]
        for x in strings:
            with self.subTest(x=x[:10]):
                self.assertEqual(canon(x),json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode())
        self.assertEqual(canon(load('{"z":"caf\\u00e9","a":[-0,true,null]}')),b'{"a":[0,true,null],"z":"caf\xc3\xa9"}')

    def test_F2_after_credit_preserves_history_but_holds_use(self):
        s,p,r,h,j=complete(); accept_credit(s,p,h,j,aid="DEMO-ACCEPT-REVIEW",role="reviewer")
        old=copy.deepcopy(s.credits); before=copy.deepcopy(s.log.events)
        z=s.run("revoke",**ck(p),actor=PEER)
        self.assertEqual(z["status"],"HOLD")
        self.assertEqual(z["affected"],["DEMO-ACCEPT-A","DEMO-ACCEPT-REVIEW"])
        self.assertEqual(s.credits,old); self.assertEqual(s.log.events[:len(before)],before)
        self.assertEqual(s.summary()["credit_count"],2); self.assertEqual(s.summary()["active_credits"],0)
        self.assertEqual(s.summary()["accepted_coverage_count"],0)
        for credit in s.summary()["credits"]:
            self.assertEqual(credit["current_status"],"consent_withdrawn_hold")
            self.assertEqual(credit["scientific_disposition"],"accepted")
        self.assertFalse(s.receipts[h]["disputed"])
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_F2_dependency_hold_and_no_silent_reallocation(self):
        s,p,r,h,j=complete()
        q=make_offer(cid="DEMO-CONTRACT-B",role="reproducer",peer=PEER2)
        s,q,r2,h2,j2=complete(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B",review_id="DEMO-REVIEW-B",aid="DEMO-ACCEPT-B")
        self.assertEqual(s.run("revoke",**ck(p),actor=ORIGIN)["affected"],["DEMO-ACCEPT-A","DEMO-ACCEPT-B"])
        self.assertEqual(s.acceptances["DEMO-ACCEPT-B"]["consent_hold"],"dependency_withdrawal")
        self.assertEqual(s.summary()["active_credits"],0)
        t=make_offer(cid="DEMO-CONTRACT-C",peer="DEMO-LAB-D")
        s,t=prepare(s,t,attempt="DEMO-ATTEMPT-C")
        r3,h3=receive(s,t,attempt="DEMO-ATTEMPT-C",rid="DEMO-RECEIPT-C")
        v,j3=lock(s,t,h3,rid="DEMO-REVIEW-C")
        z=s.run("accept",**ck(t),actor=ORIGIN,receipt_digest=h3,review_digest=j3,acceptance_id="DEMO-ACCEPT-C",role="producer",scope=UNITS,**timed())
        self.assertEqual(z["reason"],"no_new_scope_to_accept")
        self.assertEqual(s.summary()["credit_count"],2)
        self.assertEqual(s.summary()["accepted_coverage_count"],0)

    def test_F2_revocation_before_posting_blocks_credit(self):
        s,p=prepare(); r,h=receive(s,p); v,j=lock(s,p,h)
        ok(s,"accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-A",role="producer",scope=UNITS,**timed())
        s.run("revoke",**ck(p),actor=PEER)
        self.assertEqual(s.run("credit",actor=ORIGIN,acceptance_id="DEMO-ACCEPT-A",**timed())["status"],"HOLD")
        self.assertFalse(s.credits); self.assertEqual(s.summary()["accepted_coverage_count"],0)

    def test_F3_disjoint_remainder_and_duplicate_denied(self):
        s,p=prepare(); r,h=receive(s,p);v,j=lock(s,p,h)
        accept_credit(s,p,h,j,scope=UNITS[:1])
        accept_credit(s,p,h,j,aid="DEMO-ACCEPT-B",scope=UNITS[1:])
        self.assertEqual(s.summary()["accepted_coverage_count"],3)
        self.assertEqual(s.summary()["credit_count"],2)
        z=s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-C",role="producer",scope=UNITS[1:],**timed())
        self.assertEqual(z["reason"],"scope_already_accepted_on_receipt")
        self.assertEqual(sum(len(c["units"]) for c in s.credits.values()),3)
        n=len(s.log.events)
        z=s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-B",role="producer",scope=UNITS[1:],**timed())
        self.assertEqual(z["status"],"DUPLICATE"); self.assertEqual(len(s.log.events),n)

    def test_F3_overlap_on_other_contract_then_remainder(self):
        s,p,r,h,j=complete(p=make_offer(scope=UNITS[:1]))
        q=make_offer(cid="DEMO-CONTRACT-B",peer=PEER2)
        s,q=prepare(s,q,attempt="DEMO-ATTEMPT-B")
        r2,h2=receive(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B")
        v,j2=lock(s,q,h2,rid="DEMO-REVIEW-B")
        a,_=accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-B",scope=UNITS[:2])
        self.assertEqual(a["overlap_units"],UNITS[:1]); self.assertEqual(a["accepted_units"],UNITS[1:2])
        accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-C",scope=UNITS[2:])
        self.assertEqual(s.summary()["accepted_coverage_count"],3)
        self.assertEqual(sum(len(c["units"]) for c in s.credits.values()),3)

    def test_F3_reproduction_remainder_and_new_contract_repeat(self):
        s,p,r,h,j=complete()
        q=make_offer(cid="DEMO-CONTRACT-B",peer=PEER2,role="reproducer")
        s,q=prepare(s,q,attempt="DEMO-ATTEMPT-B")
        r2,h2=receive(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B")
        v,j2=lock(s,q,h2,rid="DEMO-REVIEW-B")
        accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-B",scope=UNITS[:1])
        accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-C",scope=UNITS[1:])
        self.assertEqual(s.summary()["accepted_coverage_count"],3)
        t=make_offer(cid="DEMO-CONTRACT-C",peer=PEER2,role="reproducer")
        s,t=prepare(s,t,attempt="DEMO-ATTEMPT-C")
        r3,h3=receive(s,t,attempt="DEMO-ATTEMPT-C",rid="DEMO-RECEIPT-C")
        v,j3=lock(s,t,h3,rid="DEMO-REVIEW-C")
        z=s.run("accept",**ck(t),actor=ORIGIN,receipt_digest=h3,review_digest=j3,acceptance_id="DEMO-ACCEPT-D",role="reproducer",scope=UNITS,**timed())
        self.assertEqual(z["reason"],"reproduction_scope_already_accepted")
        self.assertEqual(s.summary()["credit_count"],3)

    def test_F4_unsafe_receipt_limits(self):
        for ch in ("\u202e","\u2066","\x07","\x85","\u200b","\u2028","\u2029","\x7f"):
            with self.subTest(codepoint=ord(ch)):
                s,p=prepare(); r=make_receipt(p)
                r["limitations"]="Visible"+ch+"text"
                # Both literal and escaped wire forms must fail; literal invisible controls
                # must never be retained in raw command telemetry.
                z=s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(r),**timed())
                self.assertEqual(z["reason"],"unsafe_approval_text")
                if unicodedata.category(ch)=="Cf" or ord(ch) in (0x85,0x2028,0x2029,0x7f):
                    self.assertEqual(z["admission"],"input_not_retained")
                ascii_raw=json.dumps({"payload":r,"digest":digest(r)},ensure_ascii=True)
                z=s.run("receive_receipt",**ck(p),actor=PEER,raw=ascii_raw,**timed())
                self.assertEqual(z["reason"],"unsafe_approval_text")
                self.assertFalse(s.receipts)
                self.assertNotIn(ch,canon(s.log.events[-1]).decode())

    def test_F4_lock_review_and_correction_text(self):
        s,p=prepare(); r,h=receive(s,p); authorize_reviewer(s,p,h)
        for field in ("limitations","evidence"):
            v=make_review(p,h); v[field]="Review\u202e"
            z=s.run("lock_review",**ck(p),actor=REVIEWER,raw=json.dumps({"payload":v,"digest":digest(v)},ensure_ascii=True),**timed())
            self.assertEqual(z["reason"],"unsafe_approval_text")
        self.assertFalse(s.reviews)
        z=s.run("correct",receipt_digest=h,actor=ORIGIN,reason="Spoof\x07")
        self.assertEqual(z["reason"],"unsafe_approval_text")
        self.assertFalse(s.receipts[h]["disputed"])
        self.assertEqual(textval("Café — valid limitation."),"Café — valid limitation.")

    def test_F5_edited_limitation_treated_as_equivocation(self):
        s,p,r,h,j=complete()
        r2=copy.deepcopy(r); r2["limitations"]="Different substantive bound, same output."
        z=s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(r2),**timed())
        self.assertEqual(z["reason"],"receipt_equivocation")
        self.assertEqual(s.summary()["active_credits"],0)
        self.assertEqual(s.summary()["credit_count"],1)

    def test_F6_reviewer_credit_reclassified_not_erased(self):
        s,p,r,h,j=complete()
        accept_credit(s,p,h,j,aid="DEMO-ACCEPT-REVIEW",role="reviewer")
        orig=copy.deepcopy(s.credits)
        ok(s,"expose",receipt_digest=h,reviewer=REVIEWER)
        projected={c["role"]:c for c in s.summary()["credits"]}
        self.assertEqual(s.credits,orig)
        self.assertEqual(projected["reviewer"]["current_status"],"accepted")
        self.assertEqual(projected["reviewer"]["current_assurance_disposition"],"reclassified_after_exposure")
        self.assertFalse(projected["reviewer"]["current_review_blind_under_fixture_assumptions"])
        self.assertEqual(projected["producer"]["current_status"],"reassess")

    def test_F7_clock_hold_no_retry_or_unapproved_revision_bypass(self):
        s,p=prepare()
        z=s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(make_receipt(p)),now=99,peer=99)
        self.assertEqual(z["reason"],"clock_rollback")
        self.assertEqual(s.run("receive_receipt",**ck(p),actor=PEER,raw=envelope(make_receipt(p)),**timed())["status"],"HOLD")
        q=make_offer(revision=2)
        ok(s,"propose",payload=q); raw=prepare_offer(s,q)
        ok(s,"receive_offer",**ck(q),actor=PEER,raw=raw,**timed())
        ok(s,"approve",**ck(q),actor=PEER,approved_digest=digest(q),**timed())
        self.assertEqual(s.run("grant",**ck(q),actor=ORIGIN,attempt="DEMO-ATTEMPT-B",**timed())["reason"],"prior_attempt_requires_reconciliation")

if __name__=="__main__": unittest.main(verbosity=2)
