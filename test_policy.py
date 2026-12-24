"""Offline 0.3 regressions; fictional owners, no transport or execution."""
import copy,json,unicodedata,unittest
from ric import *
from fixtures import *

REUSE="DEMO-REUSE-A"
def recon_offer(s,p,reuse_id=REUSE,expires=400,now=250,peer=250):
    return ok(s,"reuse_offer",**ck(p),actor=p["origin"],reuse_id=reuse_id,expires=expires,now=now,peer=peer)
def recon_approve(s,offer,actors,now=250,peer=250):
    packet=load(offer["packet"])["payload"]
    for actor in actors:
        ok(s,"reuse_approve",reuse_id=packet["reuse_id"],actor=actor,approved_digest=offer["reuse_digest"],now=now,peer=peer)
def recon_finalize(s,p,offer,now=250,peer=250):
    payload=load(offer["packet"])["payload"]
    return ok(s,"reuse_finalize",reuse_id=payload["reuse_id"],actor=p["origin"],approved_digest=offer["reuse_digest"],now=now,peer=peer)
def recon_all(s,p,reuse_id=REUSE,now=250,peer=250):
    offer=recon_offer(s,p,reuse_id=reuse_id,now=now,peer=peer)
    recon_approve(s,offer,load(offer["packet"])["payload"]["signers"],now=now,peer=peer)
    recon_finalize(s,p,offer,now=now,peer=peer)
    return offer

def baseline_with_reviewer():
    s,p,r,h,j=complete()
    accept_credit(s,p,h,j,aid="DEMO-ACCEPT-REVIEW-A",role="reviewer")
    return s,p,r,h,j

def with_derivative():
    s,p,r,h,j=baseline_with_reviewer()
    q=make_offer(cid="DEMO-CONTRACT-B",role="reproducer",peer=PEER2)
    s,q,r2,h2,j2=complete(s,q,attempt="DEMO-ATTEMPT-B",rid="DEMO-RECEIPT-B",review_id="DEMO-REVIEW-B",aid="DEMO-ACCEPT-B")
    accept_credit(s,q,h2,j2,aid="DEMO-ACCEPT-REVIEW-B",role="reviewer")
    return s,p,q,h,j,h2,j2

class Policy(unittest.TestCase):
    def blocked(self,r,reason=None):
        self.assertIn(r["status"],("HOLD","REJECT"),r)
        if reason:self.assertEqual(r["reason"],reason)
    def open_revision(self,s,rev=2):
        q=make_offer(revision=rev)
        ok(s,"propose",payload=q);raw=prepare_offer(s,q)
        ok(s,"receive_offer",**ck(q),actor=PEER,raw=raw,**timed())
        ok(s,"approve",**ck(q),actor=PEER,approved_digest=digest(q),**timed())
        return q

    def test_F7_granted_not_started_freeze_reissue_blocked(self):
        s,p=prepare(do_start=False)
        ok(s,"grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,now=110,peer=110)
        self.blocked(s.run("start",**ck(p),actor=PEER,attempt=ATTEMPT,now=109,peer=109),"clock_rollback")
        self.assertFalse(s.contracts[(CID,1)]["started"])
        q=self.open_revision(s)
        self.blocked(s.run("grant",**ck(q),actor=ORIGIN,attempt="DEMO-ATTEMPT-B",**timed()),"prior_attempt_requires_reconciliation")
        self.assertIsNone(s.contracts[(CID,2)]["grant"])

    def test_F7_before_grant_freeze_fresh_revision_allowed(self):
        s,p=prepare(do_start=False)
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt=ATTEMPT,now=99,peer=99),"clock_rollback")
        self.assertIsNone(s.contracts[(CID,1)]["grant"])
        q=self.open_revision(s)
        ok(s,"grant",**ck(q),actor=ORIGIN,attempt="DEMO-ATTEMPT-B",**timed())

    def test_G4_multilingual_literal_and_escaped(self):
        for phrase in ("👨‍👩‍👧‍👦","क्‍ष","می‌خواهم","עברית","العربية","Café 🌿"):
            self.assertEqual(unicodedata.normalize("NFC",phrase),phrase)
            for escaped in (False,True):
                with self.subTest(phrase=phrase,escaped=escaped):
                    s,p=prepare();r=make_receipt(p);r["limitations"]=phrase
                    raw=json.dumps({"payload":r,"digest":digest(r)},ensure_ascii=escaped)
                    z=ok(s,"receive_receipt",**ck(p),actor=PEER,raw=raw,**timed());h=z["receipt_digest"]
                    authorize_reviewer(s,p,h)
                    v=make_review(p,h);v["evidence"]=phrase;v["limitations"]=phrase
                    raw=json.dumps({"payload":v,"digest":digest(v)},ensure_ascii=escaped)
                    z=ok(s,"lock_review",**ck(p),actor=REVIEWER,raw=raw,**timed())
                    accept_credit(s,p,h,z["review_digest"])
                    ok(s,"correct",receipt_digest=h,actor=ORIGIN,reason=phrase)

    def test_G4_joiners_do_not_allow_bidi_or_control(self):
        for ch in ("\u202e","\u2066","\u200e","\u200f","\u2060","\x07","\x85","\u2028"):
            s,p=prepare();r=make_receipt(p);r["limitations"]="می‌خواهم"+ch+"👨‍👩‍👧‍👦"
            for escaped in (False,True):
                raw=json.dumps({"payload":r,"digest":digest(r)},ensure_ascii=escaped)
                self.blocked(s.run("receive_receipt",**ck(p),actor=PEER,raw=raw,**timed()),"unsafe_approval_text")
            self.assertFalse(s.receipts)

    def test_D1_D2_consistent_review_cascade(self):
        s,p,q,h,j,h2,j2=with_derivative(); old=copy.deepcopy(s.credits)
        self.assertEqual(s.summary()["active_credits"],4)
        z=s.run("revoke",**ck(p),actor=PEER)
        self.assertEqual(z["affected"],["DEMO-ACCEPT-A","DEMO-ACCEPT-B","DEMO-ACCEPT-REVIEW-A","DEMO-ACCEPT-REVIEW-B"])
        self.assertEqual(s.summary()["active_credits"],0)
        self.assertEqual(s.credits,old);self.assertEqual(s.summary()["credit_count"],4)
        for a in s.acceptances.values():
            self.assertEqual(a["state"],"accepted");self.assertTrue(a.get("consent_hold"))
        self.assertTrue(s.contracts[(q["contract_id"],1)]["frozen"])

    def test_D3_reviewer_own_withdrawal_blocks_precredit(self):
        s,p=prepare();r,h=receive(s,p);v,j=lock(s,p,h)
        self.blocked(s.run("revoke_review",review_digest=j,actor=PEER),"unauthorized_actor")
        self.blocked(s.run("revoke_review",review_digest=j,actor=REVIEWER),"local_review_withdrawal_remote_retention_unknown")
        self.blocked(s.run("accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-A",role="producer",scope=UNITS,**timed()))
        self.assertFalse(s.credits)

    def test_D3_reviewer_postcredit_cascade_and_reconsent(self):
        s,p,q,h,j,h2,j2=with_derivative();old=copy.deepcopy(s.credits)
        z=s.run("revoke_review",review_digest=j,actor=REVIEWER)
        self.assertEqual(len(z["affected"]),4);self.assertEqual(s.summary()["active_credits"],0)
        self.assertEqual(s.acceptances["DEMO-ACCEPT-A"]["consent_hold"],"reviewer_withdrawal")
        self.assertEqual(s.run("revoke_review",review_digest=j,actor=REVIEWER)["status"],"DUPLICATE")
        recon_all(s,p)
        self.assertEqual(s.summary()["active_credits"],2)
        self.assertEqual(s.credits,old)
        self.blocked(s.run("revoke_review",review_digest=j,actor=REVIEWER))
        self.assertEqual(s.summary()["active_credits"],0)

    def test_D4_standing_policy_future_only_and_fresh_reuse_gate(self):
        s,p,r,h,j=baseline_with_reviewer()
        policy(s,PEER,ORIGIN,version=2,allow=False)
        self.assertEqual(s.summary()["active_credits"],2)
        self.blocked(s.run("revoke",**ck(p),actor=PEER))
        self.blocked(s.run("reuse_offer",**ck(p),actor=ORIGIN,reuse_id=REUSE,expires=400,now=250,peer=250),
                     "reuse_standing_policy_denies_or_unknown")
        policy(s,PEER,ORIGIN,version=3,allow=True)
        recon_all(s,p)
        self.assertEqual(s.summary()["active_credits"],2)

    def test_D5_exact_three_party_reuse_no_new_credit_or_grant(self):
        s,p,r,h,j=baseline_with_reviewer();old=copy.deepcopy(s.credits)
        s.run("revoke",**ck(p),actor=PEER)
        offer=recon_offer(s,p); payload,d=packet(offer["packet"])
        self.assertEqual(payload["receipt_digest"],h)
        self.assertEqual(payload["signers"],sorted([ORIGIN,PEER,REVIEWER]))
        self.assertFalse(payload["new_work"]);self.assertFalse(payload["new_credit"])
        self.blocked(s.run("reuse_approve",reuse_id=REUSE,actor="DEMO-STRANGER",approved_digest=d,now=250,peer=250),"unauthorized_reuse_signer")
        self.blocked(s.run("reuse_approve",reuse_id=REUSE,actor=PEER,approved_digest="a"*64,now=250,peer=250),"reuse_digest_mismatch")
        recon_approve(s,offer,[ORIGIN,PEER])
        self.blocked(s.run("reuse_finalize",reuse_id=REUSE,actor=ORIGIN,approved_digest=d,now=250,peer=250),"reuse_approvals_incomplete")
        self.assertEqual(s.summary()["active_credits"],0)
        recon_approve(s,offer,[REVIEWER]);recon_finalize(s,p,offer)
        self.assertEqual(s.credits,old);self.assertEqual(s.summary()["active_credits"],2)
        self.assertEqual(s.summary()["accepted_coverage_count"],3)
        self.blocked(s.run("credit",acceptance_id="DEMO-ACCEPT-A",actor=ORIGIN,now=250,peer=250))
        self.blocked(s.run("grant",**ck(p),actor=ORIGIN,attempt="DEMO-ATTEMPT-B",now=250,peer=250))
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_D5_dependency_reuse_separate_and_reviewers_held(self):
        s,p,q,h,j,h2,j2=with_derivative()
        s.run("revoke",**ck(p),actor=PEER)
        self.blocked(s.run("reuse_offer",**ck(q),actor=ORIGIN,reuse_id="DEMO-REUSE-B",expires=400,now=250,peer=250),
                    "reuse_dependency_still_held")
        recon_all(s,p)
        self.assertEqual(s.summary()["active_credits"],2)
        self.assertTrue(s.acceptances["DEMO-ACCEPT-REVIEW-B"].get("consent_hold"))
        before=copy.deepcopy(s.credits)
        recon_all(s,q,reuse_id="DEMO-REUSE-B")
        self.assertEqual(s.summary()["active_credits"],4);self.assertEqual(s.summary()["accepted_coverage_count"],3)
        self.assertEqual(s.credits,before)
        self.blocked(s.run("accept",**ck(q),actor=ORIGIN,receipt_digest=h2,review_digest=j2,
                    acceptance_id="DEMO-NEW-CREDIT",scope=UNITS,role="reproducer",now=250,peer=250))

    def test_D5_new_withdrawal_invalidates_pending_and_restored_reuse(self):
        s,p,r,h,j=baseline_with_reviewer()
        s.run("revoke",**ck(p),actor=PEER);offer=recon_offer(s,p)
        recon_approve(s,offer,[ORIGIN,PEER,REVIEWER])
        s.run("revoke",**ck(p),actor=PEER)
        self.blocked(s.run("reuse_finalize",reuse_id=REUSE,actor=ORIGIN,approved_digest=offer["reuse_digest"],now=250,peer=250),"reuse_withdrawal_changed")
        recon_all(s,p,reuse_id="DEMO-REUSE-B")
        self.assertEqual(s.summary()["active_credits"],2)
        s.run("revoke",**ck(p),actor=ORIGIN)
        self.assertEqual(s.summary()["active_credits"],0)

    def test_D5_expired_rollback_and_policy_changes(self):
        for mode in ("expiry","rollback","policy"):
            with self.subTest(mode=mode):
                s,p,r,h,j=baseline_with_reviewer();s.run("revoke",**ck(p),actor=PEER)
                offer=recon_offer(s,p); recon_approve(s,offer,[ORIGIN,PEER,REVIEWER])
                now,peer=(400,400) if mode=="expiry" else (249,249) if mode=="rollback" else (250,250)
                if mode=="policy":policy(s,REVIEWER,ORIGIN,version=2)
                self.blocked(s.run("reuse_finalize",reuse_id=REUSE,actor=ORIGIN,approved_digest=offer["reuse_digest"],now=now,peer=peer),
                      "reuse_policy_changed" if mode=="policy" else "reuse_clock_or_expiry")
                self.assertEqual(s.summary()["active_credits"],0)
                if mode!="policy":
                    self.blocked(s.run("reuse_finalize",reuse_id=REUSE,actor=ORIGIN,approved_digest=offer["reuse_digest"],now=251,peer=251),"reuse_closed")

    def test_D5_reuse_disputed_or_uncredited_held_scope_denied(self):
        s,p,r,h,j=complete();s.run("revoke",**ck(p),actor=PEER)
        ok(s,"correct",receipt_digest=h,actor=ORIGIN,reason="Synthetic correction")
        self.blocked(s.run("reuse_offer",**ck(p),actor=ORIGIN,reuse_id=REUSE,expires=400,now=250,peer=250),"reuse_receipt_missing_or_disputed")
        s,p=prepare();r,h=receive(s,p);v,j=lock(s,p,h)
        ok(s,"accept",**ck(p),actor=ORIGIN,receipt_digest=h,review_digest=j,acceptance_id="DEMO-ACCEPT-A",role="producer",scope=UNITS,**timed())
        s.run("revoke",**ck(p),actor=PEER)
        self.blocked(s.run("reuse_offer",**ck(p),actor=ORIGIN,reuse_id=REUSE,expires=400,now=250,peer=250),"no_held_historical_credit")
        self.assertFalse(s.credits)

    def test_G3_split_records_group_one_contribution(self):
        s,p=prepare();r,h=receive(s,p);v,j=lock(s,p,h)
        for i,u in enumerate(UNITS):accept_credit(s,p,h,j,aid=f"DEMO-PART-{i}",scope=[u])
        accept_credit(s,p,h,j,aid="DEMO-REVIEW-CREDIT",role="reviewer")
        summary=s.summary()
        self.assertTrue(summary["credit_counts_are_internal_audit_only"])
        self.assertEqual(summary["credit_count"],4)
        groups={x["role"]:x for x in summary["recognition_groups"]}
        self.assertEqual(len(groups),2); self.assertEqual(groups["producer"]["active_units"],UNITS)
        self.assertEqual(groups["producer"]["historical_units"],UNITS)
        self.assertEqual(summary["accepted_coverage_count"],3)
        self.assertFalse(any(x["public"] for x in groups.values()))

    def test_G2_public_refusal_cannot_select_reason(self):
        s=Simulator()
        z=s.run("admission_refusal",reason="message_too_large")
        self.assertEqual(z["reason"],"unknown_operation")
        self.assertEqual(s.log.events[-1]["command"]["args"],{"reason":"unknown_operation"})
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_G1_session_cap_and_replay(self):
        s=Simulator()
        for _ in range(MAX_SESSION_EVENTS):self.assertEqual(s.run("invalid")["status"],"REJECT")
        head=s.log.head
        z=s.run("propose",payload=make_offer())
        self.assertEqual(z["reason"],"session_event_limit")
        self.assertEqual(len(s.log.events),MAX_SESSION_EVENTS);self.assertEqual(s.log.head,head)
        self.assertFalse(s.contracts)
        self.assertEqual(replay(s.log.events,head).summary(),s.summary())

    def test_G4_joiners_only_not_visible_approval(self):
        for phrase in ("\u200d\u200c"," \u200d ","\ufe0f","   "):
            with self.subTest(phrase=phrase):
                with self.assertRaisesRegex(Invalid,"invalid_text"):textval(phrase)
        self.assertEqual(textval("می‌خواهم"),"می‌خواهم")

    def test_D5_parent_rewithdrawal_invalidates_derivative_pending(self):
        s,p,q,h,j,h2,j2=with_derivative()
        s.run("revoke",**ck(p),actor=PEER)
        recon_all(s,p)
        offer=recon_offer(s,q,reuse_id="DEMO-REUSE-B")
        recon_approve(s,offer,[ORIGIN,PEER2,REVIEWER])
        s.run("revoke",**ck(p),actor=PEER)
        self.blocked(s.run("reuse_finalize",reuse_id="DEMO-REUSE-B",actor=ORIGIN,
                          approved_digest=offer["reuse_digest"],now=250,peer=250),"reuse_withdrawal_changed")
        self.assertEqual(s.summary()["active_credits"],0)

    def test_D5_correction_after_offer_blocks_finalize(self):
        s,p,r,h,j=baseline_with_reviewer()
        s.run("revoke",**ck(p),actor=PEER);offer=recon_offer(s,p)
        recon_approve(s,offer,[ORIGIN,PEER,REVIEWER])
        ok(s,"correct",receipt_digest=h,actor=ORIGIN,reason="Fixture correction.")
        self.blocked(s.run("reuse_finalize",reuse_id=REUSE,actor=ORIGIN,approved_digest=offer["reuse_digest"],now=250,peer=250),
                     "reuse_receipt_missing_or_disputed")
        self.assertEqual(s.summary()["active_credits"],0)

    def test_D5_all_credited_reviewers_must_approve(self):
        s,p,r,h,j=baseline_with_reviewer()
        v,j2=lock(s,p,h,reviewer=REVIEWER2,rid="DEMO-REVIEW-B")
        accept_credit(s,p,h,j2,aid="DEMO-ACCEPT-REVIEW-SECOND",role="reviewer")
        s.run("revoke",**ck(p),actor=PEER)
        offer=recon_offer(s,p)
        self.assertEqual(load(offer["packet"])["payload"]["signers"],sorted([ORIGIN,PEER,REVIEWER,REVIEWER2]))
        recon_approve(s,offer,[ORIGIN,PEER,REVIEWER])
        self.blocked(s.run("reuse_finalize",reuse_id=REUSE,actor=ORIGIN,approved_digest=offer["reuse_digest"],now=250,peer=250),"reuse_approvals_incomplete")
        recon_approve(s,offer,[REVIEWER2]);recon_finalize(s,p,offer)
        self.assertEqual(s.summary()["active_credits"],3);self.assertEqual(s.summary()["accepted_coverage_count"],3)

if __name__=="__main__":unittest.main(verbosity=2)
