"""0.3.1 delta tests: synthetic reported-clock decision window only."""
import copy
import unittest
from ric import MAX_REUSE_WINDOW,MAX_INT,replay,load,digest
from fixtures import ORIGIN,PEER,REVIEWER,ck,policy
from test_policy import baseline_with_reviewer,recon_offer,recon_approve,recon_finalize

FIRST="DEMO-WINDOW-A"
SECOND="DEMO-WINDOW-B"
NOW=250
CAP=86_400

class ReuseWindow(unittest.TestCase):
    def held(self):
        s,p,r,h,j=baseline_with_reviewer()
        s.run("revoke",**ck(p),actor=PEER)
        self.assertEqual(s.summary()["active_credits"],0)
        # Keep standing permissions valid beyond the synthetic 24-hour window;
        # original contract is still frozen and expired; reuse is consent-only.
        for owner,other in list(s.policies):
            policy(s,owner,other,version=2,until=NOW+2*CAP+100)
        return s,p

    def offer(self,s,p,expiry,now=NOW,peer=NOW,rid=FIRST):
        return s.run("reuse_offer",**ck(p),actor=ORIGIN,reuse_id=rid,expires=expiry,now=now,peer=peer)

    def unchanged(self,s,before):
        self.assertEqual(s._snapshot(),before)
        self.assertEqual(s.summary()["active_credits"],0)
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_W01_exact_cap_accepted_and_finalize_last_second(self):
        s,p=self.held();before=copy.deepcopy(s.credits)
        grants={k:c["grant"] for k,c in s.contracts.items()}
        self.assertEqual(MAX_REUSE_WINDOW,CAP)
        z=recon_offer(s,p,reuse_id=FIRST,expires=NOW+CAP,now=NOW,peer=NOW)
        recon_approve(s,z,[ORIGIN,PEER,REVIEWER],now=NOW+CAP-1,peer=NOW+CAP-1)
        recon_finalize(s,p,z,now=NOW+CAP-1,peer=NOW+CAP-1)
        self.assertEqual(s.credits,before)
        self.assertEqual({k:c["grant"] for k,c in s.contracts.items()},grants)
        self.assertEqual(s.summary()["active_credits"],2)
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_W02_one_second_over_cap_is_hold_without_state_change(self):
        s,p=self.held();before=s._snapshot()
        z=self.offer(s,p,NOW+CAP+1)
        self.assertEqual((z["status"],z["reason"]),("HOLD","reuse_window_too_long"))
        self.assertNotIn(FIRST,s.reuse_agreements)
        self.unchanged(s,before)
        # A refused offer did not reserve the ID.
        self.assertEqual(self.offer(s,p,NOW+CAP)["status"],"PASS")

    def test_W03_huge_expiries_and_safe_integer_boundary(self):
        s,p=self.held();before=s._snapshot()
        for expires in (10**12,MAX_INT):
            with self.subTest(expires=expires):
                self.assertEqual(self.offer(s,p,expires)["reason"],"reuse_window_too_long")
                self.unchanged(s,before)

    def test_W04_skew_counts_from_earlier_clock_both_directions(self):
        for now,peer in ((NOW,NOW+2),(NOW+2,NOW)):
            with self.subTest(now=now,peer=peer):
                s,p=self.held();before=s._snapshot()
                self.assertEqual(self.offer(s,p,NOW+CAP+1,now,peer)["reason"],"reuse_window_too_long")
                self.unchanged(s,before)
                self.assertEqual(self.offer(s,p,NOW+CAP,now,peer)["status"],"PASS")

    def test_W05_invalid_clock_and_expiry_remain_held_or_rejected(self):
        s,p=self.held();before=s._snapshot()
        for expires,now,peer,expected in ((NOW,NOW,NOW,"reuse_clock_or_expiry"),
           (NOW+2,NOW,NOW+2,"reuse_clock_or_expiry"),
           (NOW+CAP,NOW,NOW+3,"reuse_clock_or_expiry"),
           (-1,NOW,NOW,"invalid_clock"),(True,NOW,NOW,"invalid_clock")):
            with self.subTest(expires=expires,now=now,peer=peer):
                self.assertEqual(self.offer(s,p,expires,now,peer)["reason"],expected)
                self.unchanged(s,before)

    def test_W06_expiry_approval_blocks_old_agreement_and_fresh_requires_all(self):
        s,p=self.held();old=copy.deepcopy(s.credits)
        z=recon_offer(s,p,reuse_id=FIRST,expires=NOW+CAP,now=NOW,peer=NOW)
        recon_approve(s,z,[ORIGIN,PEER],now=NOW,peer=NOW)
        a=s.run("reuse_approve",reuse_id=FIRST,actor=REVIEWER,approved_digest=z["reuse_digest"],now=NOW+CAP,peer=NOW+CAP)
        self.assertEqual(a["reason"],"reuse_clock_or_expiry")
        self.assertTrue(s.reuse_agreements[FIRST]["blocked"])
        f=s.run("reuse_finalize",reuse_id=FIRST,actor=ORIGIN,approved_digest=z["reuse_digest"],now=NOW+CAP-1,peer=NOW+CAP-1)
        self.assertEqual(f["reason"],"reuse_closed")
        q=recon_offer(s,p,reuse_id=SECOND,expires=NOW+CAP+60,now=NOW+CAP,peer=NOW+CAP)
        self.assertNotEqual(q["reuse_digest"],z["reuse_digest"])
        self.assertEqual(s.reuse_agreements[SECOND]["approvals"],[])
        f=s.run("reuse_finalize",reuse_id=SECOND,actor=ORIGIN,approved_digest=q["reuse_digest"],now=NOW+CAP,peer=NOW+CAP)
        self.assertEqual(f["reason"],"reuse_approvals_incomplete")
        a=s.run("reuse_approve",reuse_id=SECOND,actor=PEER,approved_digest=z["reuse_digest"],now=NOW+CAP,peer=NOW+CAP)
        self.assertEqual(a["reason"],"reuse_digest_mismatch")
        recon_approve(s,q,[ORIGIN,PEER,REVIEWER],now=NOW+CAP,peer=NOW+CAP)
        recon_finalize(s,p,q,now=NOW+CAP,peer=NOW+CAP)
        self.assertEqual(s.credits,old)
        self.assertEqual(s.summary()["active_credits"],2)
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_W07_stale_policy_wait_bounded_fresh_id_and_approvals(self):
        s,p=self.held();old=copy.deepcopy(s.credits)
        z=recon_offer(s,p,reuse_id=FIRST,expires=NOW+CAP,now=NOW,peer=NOW)
        recon_approve(s,z,[ORIGIN,PEER,REVIEWER],now=NOW,peer=NOW)
        policy(s,REVIEWER,ORIGIN,version=3,until=NOW+2*CAP+100)
        f=s.run("reuse_finalize",reuse_id=FIRST,actor=ORIGIN,approved_digest=z["reuse_digest"],now=NOW+1,peer=NOW+1)
        self.assertEqual(f["reason"],"reuse_policy_changed")
        self.assertEqual(self.offer(s,p,NOW+CAP+10,NOW+CAP-1,NOW+CAP-1,SECOND)["reason"],"other_reuse_offer_pending")
        self.assertEqual(self.offer(s,p,NOW+CAP+10,NOW+CAP,NOW+CAP,FIRST)["reason"],"reuse_id_conflict")
        q=recon_offer(s,p,reuse_id=SECOND,expires=NOW+CAP+10,now=NOW+CAP,peer=NOW+CAP)
        self.assertEqual(s.reuse_agreements[SECOND]["approvals"],[])
        self.assertEqual(s.run("reuse_finalize",reuse_id=SECOND,actor=ORIGIN,approved_digest=q["reuse_digest"],now=NOW+CAP,peer=NOW+CAP)["reason"],"reuse_approvals_incomplete")
        recon_approve(s,q,[ORIGIN,PEER,REVIEWER],now=NOW+CAP,peer=NOW+CAP)
        recon_finalize(s,p,q,now=NOW+CAP,peer=NOW+CAP)
        self.assertEqual(s.credits,old)
        self.assertEqual(s.summary()["active_credits"],2)
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_W08_skew_or_rollback_blocks_agreement_not_an_override(self):
        for now,peer in ((NOW+1,NOW+4),(NOW-1,NOW-1)):
            s,p=self.held()
            z=recon_offer(s,p,reuse_id=FIRST,expires=NOW+CAP,now=NOW,peer=NOW)
            a=s.run("reuse_approve",reuse_id=FIRST,actor=PEER,approved_digest=z["reuse_digest"],now=now,peer=peer)
            self.assertEqual(a["reason"],"reuse_clock_or_expiry")
            self.assertTrue(s.reuse_agreements[FIRST]["blocked"])
            self.assertEqual(s.run("reuse_approve",reuse_id=FIRST,actor=PEER,approved_digest=z["reuse_digest"],now=NOW+5,peer=NOW+5)["reason"],"reuse_closed")
            self.assertEqual(s.summary()["active_credits"],0)
            self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

    def test_W09_duplicate_offer_does_not_extend_expiry_or_reset_approvals(self):
        s,p=self.held()
        z=recon_offer(s,p,reuse_id=FIRST,expires=NOW+CAP,now=NOW,peer=NOW)
        recon_approve(s,z,[PEER],now=NOW,peer=NOW)
        old=copy.deepcopy(s.reuse_agreements[FIRST])
        head=s.log.head
        self.assertEqual(self.offer(s,p,NOW+CAP,NOW+1,NOW+1)["status"],"DUPLICATE")
        self.assertEqual(s.log.head,head)
        self.assertEqual(s.reuse_agreements[FIRST],old)
        self.assertEqual(self.offer(s,p,NOW+CAP+1,NOW+1,NOW+1)["reason"],"reuse_id_conflict")
        self.assertEqual(s.reuse_agreements[FIRST],old)
        self.assertEqual(replay(s.log.events,s.log.head).summary(),s.summary())

if __name__=="__main__":
    unittest.main(verbosity=2)
