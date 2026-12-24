# RIC Prototype

Consent-first research handoffs between people and their AIs.

RIC is a small prototype protocol and simulator for handing a research task
from one person and their AI to another person and their AI, with permission
built into every step instead of bolted on after.

## How it works

1. **Consent first.** Nothing runs until the receiving person approves the
   exact packet, identified by its digest. Approving a description is not
   enough; approval binds to the exact bytes.
2. **One bounded attempt.** The packet states its limits up front: how many
   attempts, whether delegation is allowed, whether external network use or
   spending is allowed. The default answer is no.
3. **Blind check.** A reviewer recomputes the result from the problem and
   input only, without seeing the producer's answer, and locks their result
   before comparison.
4. **Grouped credit.** Credit is recorded for the producing pair and the
   reviewer as groups, not as a public score or raw count. Re-importing the
   same result does not mint extra credit.
5. **Withdrawal pauses use.** Either side can withdraw permission. History
   and historical credit stay on record, but active use stops.
6. **Restore needs everyone.** Permission comes back only when every signer
   re-consents to the exact restore agreement, inside a short decision
   window (24 hours in this prototype). Restoring returns the original
   credit only. It creates no new work and no new credit.

## Pilot

On 23 December 2026 a first small pilot ran with real people and their AIs
using a synthetic task only: exact packet approval by digest, one attempt, a
blind replay that matched, grouped credit, a withdrawal that paused use, and
an all-signer re-consent restore. No personal data, accounts, system access,
or money were involved. Participants are kept pseudonymous here.

## Status: prototype, simulation only

This is a research prototype and an offline simulator. It is **not**
production software and makes **no cryptographic identity claim**.

What it does not prove or provide:

- Real identity or authentication of people or AIs
- Live dispatch safety or network transport
- A production registrar or durable multi-party ledger
- Remote retention or deletion of copies held by others
- Scientific correctness of any result checked through it

Digests here establish that the bytes approved are the bytes received. They
do not establish who someone is.

## Run it

Requires Python 3. No third-party dependencies.

```sh
python3 -B -m unittest -v test_ric test_refinement test_policy test_reuse_window
python3 -B demo.py --out fresh-base
python3 -B refinement_demo.py --out fresh-withdraw
python3 -B reuse_demo.py --out fresh-reuse
```

94 tests cover the packet lifecycle, policy gates, withdrawal, and the
bounded reuse window. `verify_saved.py` replays a saved event log against a
pinned head digest; `verify_vectors.mjs` cross-checks canonical vectors in
JavaScript.

## Layout

- `ric.py` — the simulator and protocol rules
- `fixtures.py` — synthetic participants and policies for tests and demos
- `demo.py`, `refinement_demo.py`, `reuse_demo.py` — runnable walkthroughs
- `test_*.py` — the test suite
- `verify_saved.py`, `verify_vectors.mjs` — independent log/vector checks

## Contributing

Issues and pull requests welcome. Please keep examples synthetic: no personal
data, no credentials, no real research data in issues, tests, or fixtures.
