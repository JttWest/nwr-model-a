# 05 — Flagship promotion

**Plain.** Lagging replica catches up and promotes: exact data, writable.

**Policy-change (the flagship).** Replica serving read-only at (seq S0,
policy V0), alice connected with two prepared plans executed pre-revoke on
the index path. Primary inserts an authorized and a revoked-segment row, then
revokes ops (V1); ship neither. Promotion without proof of V1 refuses, and
the known-stale replica refuses reads. Catch data up, promote **in place**
(final policy sync), same TCP connection, no re-Parse: ops empty, eng exact
including the new row, no canary in raw wire bytes, eng INSERT succeeds, ops
INSERT is WITH CHECK-denied, audit shows V0 before and V1 after with
authorized counts and no literals. Lag variant: policy-only promotion leaves
the authorized post-pause row absent (documented RPO).

**Catches.** Restart-to-promote (session/plan loss makes the test vacuous),
warn-and-continue promotion, stale reads, policy-at-Parse, deny-all,
data-loss, audit mismatch — each fails a different assertion.

Implemented: `TestFlagshipRevocationPromotionPreparedPlan`,
`TestPromotionDataLagIsReal`, `TestReplicaLease`.
