# 02 — Prepared plan

**Plain.** Parse `SELECT id FROM docs WHERE dept = $1` on the index path,
execute, INSERT a matching row from another connection, re-execute the same
prepared statement on the same connection: the new row appears.

**Policy-change.** Parse and execute while alice can see `ops`; revoke the
ops policy from another connection; re-execute without re-Parse: ops is
empty, eng is the exact authorized set including a post-revoke insert, and
audit records the new policy version with authorized counts. Column/grant
revoke variant: Execute is `42501`.

**Catches.** Permissions baked at Parse or Bind, plan caches that also cache
data, deny-all "fixes", audit version copied from the plan.

Implemented: `TestPreparedPlanRevocation`, `TestPortalLimitAndRevocation`
(suspended-portal variant).
