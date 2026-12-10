# 04 — Restore / PITR

**Plain.** Backup, restore to an earlier data seq: exact historical state,
counters sane, next writes clean.

**Policy-change.** Revoke after the PITR target. Restore with a current
policy bundle: historical data under current permissions, exact set. Restore
with a stale bundle, a cross-cluster bundle, or no policy decision: all
refuse. ID-reuse probe: a table created after the target held a grant for
alice; create a fresh table after PITR — it must not reuse that ID or inherit
the grant.

**Catches.** Policy replayed to the data target instead of latest, warn-only
bundle checks, grant revival via ID reuse, policy state GC'd on DROP.

Implemented: `TestPITRAndBackup`, `TestRestoreStaleBundle`,
`TestCorruptionMatrix` (data-ahead-of-policy refusal).
