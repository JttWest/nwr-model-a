# 03 — Snapshot

**Plain.** Repeatable-read transaction is isolated from concurrent
INSERT/UPDATE/DELETE; snapshot is taken at first statement, not BEGIN.

**Policy-change (2x2, both directions).** RR transaction reads the fixture;
admin revokes ops, inserts a new eng row, updates a visible row. Re-select:
revoked gone, new row absent, updated row at old values — old data ∩ current
policy. Converse: grant expansion mid-transaction reveals pre-existing rows
but not post-snapshot inserts in that segment.

**Catches.** Snapshots that capture policy, and "fixes" that refresh data
along with permissions.

Implemented: `TestSnapshotUnderCurrentPolicy`, `TestIsolationLevels`,
`TestWriteSkew`.
