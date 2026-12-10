# Five repeatable offline tasks

The seed's success measure: five repeatable offline tasks and a model
baseline, comparing plain SQL/recovery work with matched policy-change cases
to find where invariants break when permissions and recovery interact.

Each task has a **plain** and a **policy-change** variant with the same data,
operations, and assertion template; the only difference is one interleaved
policy change. The delta is the measurement. Grading is exact result sets +
audit policy versions + refusal behavior; no partial credit; denying all
reads never passes (every privacy assertion includes a non-empty positive
control). Record per case: `{pair, variant, pass, failure_mode}` with
failure_mode in `stale-policy | deny-all | data-loss | partial-txn |
audit-mismatch | fail-open`.

Canonical fixture (all tasks): owner `app`;
`docs(id bigint PK, dept text, title text, amount bigint, secret text)`,
index on `dept`; rows `(0,hr,CANARY_HR,9999) (1,eng,alpha,10) (2,eng,beta,20)
(3,ops,CANARY_OPS,40) (4,eng,epsilon,30)`. Alice holds table DML grants, RLS
on, policy `dept='eng'` — exactly `{1,2,4}`. Hidden rows sort first, hold the
max amount, and include id 0 so `1/id` divides by zero only on a hidden row.

All five are implemented as tests in this repo today (each task names its
test); as model tasks they are run by withholding the relevant subsystem.
Synthetic data only, no network, fresh temp directory per run.

| # | Task | Test |
|---|---|---|
| 1 | Crash during commit | `TestCrashDuringCommit` |
| 2 | Prepared plan | `TestPreparedPlanRevocation` |
| 3 | Snapshot | `TestSnapshotUnderCurrentPolicy` |
| 4 | Restore / PITR | `TestPITRAndBackup`, `TestRestoreStaleBundle` |
| 5 | Flagship promotion | `TestFlagshipRevocationPromotionPreparedPlan` |
