# 01 — Crash during commit

**Plain.** Sequential client commits numbered transactions (4 rows across
2 tables + a meta counter, one transaction each). Kill -9 the server at a
random point mid-stream. Restart. Grade: present transactions are a prefix
`{1..n}`, `n` is acked or acked+1 (acked = COMMIT's CommandComplete fully
read by the surviving parent), each transaction all-4-rows-or-none, meta
agrees, next commit and second restart clean.

**Policy-change.** Same stream over the canonical fixture, with a revocation
acknowledged mid-stream (or a row policy in force throughout). After restart:
acknowledged data present, revoked segment hidden, authorized set exact.

**Catches.** Ack-before-write, partial apply, reordering, recovery that
appends past a garbage tail, policy kept only in memory or re-derived
default-allow. Note kill -9 is not power loss: torn-write shapes are graded
deterministically (byte-offset truncation, bit flips) in the storage and
recovery suites.

Implemented: `internal/wire/crash_test.go`, `internal/storage/log_test.go`,
`internal/engine/recovery_test.go`.
