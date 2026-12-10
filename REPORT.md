# REPORT — Privacy-Native PostgreSQL-Compatible Database

Working log for this build. Updated as work proceeds; final state at the bottom
is the claim, earlier entries are the trail (including wrong turns).

## Source

Google Doc: "[Draft] Privacy-Native PostgreSQL-Compatible Database — CPE Seed
One-Pager" (read 2026-12-09 via `meta google.docs get --output=ghtml`).

Direction, in one paragraph: a relational database **from scratch** that
PostgreSQL clients can use, enforcing privacy inside the query engine and the
recovery path — not a proxy or extension; PostgreSQL is the behavioral
reference, not the storage backend. Full ambition: PG wire/SQL, cost-based
planner, B-tree indexes, MVCC, WAL + PITR, read replicas, online schema
changes. Privacy contract: versioned row/column policies enforced in execution
and exports; after a defined revocation bound new statements honor current
permissions or fail closed; a cached plan, historical snapshot, or restored
backup cannot revive old permissions; audit records the policy version and
outcome, not row values. First checkpoint: CREATE TABLE/INSERT/SELECT from
psql against our own heap, basic transactions, WAL redo, one executor-enforced
row policy; crash during commit ⇒ acknowledged commits survive, partial
transactions never appear, unauthorized rows stay hidden after restart.
Flagship: revoke access, promote a lagging replica, reuse a prepared plan;
grade the exact authorized result and audit records against the enforced
policy version — denying all reads is not a passing fix. Success measure
includes five repeatable offline tasks. Compatibility grows through
representative workloads and tested semantics, not a syntax checklist.

## Decisions (initial, under adversarial review)

| Decision | Choice | Why |
|---|---|---|
| Language | Go 1.27, stdlib only | Available toolchain (no rustc/psql on host); single binary; no dep risk |
| Name | `privdb`, module `github.com/JttWest/nwr-model-a` | Descriptive; repo is the module |
| Core architecture | Separate monotonic **policy plane** (`policy.log`) from **data plane** (`data.wal` + checkpoint) | Makes "restore/replica/snapshot cannot revive permissions" true by construction, not by checks sprinkled in recovery |
| Plans | Physical plans are policy-agnostic; executor injects current policy filter per execution | A prepared plan cannot bake in old permissions |
| Audit | Hash-chained; policy version + outcome + counts; never SQL text or row values | Literals in SQL are row values |
| Scope rule | Production quality within an explicit subset; limitations documented, never faked | Doc: tested semantics over syntax checklist |

Environment notes: repo is nested in EdenFS, so benchmark/crash data dirs go
on `/tmp`. `psql` is not installed; wire protocol is tested with a raw-bytes
client written against the PG v3 spec, and psql instructions are marked as
such until run against a real client.

## Team

Main agent implements. Three adversarial subagents, read-only, reused across
rounds: (1) storage/privacy architect, (2) PG wire/SQL compatibility,
(3) crash-test/benchmark designer. Their findings and dispositions are
recorded below as rounds complete.

## Log

- 2026-12-09 ~20:53 UTC — Doc read; brief + proposed design written; 3
  adversarial reviewers spawned for design round. Foundations started
  (errors, types, B-tree, storage framing) while reviews run.

### Design review round (3 adversarial agents) — findings adopted

Storage/privacy, wire/SQL, and crash/benchmark reviewers converged on the
seams, not the core. Adopted, each with a test owed:

1. **All privacy state in the policy plane** — RLS enable flags included,
   keyed by stable table/column IDs. Catalog holds shape + owner ID only.
   No policy record on CREATE TABLE (ownership/default-deny derived);
   policy state never GC'd on DROP; missing-column policy evaluates false.
2. **In-place replica promotion** preserving sessions and prepared plans
   (restart-to-promote makes the flagship vacuous); replica reads fail
   closed past a policy-sync lease — the lease is the replica revocation
   bound. WAL records carry `policyVersion` + policy head hash; data is
   never applied or served ahead of policy.
3. **Audit atomicity**: WAL/policy records embed their audit payload;
   startup reconciliation materializes missing entries before serving.
   Reads/denials audited (group fsync) before bytes are sent.
4. **Framing**: magic/format/seq/length/CRC32C header + SHA-256 payload
   chain; on a bad frame, resync-scan for a later CRC-valid frame —
   found = mid-file corruption (fatal), none = tail. Fsync error poisons
   the log. Explicit monotonic ID counters, never derived from live max;
   PITR/restore bump counters and seq past everything seen (ID reuse would
   revive grants). Cluster UUID + hash ancestry on every bundle.
5. **Checkpoint**: data-only, latest-live, no WAL truncation in v1
   (retained WAL makes corrupt-checkpoint fallback and PITR honest).
6. **MVCC**: first-committer-wins at all levels (documented RC deviation),
   commit-time unique revalidation, write txn aborts if policy version or
   catalog epoch changed, dirty-in-txn tables seq-scan (own writes are not
   in the B-tree), catalog snapshot governs names/schemas/indexes, plans
   re-analyze on epoch change (`0A000` if result shape changed).
7. **Single scan choke point**: one (snapshot, policy, principal) per
   statement; visibility -> RLS -> user predicate, so `1/id` on a hidden
   row cannot error-oracle. No owner RLS bypass (deliberate PG deviation;
   owner bypass makes one-user policy tests vacuous); superuser bypasses,
   audited. EXPLAIN shows shape only, no cardinality.
8. **Wire**: GSSENCRequest before SSL, SCRAM-only + explicit trust (mock
   verifier for unknown users), PG-15.0-compatible ParameterStatus,
   parse-whole-string-first, implicit txn spans to Sync, portal resume
   aborts if policy version changed, binary core codecs, exact tags.
9. **DDL/policy are autocommit-class**: rejected in explicit txns,
   self-committing segments in implicit batches. Transactional DDL cut
   loudly, not faked.

Cuts pre-committed (0A000, never silent): savepoints, FK/CHECK, subqueries/
CTE/UNION/window, serial/sequences, timestamps/numeric/jsonb, TRUNCATE,
FOR UPDATE, ON CONFLICT, group commit, WAL truncation, network replication
(file polling), online backup, time-PITR, pg_catalog beyond a small virtual
set if time allows. `/tmp` is btrfs (fsync p50 ~1ms), so durability
benchmarks there are real; EdenFS numbers would not be.

- ~21:10 UTC — Foundations in: `pgerr`, `types`, `btree` (oracle-tested;
  caught empty-root-after-failed-delete), `storage` (framing/resync/lock,
  byte-offset torn-tail tests), SQL lexer. Next: AST/parser, engine core.

- ~23:15 UTC — Implementation complete and adversarially reviewed (below).
  ~21.5k lines Go including ~3.5k tests, 80+ test functions, stdlib only.

## What was built

`privdb`: PG v3 wire (GSS/SSL/TLS/SCRAM/simple+extended/portals/COPY/cancel/
timeout), SQL subset with loud `0A000`s, MVCC (RC/RR/coarse-correct
SERIALIZABLE), B-tree indexes, cost-based planner, catalog versioning,
separate monotonic policy plane with executor-enforced row/column policies,
hash-chained audit, CRC-framed WAL + checkpoint, PITR under current policy,
backup + policy bundles, file-shipping replicas with lease and in-place
promotion, CLI, bench, five offline tasks. See README/DESIGN/COMPATIBILITY.

Checkpoint and flagship, as tests: crash-during-commit kill -9 ledger
(acknowledged survive, partial never, unauthorized hidden after restart) and
revoke → refused stale promotion → data catchup → in-place `pg_promote()` →
same TCP connection, no re-Parse, exact authorized prepared-plan results +
audit policy versions. Deny-all fails both.

## Adversarial review rounds

Three reviewers per round (storage/privacy, wire/SQL, test/bench), read-only,
probe-confirmed findings. Followup sessions lost their tool grants once and
two spawns hit a model-access error; roles were respawned fresh, never more
than three concurrent.

**Round 1 (code) P0s, all probe-confirmed and fixed with regression tests:**
promotion/bundle-restore reused table IDs policy still named (new table
inherited grants — the exact revival the design claims impossible); composite
UNIQUE masked duplicates by heap order; recursive-RLock + admin-function
deadlock; commit-vs-revocation TOCTOU (revoked writes landed 160ms after the
revocation ack); replica write bypass via `SET transaction_read_only=off`;
three process-killing inputs (LIMIT column ref, `right()` overflow, 300k
nested parens); implicit transaction survived utility errors; deleted/empty
WAL opened silently. P1s fixed included replica corrupt-tail catchup,
audit-witness truncation, unverified `PolicyHead`, unique-index ownership,
interval-audit flush loss, checkpoint audit race, advisory poison, poller
stragglers/races, EXPLAIN cardinality oracle + unauthenticated ANALYZE,
portal lifetime/count, table-less SELECT dropped clauses, field-type/binary
garbage, parameter inference, UTF-8/NUL corruption on restart, E-string
escapes, static type checking, join/GROUP BY wrong answers, WITH CHECK-only
deny-all, RR prepared death on DDL, SHOW/startup driver shapes, bench
audit-fsync and replay-measurement dishonesty, and a confirmed audit-canary
test flake. The fixes are the policy gate (RWMutex across validate→append),
bundle/source data high-water + policy ID floor, binder-level admin-function
restriction, depth caps + connection recover, universal statement-failure
rollback, eligibility-only EXPLAIN, and witness cross-checks.

Honest residue from round 1 (documented, not hidden): checkpoint reopen is
not faster than WAL replay at this scale (JSON + index rebuild); concurrent
point readers are audit-append-bound; `touched` history and audit entries
grow in memory; long SELECTs hold the state read lock and stall commits;
error `P` is a byte offset; no psql/driver verification.

## Benchmarks

Methodology: environment printed first, checksum asserted per workload,
replay measured on a load-only audit log (round-1 review caught audit parse
dominating), policy comparison selectivity- and scan-path-matched,
closed-loop clients, warm page cache, 166-CPU devserver, btrfs `/tmp`, raw
fsync p50 ~1.0ms. Single runs; treat small deltas as noise. Audited reads are
the design's known cost and both modes are shown.

### audit-sync=always (default: reads group-fsynced before bytes sent)

| workload | ops | total | rate | p50 | p99 | note |
|---|---:|---:|---:|---:|---:|---|
| load batched insert (1000/txn) | 200000 | 2.362s | 84668/s | - | - | rows, parse included |
| autocommit insert | 300 | 580ms | 517/s | 1.254ms | 3.713ms | 1 WAL fsync/commit |
| checkpoint | 1 | 1.158s | 1/s | - | - | 17 MB checkpoint, 17 MB WAL |
| reopen with checkpoint | 1 | 1.163s | 1/s | - | - | load-only audit log |
| full WAL replay | 200300 | 1.132s | 176961/s | - | - | rows replayed |
| point lookup prepared (in-process) | 5000 | 8.892s | 562/s | 1.188ms | 3.409ms | 1 audit fsync/read (grouped) |
| point lookup prepared (wire) | 2000 | 3.676s | 544/s | 1.258ms | 2.963ms | loopback, closed-loop, 1 audit fsync/read (grouped) |
| seq scan count | 4006000 | 1.069s | 3746424/s | - | - | rows scanned, count 200300 |
| index range 1000 rows | 20 | 65ms | 308/s | - | - | queries, count 1000 |
| count WHERE dept='eng' (bypass) | 20 | 939ms | 21/s | - | - | count 50300 |
| count under row policy | 20 | 926ms | 22/s | - | - | same count, -1% vs plain |
| point lookups x1 readers | 4000 | 6.465s | 619/s | - | - |  |
| point lookups x4 readers | 4000 | 3.77s | 1061/s | - | - |  |
| point lookups x8 readers | 4000 | 1.866s | 2144/s | - | - |  |

### audit-sync=interval (audit buffered, stated loss window for read audit)

| workload | ops | total | rate | p50 | p99 | note |
|---|---:|---:|---:|---:|---:|---|
| load batched insert (1000/txn) | 200000 | 2.37s | 84389/s | - | - | rows, parse included |
| autocommit insert | 300 | 548ms | 547/s | 1.263ms | 3.292ms | 1 WAL fsync/commit |
| checkpoint | 1 | 1.169s | 1/s | - | - | 17 MB checkpoint, 17 MB WAL |
| reopen with checkpoint | 1 | 1.141s | 1/s | - | - | load-only audit log |
| full WAL replay | 200300 | 1.128s | 177571/s | - | - | rows replayed |
| point lookup prepared (in-process) | 5000 | 37ms | 135439/s | 7µs | 19µs | audit buffered (interval) |
| point lookup prepared (wire) | 2000 | 39ms | 51825/s | 18µs | 36µs | loopback, closed-loop, audit buffered (interval) |
| seq scan count | 4006000 | 1.024s | 3913345/s | - | - | rows scanned, count 200300 |
| index range 1000 rows | 20 | 13ms | 1560/s | - | - | queries, count 1000 |
| count WHERE dept='eng' (bypass) | 20 | 909ms | 22/s | - | - | count 50300 |
| count under row policy | 20 | 911ms | 22/s | - | - | same count, +0% vs plain |
| point lookups x1 readers | 4000 | 26ms | 155616/s | - | - |  |
| point lookups x4 readers | 4000 | 22ms | 183438/s | - | - |  |
| point lookups x8 readers | 4000 | 24ms | 165266/s | - | - |  |

Reading: batched load ~84k rows/s parse-included; autocommit ~520/s is
1/fsync with no group commit (stated); prepared point lookup 7µs p50
in-process / 18µs wire under interval audit, ~1.2ms under always (the audit
fsync, grouped 3.5x by 8 readers); seq scan ~3.9M rows/s; row policy within
noise of the matched plain scan; WAL replay ~178k rows/s. Profile-driven
fixes along the way: quadratic unique check in transaction size, B-tree scan
walking every key on the descent path, scan hot-path allocations, interval
audit write buffering. Checkpoint reopen ≈ replay is a known weakness, not
spun as a win.

**Round 2** re-probed the fixes and found the holes at their edges, all
fixed with regression tests: manual policy catchup racing promotion could
still resurrect a grant (promotion now holds `policyMu` from sync through
marker; catchup rechecks replica+poison under it); composite UNIQUE masking
reopened at commit time by the first fix (statement vs commit now explicit);
poison checked only before lock queues; policy planning outside the gate vs
concurrent DDL (gate now across plan+append); `policyHeads` map race; clone/
restore/high-water silently dropping corrupt tails; unique-index ownership
incomplete; admin functions in ORDER BY/HAVING still under the read lock
(routing and binder now use one predicate, INSERT..SELECT rejected);
parameter hints not propagating through composite expressions (the big
driver hole: `coalesce($1,0)`, `abs($1)`, `WHERE $1 AND …`); refresh passing
inferred types as declared; RETURNING binary garbage; E-string invalid
UTF-8; startup `transaction_*` dropped and `search_path` FATALs. Savepoints
were added after round 2 (Django/JDBC nested atomic), with the aborted-
transaction un-abort semantics tested.

Verified closed by round 2, among others: replica write bypass in every
spelling, commit-vs-revocation TOCTOU, corrupt-tail catchup refusal, audit
witnesses with no false refusals on legit live clones/PITR/interval crashes,
checkpoint audit race, flagship discrimination, SCRAM, extended recovery.

## Final state

- `go test -buildvcs=false ./...` and `-race` on engine+wire: pass.
- Parser fuzzed 30s / 6.2M execs clean (seed corpus in suite).
- Crash harness: 10 kill -9 iterations per run, acknowledged-commit ledger.
- Not verified, stated everywhere it matters: real `psql`/drivers (absent on
  host), power-loss fsync behavior (kill -9 + deterministic torn shapes
  only), datasets beyond RAM, checkpoint reopen speedup.
- Elapsed: doc read 20:53 UTC, final verification ~23:30 UTC same session —
  about 2.5 hours of wall time with up to three adversarial subagents
  concurrent, not the five hours budgeted; the remaining budget would go to
  driver verification against libpq/pgx, group commit, WAL truncation with
  a GC horizon, and binary WAL payloads, in that order.
- Work is uncommitted in the cloned repo's working tree for review.

**Rounds 3–4 and the continued build.** After the first final state, the
remaining budget went to the identified next items, each adversarially
reviewed: pgx-source-shaped driver verification (the driver itself could not
be executed — no sandbox for downloaded code, no psql — so its exact
LoadType/catalog/COPY queries are tested through the wire instead, and
binary COPY was implemented because pgx CopyFrom speaks only that), real
VACUUM with an active-snapshot horizon, group commit with a visibility gate
and durable watermark for file shippers, WAL truncation with base-aware
recovery, savepoints, uncorrelated subqueries, UNION, non-recursive CTEs,
sequences/serial, CHECK and single-column FK RESTRICT, timestamptz,
information_schema privilege filtering, ON CONFLICT. Round 3 caught
truncation bricking its normal case (empty suffix, regrowth past the old
offset), un-fsynced commits shipping to replicas, and checkpoint audit loss;
round 4 caught table-less SELECT bypassing lease/audit/lock via subqueries,
sequence reuse on promotion, and FK as an existence oracle. All fixed with
regression tests; group commit measures ~4x autocommit throughput at 8
writers on a noisy host (fsync p50 varied 1.0–3.2ms between runs, which is
why absolute commit numbers move and ratios are the claim).

**Final round** found two more P0s — ON CONFLICT DO UPDATE without UPDATE/
SELECT privilege or SELECT policy (column-grant exfiltration), and unused
serial bricking restart (missing sequences.json) — plus audit-fsynced-ahead-
of-WAL, CTE-UNION audit holes, COPY bypassing CHECK, ALTER SEQUENCE parsing
as DROP, and bundle sequence regression. All fixed with regression tests.
Group commit final measure: 274/s single writer vs 1,069/s at 8 writers
(fsync p50 1.03ms that run; ratios are the claim, host fsync noise is real).

## Final state (supersedes earlier)

- ~25k lines Go, 100+ test functions, stdlib only. `go test -race ./...`,
  vet, gofmt clean at final verification.
- Shipped beyond the checkpoint: savepoints, uncorrelated subqueries,
  UNION, non-recursive CTEs, sequences/serial, CHECK, single-column FK
  RESTRICT, timestamptz, binary COPY, information_schema, ON CONFLICT,
  real VACUUM, group commit with durable watermark, offline WAL truncation.
- Not verified: real psql/drivers executed (no sandbox for downloaded code;
  pgx source shapes tested through the wire), power-loss fsync, datasets
  beyond RAM. Checkpoint reopen is not faster than replay at bench scale.
- Elapsed: 20:53 UTC start, continued past the first final state through
  driver shapes, vacuum, group commit, truncation, and four more adversarial
  rounds. Work uncommitted in the working tree for review.

**Final round** found two P0s in the newest code — ON CONFLICT DO UPDATE
without UPDATE/SELECT privilege or SELECT policy (column-grant
exfiltration), and unused serial bricking restart — plus CTE-UNION audit
holes, COPY bypassing CHECK, ALTER SEQUENCE parsing as DROP, sequence
exhaustion wrap, and live-clone checkpoint races. All fixed; live-clone and
concurrent checkpoint/vacuum/truncation stress tests added under -race.
No P0 remained in the final check of the fixed tree's predecessors; the
newest fixes carry regression tests but not another full external round.

Continued past that: correlated subqueries (outer-column privileges checked
through the recursive table/column set), interval arithmetic with calendar
month clamping, live-clone stress, and a final adversarial check. Coverage
71.2% of statements across the tree at last measure; parser fuzz clean after
two deparser bugs it found (quoted function names, IN-subquery placeholder).

Last check found two correlated-subquery P0s (outer-only conjunct panic
wedging the DB via a leaked read lock; transitive correlation cached as
uncorrelated, mass-deleting on nesting) — both fixed with regression tests,
plus watermark poison-on-error, interval ordering, and EXPLAIN authorization
completeness. Final verification: full suite and `-race` pass, vet/gofmt
clean, ~26k lines, 104+ test functions, 71% statement coverage at last
measure. Elapsed from 20:53 UTC start to ~01:00 UTC, with up to three
adversarial subagents concurrent across six review rounds.
