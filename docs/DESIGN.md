# Design

## The contract

From the seed one-pager: enforce versioned row and column policies in
execution and on exports; after a defined revocation bound, new statements
must honor current permissions or fail closed; a cached plan, historical
snapshot, or restored backup cannot revive old permissions; audit the policy
version and outcome, not row values.

Every architectural choice below is in service of making that true **by
construction** rather than by checks sprinkled through recovery code.

## Two planes

```
data plane                          policy plane
----------                          ------------
data.wal      one CRC-framed,       policy.log   full-snapshot versions,
              hash-chained record                hash-chained, fsynced
              per committed txn                  before ack
checkpoint.dat latest-live rows     (no checkpoint: policy is small,
heap (RAM)    MVCC version chains    changes are rare, replay is a fold)
catalog       shape + owner ID only

audit.log     hash-chained outcomes; write/policy entries are born inside
              WAL/policy records and materialized, reads appended directly
```

All privacy state — principals and SCRAM verifiers, role membership, table
and column grants, row policies, RLS enable flags — lives in the policy
plane, keyed by stable, never-reused IDs. The catalog holds shape and owner
ID only, so no data-plane artifact (checkpoint, backup, PITR target, lagging
replica) contains anything that can widen access. Policy state is never
garbage-collected on DROP: PITR can bring a table back, and it comes back
under its current policies. A policy whose column was dropped evaluates
false, not absent.

A statement captures one `(data snapshot, policy snapshot, actor)` triple.
Data may be old (repeatable-read snapshot, PITR, lagging replica); policy is
always the current atomic pointer. That single capture is why joins cannot
mix halves of a revocation and why audit cannot lie about which version was
enforced.

**Revocation bound.** Primary: any statement whose execution begins after a
policy change is acknowledged sees it; in-flight statements may finish under
the version they captured, bounded by statement timeout. Suspended portals
are the exception that proves the rule — resuming one under a changed policy
version aborts it (`42501`) rather than dribbling out rows materialized
before the revocation. Replica: reads fail closed when the last successful
policy sync is older than the lease (default 5s), or immediately once the
replica knows it is stale (a refused promotion). The lease *is* the replica
bound.

**Plans are policy-agnostic.** A prepared plan holds bound user expressions,
schemas from one catalog epoch, and referenced column IDs — never grants or
policy predicates. The executor injects current policy at scan time, so
there is nothing in a cached plan to revive. Catalog epoch changes replan;
a changed result shape is PostgreSQL's `0A000 cached plan must not change
result type`.

**One scan choke point.** Indexes return row IDs only. Joins, aggregates,
COPY, INSERT..SELECT, UPDATE and DELETE all consume `scan()` output, in the
order visibility → RLS → user predicate. Evaluating a user expression on a
hidden row, even to discard it, is an oracle (`1/id` errors only if id 0
exists), so policy always runs first. Column privileges are checked
statically on bound column IDs before any row is touched: `WHERE amount >
999999` on a denied column is `42501`, not an empty result.

## Durability

One frame format for every log: magic, format, seq, length, CRC32C over
header+payload; payloads are versioned JSON with typed values and a SHA-256
hash chain. One frame is one atomic unit — a committed transaction, one
policy version, one audit record — written with a single `Write` and fsynced
before acknowledgment. A crash therefore leaves a prefix of whole frames
plus at most one damaged tail.

Damage classification is the subtle part: a corrupted length mid-file looks
exactly like a torn tail, and truncating it would drop acknowledged records
after it. On the first bad frame the reader resync-scans for any later
CRC-valid frame — found means mid-file corruption (fatal), none means tail.
The data WAL truncates a damaged tail loudly; the policy log refuses to start
on a corrupt final record, because it may be an acknowledged revocation. Any
append/fsync error poisons the log and the database: the write may be durable
despite the error, and continuing in memory would diverge from disk.

WAL records carry the policy version and head hash they validated under, so
data is never applied or served ahead of policy, and a lost policy tail is
detected by any later commit. Checkpoints are data-only and latest-live; the
WAL is retained in v1, which is what makes corrupt-checkpoint fallback and
PITR honest. ID counters are explicit and persisted in every commit, never
derived from a live maximum.

**Audit atomicity.** Write and policy audit entries are embedded in the
WAL/policy record — durable with the operation or not at all — and
materialized into `audit.log`, with startup reconciliation for crash
windows. Reads and denials are appended directly and group-fsynced before
bytes are sent (`--audit-sync=interval` trades a stated loss window for
throughput). Entries carry principal, policy version, kind, table IDs,
authorized row counts, and outcome — never SQL text, literals, parameters,
error messages, or hidden counts. The chain is unkeyed: tamper-evident given
an anchored head, not tamper-proof against a filesystem writer.

## MVCC and transactions

Row version chains by commit seq; catalog versions by DDL seq; a snapshot
resolves names, schemas, and which indexes exist against exactly one catalog.
Read committed takes a statement snapshot, repeatable read a transaction
snapshot at first statement, serializable adds coarse table-level RW
validation (correct, abort-prone, read sets recorded at scan open so phantoms
count). Writes buffer in the transaction and validate at commit under the
commit mutex: first-committer-wins at every level, unique constraints
rechecked against latest, and abort if policy version or catalog epoch moved
since first write — a long write transaction cannot land writes a revocation
overtook. DDL and policy statements are autocommit-only, because split-plane
atomicity inside a user transaction is exactly the fake this design refuses.

Index entries are insert-only candidate supersets across versions; heap fetch
rechecks visibility, policy, and the full predicate, so the index can only be
wrong about speed. Tables dirty in the current transaction seq-scan their
overlay. The planner costs sequential vs index scans from live counts and
ANALYZE distinct counts, and nested-loop vs hash joins; EXPLAIN shows shape
only, because estimates from global statistics leak hidden cardinality.

## Replicas, backup, PITR

File shipping: a replica polls the primary's directory read-only, policy
first, then data up to the policy boundary. Promotion is in place — sessions,
prepared plans, and snapshots survive — with a final policy sync or a policy
bundle, an optional minimum-policy-version fencing token, and deliberately
no data catchup (lag is real; the flagship test proves an authorized
post-pause row stays absent). Bundles and backups carry cluster UUID and hash
ancestry; version numbers are not identity.

Restore replays data to any seq under the bundle's whole policy, or an
explicit `--accept-backup-policy` on a fresh machine — the one trust
assumption that cannot be engineered away (a lone old backup cannot know a
revocation happened), named instead of hidden. A marker record bumps seq and
ID counters past everything the source ever allocated, so a table created
after PITR cannot reuse an ID a grant still names.

## Known costs, stated

- Audited reads: with `--audit-sync=always`, a point lookup costs an audit
  group-fsync (~1ms on the bench host); concurrency batches it. Interval mode
  shows the engine underneath. Both numbers are in REPORT.md.
- Group commit batches concurrent committers into one fsync; single-writer autocommit is still ~1/fsync.
- Heap in RAM and audit entries in memory are the scale limits. VACUUM
  prunes versions below the oldest active snapshot; offline WAL truncation
  rewrites the checkpoint suffix, with recovery that never trusts a bare
  offset (chain head at the checkpoint seq or it reads from zero).
- Group commit: records append and apply under the commit mutex but
  snapshots never pass `visibleSeq`, which advances only after the batched
  fsync. A `visible.seq` watermark written after each fsync bounds file
  shippers, so replicas and clones never see an un-fsynced commit.
- JSON payloads: readable, versioned, and slower than binary rows. The frame
  is binary; the payload can change behind its format version.
