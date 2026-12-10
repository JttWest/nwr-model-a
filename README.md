# privdb

A privacy-native, PostgreSQL-compatible relational database built from
scratch in Go (standard library only). PostgreSQL is the behavioral
reference — wire protocol, SQL subset, SQLSTATEs — not the storage backend:
the heap, B-tree indexes, MVCC, WAL, planner, and policy engine here are all
original code.

The one idea everything serves: **data and permissions have separate
histories.** Data moves through snapshots, checkpoints, PITR, and replicas;
policy only ever moves forward. A statement reads data as of its snapshot
under the policy of *now*, so there is no code path — cached prepared plan,
historical snapshot, restored backup, promoted lagging replica — that can
resurrect an old permission, because old permissions are never stored
anywhere a read can reach.

## Quickstart

```sh
make build

export PRIVDB_PASSWORD='change-me'
./privdb init --data-dir /tmp/mydb --admin admin
./privdb serve --data-dir /tmp/mydb --addr 127.0.0.1:5432
```

Then, from any PostgreSQL client:

```sh
# psql (see "Compatibility, honestly" below)
PGPASSWORD='change-me' psql -h 127.0.0.1 -p 5432 -U admin -d postgres

# or the built-in client
./privdb sql --addr 127.0.0.1:5432 --user admin -c "SELECT version()"
```

```sql
CREATE USER app WITH PASSWORD 'app-pw';
CREATE USER alice WITH PASSWORD 'alice-pw';
-- as app:
CREATE TABLE docs (id bigint PRIMARY KEY, dept text, title text);
INSERT INTO docs VALUES (1,'eng','alpha'), (2,'hr','payroll');
GRANT SELECT, INSERT ON docs TO alice;
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
CREATE POLICY eng ON docs TO alice USING (dept = 'eng') WITH CHECK (dept = 'eng');
CREATE POLICY app_all ON docs TO app USING (true) WITH CHECK (true);
-- as alice: exactly the eng row, in every shape — count, join, COPY, prepared plan
SELECT * FROM docs;
```

## What is implemented

| Area | Scope |
|---|---|
| Wire | PG v3: GSS/SSL negotiation, TLS, SCRAM-SHA-256 (+ explicit loopback trust), simple + extended protocol, prepared statements, portals with row limits, COPY text+binary in/out, CancelRequest, statement timeout |
| SQL | SELECT (joins, subqueries, UNION, CTEs, GROUP BY/HAVING, aggregates), INSERT/UPDATE/DELETE with RETURNING and ON CONFLICT, CHECK/FK, serial/timestamptz, DDL, policies/grants/roles, EXPLAIN (shape only), PREPARE/EXECUTE, SHOW/SET, DISCARD |
| Engine | MVCC snapshot isolation (RC/RR/coarse-correct SERIALIZABLE), B-tree indexes, cost-based seq/index + hash/NL join choice, catalog versioning, online ADD COLUMN |
| Privacy | Versioned policy plane (grants, column grants, row policies, RLS flags, principals), executor-enforced at the scan choke point (FK/unique existence checks are the documented exceptions), revocation bound incl. replica lease, hash-chained audit without row values |
| Durability | CRC-framed WAL, group commit with visibility gate, checkpoint + offline truncation, VACUUM, PITR under current policy, backup + policy bundles, file-shipping read replicas with in-place promotion |
| Ops | `init/serve/sql/status/verify/audit/checkpoint/backup/bundle/restore/replica/bench` CLI |

## Compatibility, honestly

**`psql` was not available on the development host.** The wire protocol is
tested with hand-encoded golden bytes from the protocol spec, the RFC 7677
SCRAM test vector, and an original client — not against libpq, pgx, psycopg,
or JDBC. Expect basic `psql` SQL to work and `\d` (large `pg_catalog` joins)
to fail; `pg_type`/`pg_class`/`pg_attribute`/`information_schema` are virtualized in pgx-shaped subsets.
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) is the full deviation list:
no recursive CTEs or transactional DDL
(subqueries, UNION, CTEs, serial, timestamptz, CHECK/FK work) — each a loud `0A000`, never a silently dropped clause.

Other stated limits: the heap is in memory (WAL + checkpoint make it durable,
but the dataset must fit in RAM), WAL truncation is offline-CLI-only, and backups are unencrypted
physical clones including SCRAM verifiers. [docs/DESIGN.md](docs/DESIGN.md)
explains the architecture and the invariants; [REPORT.md](REPORT.md) is the
build log with benchmark numbers and review findings.

## Development

```sh
make test    # full suite incl. crash harness (kill -9) and flagship
make race    # race detector
make bench   # 200k-row benchmark; see REPORT.md for methodology
```

Tests are adversarial by design: exact authorized result sets (deny-all
fails), canary rows that sort first and divide by zero, byte-offset torn
WALs, an acknowledged-commit crash ledger, and the flagship — revoke,
promote a lagging replica in place, reuse a prepared plan on the same TCP
connection. [tasks/](tasks/) holds the five repeatable offline tasks.

Requires Go 1.25+. No third-party dependencies.
