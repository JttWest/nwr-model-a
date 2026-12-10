# Compatibility and deviations

PostgreSQL 15 is the reference. `psql` and drivers were **not available** on
the development host: protocol evidence is hand-encoded golden bytes, the
RFC 7677 SCRAM vector, and an original client. Treat driver compatibility as
designed-for and wire-tested, not verified against libpq/pgx/psycopg/JDBC.

Unsupported constructs are `0A000` naming the construct — never silently
ignored. A parser that drops a clause it does not understand is a privacy
hole, not a compatibility feature.

## Implemented

Wire v3 (GSS/SSL negotiation, TLS, cancel, SCRAM-SHA-256, simple + extended,
portals, COPY text+binary, binary core codecs); types boolean/bigint/double
precision/text/timestamptz/interval (+varchar length, serial); SELECT with inner/left/cross joins,
subqueries, UNION, non-recursive CTEs, GROUP
BY/HAVING, DISTINCT, aggregates, CASE, ORDER BY/LIMIT/OFFSET; INSERT
(VALUES/SELECT/DEFAULT VALUES), UPDATE, DELETE, RETURNING; CREATE/DROP
TABLE/INDEX, ADD/DROP COLUMN, PK/UNIQUE/NOT NULL/DEFAULT/CHECK/single-column FK RESTRICT; row policies
(permissive), table+column grants, roles; BEGIN/COMMIT/ROLLBACK with
isolation levels and savepoints; PREPARE/EXECUTE/DEALLOCATE; EXPLAIN (shape only); SHOW/SET/
RESET incl. `SET TRANSACTION` and session characteristics; DISCARD;
VACUUM/ANALYZE/CHECKPOINT; sequences; virtual pg_catalog/information_schema subsets;
`version()`, `current_user`, `current_database()`, `pg_backend_pid()`,
`pg_is_in_recovery()`, `current_setting`/`set_config`, `pg_promote()`.

## Deliberate deviations

| Deviation | Why |
|---|---|
| Table owners never bypass RLS; FORCE is a no-op (with NOTICE) | Owner bypass is the known footgun and makes one-user policy tests vacuous. Owners can DISABLE RLS, so no lockout. Superuser bypasses, audited |
| Policy is current per statement at every isolation level | The contract: snapshots hold data, never permissions |
| DDL/policy autocommit-only; implicit batches split into segments | Split-plane atomicity inside a user txn would be faked. `CREATE; GRANT; INSERT` scripts work; `BEGIN; CREATE TABLE` is `25001` |
| First-committer-wins in read committed (`40001`) | No row locks/EvalPlanQual. ORMs that never retry RC conflicts will see errors PostgreSQL would not raise |
| Write txn aborts on any policy/catalog change | Rare, false positives cheap, "relevant change" is where bugs live |
| Suspended portal aborts if policy version changed | Rows materialized pre-revocation do not dribble out after the ack |
| `int`/`integer`/`smallint` are bigint (OID 20); `numeric` is double; literals like `1.5` are double | One integer width, no numeric type. `1.1+2.2` is visibly binary floating point |
| Non-finite doubles rejected | No total order, index key, or JSON form |
| EXPLAIN has no costs/estimates; no ANALYZE option | Global statistics leak hidden cardinality |
| Unique-violation errors carry no key detail | Existence oracle remains (as PostgreSQL); it does not get to say more |
| Any login may CREATE TABLE; single database, `public` only | Schema privileges and multi-database cut |
| Passwords ASCII printable only | Stdlib Go has no SASLprep; accepting decomposed Unicode would be a lockout bug |
| `server_version` reports 15.0, `version()` says "PostgreSQL 15.0 compatible (privdb …)" | Drivers parse the prefix and gate features; the parenthetical is the truth |
| Text order is bytewise (C collation), UTF8 only | Stated collation, not an approximation |
| DISTINCT + ORDER BY non-output expression allowed | Permissive where PostgreSQL is `42P10` |
| Complex GROUP BY keys skip the grouped-column check | Rather than false-reject matching expressions |
| VACUUM reclaims in memory; durable with checkpoint + offline WAL truncation | A wrong GC horizon is data loss |

## Not implemented (loud `0A000` / `42P01`)

FROM subqueries, recursive CTEs, INTERSECT/EXCEPT, window functions, DISTINCT ON;
RIGHT/FULL/NATURAL joins, JOIN USING; identity; dates, uuid, json/jsonb, bytea, arrays; composite/cascading foreign keys, exclusion
constraints; TRUNCATE (RLS does not apply to it in PostgreSQL); SELECT FOR
UPDATE; MERGE; cursors (portal limits instead); LISTEN/NOTIFY;
advisory locks (a fake-true lock corrupts migrations); restrictive policies,
grant options, SET ROLE; COPY csv/HEADER and server-side file paths;
CREATE TABLE AS, views, triggers, functions/procedures, extensions, schemas
beyond public; `pg_catalog` beyond the virtual set above and
`information_schema` (so `psql \d` and ORM reflection will fail); replication
protocol connections (replicas are file-shipping); cleartext/MD5/GSS auth and
SCRAM-PLUS channel binding; 2PC; large objects.

## Driver notes (designed-for, unverified)

Parameter inference covers column comparisons/assignments, IN/BETWEEN/LIKE,
LIMIT, casts, and function hints; unconstrained parameters are text.
Statement cache invalidation returns `0A000 cached plan must not change
result type` so drivers reprepare. `DISCARD ALL`, `RESET ALL`,
`DEALLOCATE ALL`, and portal row limits (JDBC fetchSize, inside a
transaction) are real. Django/JDBC nested atomic blocks (savepoints) work. Migrations that wrap DDL in a transaction will fail loudly.

Stored-but-inert GUCs (accepted, no effect, because there is nothing for
them to act on): `DateStyle`, `IntervalStyle`,
`lock_timeout` (no row locks), `idle_in_transaction_session_timeout`,
`extra_float_digits`, `check_function_bodies`. `client_min_messages` is
filters notices by severity. `search_path` unknown entries are accepted and ignored; resolution is
always public + virtual pg_catalog. `TimeZone` non-UTC is `0A000` (timestamps are UTC).
