package engine

import (
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression tests for adversarial code-review findings. Each was
// probe-confirmed against the previous code.

func TestReviewCompositeUniqueAndSwap(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE c (a bigint, b bigint, v text, PRIMARY KEY (a, b))")
	exec(t, admin, "INSERT INTO c VALUES (1,1,'first'),(2,2,'second')")
	mustErr(t, admin, "UPDATE c SET a = 1, b = 1 WHERE a = 2", "23505")
	mustErr(t, admin, "UPDATE c SET a = 2, b = 2 WHERE a = 1", "23505")
	exec(t, admin, "CREATE TABLE u (id bigint PRIMARY KEY, x bigint UNIQUE)")
	exec(t, admin, "INSERT INTO u VALUES (1,10),(2,20)")
	mustErr(t, admin, "UPDATE u SET x = CASE id WHEN 1 THEN 20 ELSE 10 END", "23505")
	// Dropping a redundant unique index must not kill the constraint.
	exec(t, admin, "CREATE UNIQUE INDEX u2 ON u (x)")
	exec(t, admin, "DROP INDEX u2")
	mustErr(t, admin, "INSERT INTO u VALUES (3, 10)", "23505")
	mustErr(t, admin, "DROP INDEX u_x_key", "2BP01")
}

func TestReviewPromotionIDReuse(t *testing.T) {
	primary, primaryDir := newTestDB(t)
	_, app, _ := seedFixture(t, primary)
	replicaDir := filepath.Join(t.TempDir(), "replica")
	if err := InitReplica(primaryDir, replicaDir, true); err != nil {
		t.Fatal(err)
	}
	// Primary creates a table the replica never sees, grants alice on it.
	exec(t, app, "CREATE TABLE secret_src (id bigint PRIMARY KEY, v text)")
	exec(t, app, "GRANT ALL ON secret_src TO alice")
	replica, err := Open(replicaDir, Options{Logger: slog.New(slog.DiscardHandler), ReplicaLease: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	if err := replica.Promote(PromoteOptions{ActorName: "test"}); err != nil {
		t.Fatal(err)
	}
	rapp, ralice := session(t, replica, "app"), session(t, replica, "alice")
	exec(t, rapp, "CREATE TABLE payroll (id bigint PRIMARY KEY, v text)")
	exec(t, rapp, "INSERT INTO payroll VALUES (1, 'CANARY')")
	mustErr(t, ralice, "SELECT * FROM payroll", "42501")
}

func TestReviewBundleRestoreIDReuse(t *testing.T) {
	db, dir := newTestDB(t)
	_, app, _ := seedFixture(t, db)
	backupDir := filepath.Join(t.TempDir(), "backup")
	if _, err := Backup(dir, backupDir); err != nil {
		t.Fatal(err)
	}
	exec(t, app, "CREATE TABLE secret_src (id bigint PRIMARY KEY, v text)")
	exec(t, app, "GRANT ALL ON secret_src TO alice")
	db.Close()
	bundleDir := filepath.Join(t.TempDir(), "bundle")
	if err := ExportPolicyBundle(dir, bundleDir); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := Restore(backupDir, restored, RestoreOptions{BundleDir: bundleDir}); err != nil {
		t.Fatal(err)
	}
	rdb, err := Open(restored, quietOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer rdb.Close()
	rapp, ralice := session(t, rdb, "app"), session(t, rdb, "alice")
	exec(t, rapp, "CREATE TABLE payroll (id bigint PRIMARY KEY, v text)")
	exec(t, rapp, "INSERT INTO payroll VALUES (1, 'CANARY')")
	mustErr(t, ralice, "SELECT * FROM payroll", "42501")
}

func TestReviewAdminFuncsAndDeadlockShapes(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY); INSERT INTO t VALUES (1)")
	// These deadlocked or wedged the server before the binder restriction.
	mustErr(t, admin, "SELECT pg_promote() FROM t", "42501")
	mustErr(t, admin, "SELECT 1 FROM t WHERE pg_promote()", "42501")
	mustErr(t, admin, "INSERT INTO t VALUES (2) RETURNING pg_promote()", "42501")
	mustErr(t, admin, "CREATE TABLE d (x boolean DEFAULT pg_promote())", "42501")
	expectRows(t, admin, "SELECT privdb_data_seq() FROM t", "2")
	expectRows(t, admin, "SELECT pg_promote()", "f") // primary: false
	// Panic shapes.
	mustErr(t, admin, "SELECT * FROM t LIMIT id", "42703")
	expectRows(t, admin, "SELECT right('abc', -9223372036854775808)", "")
	if _, err := execErr(admin, "SELECT "+strings.Repeat("(", 5000)+"1"+strings.Repeat(")", 5000)); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

func TestReviewSemantics(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, s text, x bigint); INSERT INTO t VALUES (1,'a',1),(2,'b',21),(3,'c',41)")
	expectRows(t, admin, "SELECT 1 HAVING false")
	mustErr(t, admin, "SELECT 1 ORDER BY nosuch", "42703")
	expectRows(t, admin, "SELECT count(*)", "1")
	expectRows(t, admin, "SELECT CASE WHEN false THEN 1 ELSE 1.5 END", "1.5")
	expectRows(t, admin, "SELECT E'\\x41\\101'", "AA")
	expectRows(t, admin, "SELECT 'abcdef'::varchar(3)", "abc")
	expectRows(t, admin, "SELECT true::text", "true")
	mustErr(t, admin, "SELECT (9.223372036854776e18)::bigint", "22003")
	mustErr(t, admin, "SELECT * FROM t WHERE s = 1", "42883")
	mustErr(t, admin, "SELECT * FROM t WHERE id", "42804")
	mustErr(t, admin, "INSERT INTO t (id, s) VALUES (9, 1)", "42804")
	// GROUP BY input column beats alias: x%20 AS x grouped by x = 3 groups.
	res := exec(t, admin, "SELECT x % 20 AS x, count(*) FROM t GROUP BY x")
	if len(res.Rows) != 3 {
		t.Fatalf("group by alias groups %d", len(res.Rows))
	}
	// ON may not reference future tables.
	exec(t, admin, "CREATE TABLE u (id bigint PRIMARY KEY)")
	mustErr(t, admin, "SELECT * FROM t JOIN u ON w.id = t.id JOIN u w ON w.id = t.id", "42P01")
	// WITH CHECK-only policy: USING defaults true, not deny-all.
	exec(t, admin, "CREATE USER app; CREATE USER alice")
	app, alice := session(t, db, "app"), session(t, db, "alice")
	exec(t, app, "CREATE TABLE d (id bigint PRIMARY KEY); INSERT INTO d VALUES (1),(2)")
	exec(t, app, `GRANT SELECT, INSERT ON d TO alice;
		ALTER TABLE d ENABLE ROW LEVEL SECURITY;
		CREATE POLICY p ON d TO alice WITH CHECK (true);
		CREATE POLICY pa ON d TO app USING (true) WITH CHECK (true)`)
	expectRows(t, alice, "SELECT count(*) FROM d", "2")
	// ANALYZE needs ownership.
	mustErr(t, alice, "ANALYZE d", "42501")
}

func TestReviewReplicaWriteBypass(t *testing.T) {
	primary, primaryDir := newTestDB(t)
	seedFixture(t, primary)
	replicaDir := filepath.Join(t.TempDir(), "replica")
	if err := InitReplica(primaryDir, replicaDir, true); err != nil {
		t.Fatal(err)
	}
	replica, err := Open(replicaDir, Options{Logger: slog.New(slog.DiscardHandler), ReplicaLease: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	alice := session(t, replica, "alice")
	exec(t, alice, "BEGIN")
	exec(t, alice, "SET transaction_read_only = off")
	mustErr(t, alice, "INSERT INTO docs VALUES (9,'eng','x',1,'x')", "25006")
	exec(t, alice, "ROLLBACK")
}

// Round 2: composite UNIQUE at commit time (candidate's new values in the
// overlay must not mask the victim), and catchup after promotion refuses.
func TestReviewCompositeUniqueAtCommit(t *testing.T) {
	db, _ := newTestDB(t)
	a, b := session(t, db, "admin"), session(t, db, "admin")
	exec(t, a, "CREATE TABLE c (x bigint, y bigint, v text, PRIMARY KEY (x, y))")
	exec(t, a, "INSERT INTO c VALUES (1,1,'a'),(2,2,'b')")
	exec(t, a, "BEGIN")
	exec(t, a, "UPDATE c SET x = 9, y = 9 WHERE x = 1")
	exec(t, b, "INSERT INTO c VALUES (9,9,'victim')")
	if _, err := execErr(a, "COMMIT"); err == nil {
		t.Fatal("duplicate composite PK committed")
	}
	expectRows(t, b, "SELECT v FROM c WHERE x = 9", "victim")
	// Two unique indexes: dropping the owner keeps the constraint.
	exec(t, b, "CREATE TABLE u (id bigint PRIMARY KEY, x bigint)")
	exec(t, b, "CREATE UNIQUE INDEX ua ON u (x)")
	exec(t, b, "CREATE UNIQUE INDEX ub ON u (x)")
	exec(t, b, "INSERT INTO u VALUES (1, 10)")
	exec(t, b, "DROP INDEX ua")
	mustErr(t, b, "INSERT INTO u VALUES (2, 10)", "23505")
}

func TestReviewCatchupAfterPromotionRefuses(t *testing.T) {
	primary, primaryDir := newTestDB(t)
	seedFixture(t, primary)
	replicaDir := filepath.Join(t.TempDir(), "replica")
	if err := InitReplica(primaryDir, replicaDir, true); err != nil {
		t.Fatal(err)
	}
	replica, err := Open(replicaDir, Options{Logger: slog.New(slog.DiscardHandler), ReplicaLease: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	if err := replica.Promote(PromoteOptions{ActorName: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := replica.ReplicaCatchup("policy"); err == nil {
		t.Fatal("policy catchup applied to a promoted primary")
	}
	if _, err := replica.ReplicaCatchup("data"); err == nil {
		t.Fatal("data catchup applied to a promoted primary")
	}
	if err := replica.Promote(PromoteOptions{ActorName: "test"}); err == nil {
		t.Fatal("double promotion succeeded")
	}
}

func TestReviewFinalRound(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE USER app; CREATE USER eve")
	app, eve := session(t, db, "app"), session(t, db, "eve")
	exec(t, app, "CREATE TABLE secret (id bigint PRIMARY KEY); INSERT INTO secret VALUES (424242)")
	// FK existence oracle closed: no grants, no FK.
	mustErr(t, eve, "CREATE TABLE probe_fk (x bigint REFERENCES secret(id))", "42501")
	// COPY CHECK, ALTER SEQUENCE, WITH UNION, savepoint GUCs.
	exec(t, admin, "CREATE TABLE ck (x bigint CHECK (x > 0) CHECK (x < 10))")
	mustErr(t, admin, "INSERT INTO ck VALUES (-5)", "23514")
	mustErr(t, admin, "INSERT INTO ck VALUES (50)", "23514")
	exec(t, admin, "CREATE SEQUENCE s1")
	if _, err := execErr(admin, "ALTER SEQUENCE s1 RESTART"); err == nil {
		t.Fatal("ALTER SEQUENCE accepted")
	}
	expectRows(t, admin, "SELECT nextval('s1')", "1")
	expectRows(t, admin, "WITH x AS (SELECT 1 AS a) SELECT * FROM x UNION SELECT 2 ORDER BY 1", "1", "2")
	exec(t, admin, "BEGIN")
	exec(t, admin, "SAVEPOINT s")
	exec(t, admin, "SET statement_timeout = 12345")
	exec(t, admin, "ROLLBACK TO s")
	expectRows(t, admin, "SHOW statement_timeout", "0")
	exec(t, admin, "COMMIT")
	// Self-referential delete-all works.
	exec(t, admin, "CREATE TABLE node (id bigint PRIMARY KEY, parent bigint REFERENCES node(id))")
	exec(t, admin, "INSERT INTO node VALUES (1,NULL),(2,1)")
	exec(t, admin, "DELETE FROM node")
	expectRows(t, admin, "SELECT count(*) FROM node", "0")
	// Table-less subquery audit.
	before := len(db.AuditEntries())
	expectRows(t, admin, "SELECT (SELECT count(*) FROM secret)", "1")
	if len(db.AuditEntries()) == before {
		t.Fatal("subquery disclosure unaudited")
	}
}

func TestReviewFinalFixes(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE sc2 (v text); INSERT INTO sc2 VALUES ('a'), ('b')")
	exec(t, admin, "ALTER TABLE sc2 ADD COLUMN s serial")
	expectRows(t, admin, "SELECT s FROM sc2 ORDER BY s", "1", "2")
	mustErr(t, admin, "DROP SEQUENCE sc2_s_seq", "2BP01")
	exec(t, admin, "CREATE TABLE iv (dur interval UNIQUE)")
	exec(t, admin, "INSERT INTO iv VALUES (interval '1 day')")
	mustErr(t, admin, "INSERT INTO iv VALUES (interval '1 day')", "23505")
	expectRows(t, admin, "SELECT count(*) FROM iv WHERE dur = interval '1 day'", "1")
	// Stored secrets never echo in errors.
	exec(t, admin, "CREATE TABLE vault (id bigint PRIMARY KEY, flag boolean, secret text)")
	exec(t, admin, "INSERT INTO vault VALUES (1, true, 'TOPSECRET_CANARY')")
	_, err := execErr(admin, "SELECT date_trunc('day', secret) FROM vault")
	if err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("stored secret echoed: %v", err)
	}
}
