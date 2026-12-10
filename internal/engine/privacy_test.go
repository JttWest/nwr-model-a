package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Filter placement: every shape must see only authorized rows, on both scan
// paths, with exact results (deny-all fails these too).
func TestPolicyFilterPlacement(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	// The index path is asserted, not assumed: dept equality must plan as
	// an index scan when seqscan is off.
	exec(t, alice, "SET enable_seqscan = off")
	plan := exec(t, alice, "EXPLAIN SELECT id FROM docs WHERE dept = 'eng'")
	if !strings.Contains(strings.Join(rows(plan), " "), "Index Scan") {
		t.Fatalf("dept equality did not plan as index scan: %v", rows(plan))
	}
	expectRows(t, alice, "SELECT id FROM docs WHERE dept = 'eng' ORDER BY id", "1", "2", "4")
	expectRows(t, alice, "SELECT id FROM docs WHERE dept = 'hr'")
	for _, gucs := range []string{
		"SET enable_seqscan = on; SET enable_indexscan = on",
		"SET enable_seqscan = off",
		"SET enable_seqscan = on; SET enable_indexscan = off",
	} {
		exec(t, alice, gucs)
		expectRows(t, alice, "SELECT count(*), sum(amount), avg(amount), min(amount), max(amount) FROM docs",
			"3|60|20|10|30")
		expectRows(t, alice, "SELECT dept, count(*) FROM docs GROUP BY dept", "eng|3")
		expectRows(t, alice, "SELECT DISTINCT dept FROM docs", "eng")
		expectRows(t, alice, "SELECT id FROM docs ORDER BY id LIMIT 2", "1", "2")
		expectRows(t, alice, "SELECT id FROM docs ORDER BY amount DESC LIMIT 2", "4", "2")
		expectRows(t, alice, "SELECT id FROM docs ORDER BY id LIMIT 2 OFFSET 2", "4")
		expectRows(t, alice, "SELECT id FROM docs WHERE id = 0 OR id = 1", "1")
		expectRows(t, alice, "SELECT id FROM docs WHERE NOT (dept = 'eng')")
		expectRows(t, alice, "SELECT id FROM docs WHERE id IN (0, 1, 3)", "1")
		expectRows(t, alice, "SELECT id FROM docs WHERE dept = 'hr'")
		expectRows(t, alice, "SELECT id FROM docs WHERE dept = 'nope'")
		// Error oracle: 1/id divides by zero only on hidden id 0. Policy
		// runs before the user predicate, so this succeeds.
		expectRows(t, alice, "SELECT count(*) FROM docs WHERE 1 / id >= 0", "3")
		expectRows(t, alice, "SELECT count(*) FROM docs a JOIN docs b ON a.id < b.id", "3")
	}
	// Hidden targets: UPDATE/DELETE count 0 and leave the row untouched.
	if res := exec(t, alice, "UPDATE docs SET title = 'x' WHERE id = 0"); res.Tag != "UPDATE 0" {
		t.Fatalf("hidden update tag %q", res.Tag)
	}
	if res := exec(t, alice, "DELETE FROM docs WHERE id = 0"); res.Tag != "DELETE 0" {
		t.Fatalf("hidden delete tag %q", res.Tag)
	}
	expectRows(t, app, "SELECT title FROM docs WHERE id = 0", "CANARY_HR")
	// EXPLAIN leaks no cardinality and no canaries.
	exec(t, app, "ANALYZE docs")
	res := exec(t, alice, "EXPLAIN SELECT * FROM docs WHERE dept = 'eng'")
	if len(res.Rows) == 0 {
		t.Fatal("EXPLAIN returned no plan")
	}
	for _, line := range rows(res) {
		if strings.Contains(line, "CANARY") || strings.Contains(line, "rows=") || strings.Contains(line, "cost") {
			t.Fatalf("EXPLAIN leaks: %q", line)
		}
	}
	// COPY TO is the export path: exact authorized rows only.
	res = exec(t, alice, "COPY docs (id, title) TO STDOUT")
	if len(res.Rows) != 3 {
		t.Fatalf("copy rows %d", len(res.Rows))
	}
	for _, row := range res.Rows {
		if strings.Contains(row[1].S, "CANARY") {
			t.Fatal("canary in COPY export")
		}
	}
	// Unique violation is an existence oracle (documented, PostgreSQL too)
	// but carries no key values.
	_, err := execErr(alice, "INSERT INTO docs VALUES (0, 'eng', 'x', 1, 'x')")
	if err == nil || strings.Contains(err.Error(), "CANARY") || strings.Contains(err.Error(), "9999") {
		t.Fatalf("unique error leaks: %v", err)
	}
}

func TestColumnGrantsStaticCheck(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, _ := seedFixture(t, db)
	carol := session(t, db, "carol")
	exec(t, app, "GRANT SELECT (id, dept, title) ON docs TO carol")
	// carol has no policy: RLS denies all rows, but column checks come first.
	expectRows(t, carol, "SELECT id, title FROM docs")
	for _, src := range []string{
		"SELECT amount FROM docs",
		"SELECT id FROM docs WHERE amount > 999999", // error, not empty: no oracle
		"SELECT id FROM docs ORDER BY amount",
		"SELECT sum(amount) FROM docs",
		"SELECT * FROM docs",
		`SELECT "amount" FROM docs`,
		"SELECT docs.amount FROM docs",
		"SELECT d.amount FROM docs d",
		"COPY docs TO STDOUT",
		"SELECT dept FROM docs GROUP BY dept, amount",
	} {
		mustErr(t, carol, src, "42501")
	}
	// Add a policy: authorized columns flow, denied stay denied.
	exec(t, app, "CREATE POLICY carol_eng ON docs FOR SELECT TO carol USING (dept = 'eng')")
	expectRows(t, carol, "SELECT id, title FROM docs ORDER BY id", "1|alpha", "2|beta", "4|epsilon")
	mustErr(t, carol, "SELECT secret FROM docs", "42501")
	// ADD COLUMN: table-grant holder sees it, column-grant holder does not.
	exec(t, app, "ALTER TABLE docs ADD COLUMN extra bigint DEFAULT 1")
	mustErr(t, carol, "SELECT extra FROM docs", "42501")
	alice := session(t, db, "alice")
	expectRows(t, alice, "SELECT DISTINCT extra FROM docs", "1")
	// Drop and re-add a granted column: the old grant names a dead ID.
	exec(t, app, "ALTER TABLE docs DROP COLUMN title")
	exec(t, app, "ALTER TABLE docs ADD COLUMN title text DEFAULT 'new'")
	mustErr(t, carol, "SELECT title FROM docs", "42501")
}

func TestEscalationDenied(t *testing.T) {
	db, _ := newTestDB(t)
	_, _, alice := seedFixture(t, db)
	for _, src := range []string{
		"GRANT SELECT ON docs TO alice",
		"ALTER TABLE docs DISABLE ROW LEVEL SECURITY",
		"DROP POLICY eng_only ON docs",
		"CREATE POLICY p2 ON docs USING (true)",
		"ALTER USER alice SUPERUSER",
		"CREATE USER mallory SUPERUSER",
		"CREATE INDEX evil ON docs (secret)",
		"DROP TABLE docs",
		"GRANT app TO alice",
	} {
		mustErr(t, alice, src, "42501")
	}
	expectRows(t, alice, "SELECT count(*) FROM docs", "3") // state unchanged
}

func TestRLSDenyAllThenPolicy(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE USER app; CREATE USER alice")
	app, alice := session(t, db, "app"), session(t, db, "alice")
	exec(t, app, "CREATE TABLE t (id bigint PRIMARY KEY); INSERT INTO t VALUES (1),(2)")
	exec(t, app, "GRANT SELECT ON t TO alice; ALTER TABLE t ENABLE ROW LEVEL SECURITY")
	expectRows(t, alice, "SELECT count(*) FROM t", "0") // no policy = deny all
	expectRows(t, app, "SELECT count(*) FROM t", "0")   // owner does not bypass
	expectRows(t, admin, "SELECT count(*) FROM t", "2") // superuser does, audited
	exec(t, app, "CREATE POLICY p ON t USING (id = 1)")
	expectRows(t, alice, "SELECT id FROM t", "1")
	// Superuser bypass is in the audit trail.
	found := false
	for _, e := range db.AuditEntries() {
		if e.Bypass && e.Kind == "select" {
			found = true
		}
	}
	if !found {
		t.Fatal("superuser bypass not audited")
	}
}

// The snapshot 2x2: old data under current policy, in both directions.
// A snapshot that captures policy fails the revoke half; a "fix" that
// refreshes data fails the row-5 half.
func TestSnapshotUnderCurrentPolicy(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, app, "CREATE POLICY ops_too ON docs TO alice USING (dept = 'ops') WITH CHECK (dept = 'ops')")
	exec(t, alice, "BEGIN ISOLATION LEVEL REPEATABLE READ")
	expectRows(t, alice, "SELECT id FROM docs ORDER BY id", "1", "2", "3", "4")
	// Concurrent: revoke ops, insert new eng row, update row 1.
	exec(t, app, "DROP POLICY ops_too ON docs")
	exec(t, app, "INSERT INTO docs VALUES (5, 'eng', 'zeta', 50, 's5')")
	exec(t, app, "UPDATE docs SET title = 'changed' WHERE id = 1")
	// Old data (no row 5, row 1 unchanged) intersect current policy (no ops).
	expectRows(t, alice, "SELECT id, title FROM docs ORDER BY id",
		"1|alpha", "2|beta", "4|epsilon")
	exec(t, alice, "COMMIT")
	expectRows(t, alice, "SELECT id FROM docs ORDER BY id", "1", "2", "4", "5")

	// Converse: grant expansion mid-txn reveals pre-existing rows, not
	// post-snapshot inserts in that segment.
	exec(t, alice, "BEGIN ISOLATION LEVEL REPEATABLE READ")
	expectRows(t, alice, "SELECT count(*) FROM docs", "4")
	exec(t, app, "CREATE POLICY ops_back ON docs TO alice USING (dept = 'ops')")
	exec(t, app, "INSERT INTO docs VALUES (6, 'ops', 'newops', 60, 's6')")
	expectRows(t, alice, "SELECT id FROM docs ORDER BY id", "1", "2", "3", "4", "5")
	exec(t, alice, "COMMIT")
}

// Prepared plans are policy-agnostic: parse before revoke, execute after,
// exact smaller set with a positive control. Same connection throughout.
func TestPreparedPlanRevocation(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, app, "CREATE POLICY ops_too ON docs TO alice USING (dept = 'ops')")
	stmt, err := sql.ParseOne("SELECT id FROM docs WHERE dept = $1 ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	prep, err := alice.Prepare("p1", stmt, nil)
	if err != nil {
		t.Fatal(err)
	}
	run := func(dept string) []string {
		res, err := alice.ExecPrepared(context.Background(), prep, []types.Value{types.Text(dept)})
		if err != nil {
			t.Fatal(err)
		}
		alice.EndCycle(context.Background())
		return rows(res)
	}
	if got := run("ops"); len(got) != 1 || got[0] != "3" {
		t.Fatalf("pre-revoke ops: %v", got)
	}
	exec(t, app, "DROP POLICY ops_too ON docs")
	exec(t, app, "INSERT INTO docs VALUES (5, 'eng', 'zeta', 50, 's5')")
	if got := run("ops"); len(got) != 0 {
		t.Fatalf("post-revoke ops leaked: %v", got)
	}
	if got := run("eng"); len(got) != 4 {
		t.Fatalf("post-revoke eng (deny-all or stale data): %v", got)
	}
	// Column revoke against a prepared plan: 42501 at Execute.
	exec(t, app, "REVOKE SELECT ON docs FROM alice")
	if _, err := alice.ExecPrepared(context.Background(), prep, []types.Value{types.Text("eng")}); err == nil ||
		!strings.HasPrefix(err.Error(), "42501") {
		t.Fatalf("prepared after grant revoke: %v", err)
	}
}

// Long write transactions cannot land writes a revocation overtook.
func TestWriteTxnPolicyPin(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, alice, "BEGIN")
	exec(t, alice, "INSERT INTO docs VALUES (9, 'eng', 'staged', 1, 'x')")
	exec(t, app, "CREATE POLICY unrelated ON docs FOR SELECT TO carol USING (false)")
	_, err := execErr(alice, "COMMIT")
	if err == nil || !strings.HasPrefix(err.Error(), "40001") {
		t.Fatalf("commit after policy change: %v", err)
	}
	expectRows(t, app, "SELECT count(*) FROM docs WHERE id = 9", "0")
}

// Dropped principal fails closed on an open connection; recreation is a
// stranger with no grants.
func TestDroppedPrincipal(t *testing.T) {
	db, _ := newTestDB(t)
	admin, _, alice := seedFixture(t, db)
	expectRows(t, alice, "SELECT count(*) FROM docs", "3")
	exec(t, admin, "DROP USER alice")
	mustErr(t, alice, "SELECT count(*) FROM docs", "28000")
	exec(t, admin, "CREATE USER alice")
	mustErr(t, alice, "SELECT count(*) FROM docs", "28000") // old session still dead
	fresh := session(t, db, "alice")
	mustErr(t, fresh, "SELECT count(*) FROM docs", "42501") // no grants inherited
}

// Drop and recreate a table: no grants, no policies, old plan errors.
func TestDropRecreateTable(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	stmt, _ := sql.ParseOne("SELECT id FROM docs")
	prep, err := alice.Prepare("p", stmt, nil)
	if err != nil {
		t.Fatal(err)
	}
	exec(t, app, "DROP TABLE docs")
	exec(t, app, "CREATE TABLE docs (id bigint PRIMARY KEY, dept text, title text, amount bigint, secret text)")
	exec(t, app, "INSERT INTO docs VALUES (1, 'eng', 'new', 1, 'x')")
	mustErr(t, alice, "SELECT id FROM docs", "42501")
	if _, err := alice.ExecPrepared(context.Background(), prep, nil); err == nil {
		t.Fatal("old prepared plan bound the recreated table")
	}
}

// Audit: no canaries, no literals, authorized counts, denials recorded,
// REVOKE carries the new version.
func TestAuditContents(t *testing.T) {
	db, dir := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, alice, "SELECT * FROM docs WHERE title = 'CANARY_LITERAL'")
	mustErr(t, alice, "INSERT INTO docs VALUES (9, 'hr', 'CANARY_DENIED', 1, 'x')", "42501")
	v0 := db.Policy().Version
	exec(t, app, "REVOKE DELETE ON docs FROM alice")
	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CANARY", "payroll", "alpha", "alice-pw"} {
		if strings.Contains(string(raw), canary) {
			t.Fatalf("audit log contains %q", canary)
		}
	}
	// Numeric canaries are checked on parsed fields: "9999" as a raw
	// substring flakes against hex hashes and timestamps (observed).
	for _, e := range db.AuditEntries() {
		if e.Rows == 9999 || e.Principal == "9999" {
			t.Fatalf("audit entry carries row value: %+v", e)
		}
	}
	var sawDenied, sawRevoke bool
	for _, e := range db.AuditEntries() {
		if e.Outcome == "denied" && e.Code == "42501" && e.Rows == 0 {
			sawDenied = true
		}
		if e.Kind == "policy" && e.PolicyVersion == v0+1 {
			sawRevoke = true
		}
		if e.Kind == "select" && e.Principal == "alice" && e.Rows > 3 {
			t.Fatalf("audit leaked hidden count: %+v", e)
		}
	}
	if !sawDenied || !sawRevoke {
		t.Fatalf("denied=%v revoke=%v", sawDenied, sawRevoke)
	}
}

// UPDATE that reads columns needs SELECT policy too (PostgreSQL gotcha).
func TestUpdateNeedsSelectPolicy(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE USER app; CREATE USER alice")
	app, alice := session(t, db, "app"), session(t, db, "alice")
	exec(t, app, "CREATE TABLE t (id bigint PRIMARY KEY, v bigint); INSERT INTO t VALUES (1,10),(2,20)")
	exec(t, app, `GRANT SELECT, UPDATE ON t TO alice;
		ALTER TABLE t ENABLE ROW LEVEL SECURITY;
		CREATE POLICY upd ON t FOR UPDATE TO alice USING (true) WITH CHECK (true);
		CREATE POLICY app_all ON t TO app USING (true) WITH CHECK (true)`)
	// No SELECT policy for alice: WHERE-reading update touches 0 rows,
	// bare update works.
	if res := exec(t, alice, "UPDATE t SET v = 99 WHERE id = 1"); res.Tag != "UPDATE 0" {
		t.Fatalf("where update without select policy: %q", res.Tag)
	}
	if res := exec(t, alice, "UPDATE t SET v = 99"); res.Tag != "UPDATE 2" {
		t.Fatalf("bare update: %q", res.Tag)
	}
}

// RETURNING a row SELECT policy hides aborts the statement.
func TestReturningHiddenRow(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE USER app; CREATE USER alice")
	app, alice := session(t, db, "app"), session(t, db, "alice")
	exec(t, app, "CREATE TABLE t (id bigint PRIMARY KEY, dept text)")
	exec(t, app, `GRANT SELECT, INSERT ON t TO alice;
		ALTER TABLE t ENABLE ROW LEVEL SECURITY;
		CREATE POLICY sel ON t FOR SELECT TO alice USING (dept = 'eng');
		CREATE POLICY ins ON t FOR INSERT TO alice WITH CHECK (true);
		CREATE POLICY app_all ON t TO app USING (true) WITH CHECK (true)`)
	exec(t, alice, "INSERT INTO t VALUES (1, 'hr')") // allowed, invisible
	mustErr(t, alice, "INSERT INTO t VALUES (2, 'hr') RETURNING id", "42501")
	expectRows(t, app, "SELECT count(*) FROM t", "1") // aborted statement staged nothing
}
