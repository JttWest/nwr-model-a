package engine

import (
	"log/slog"
	"path/filepath"
	"testing"
	"time"
)

func TestRolesPublicAndCycles(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, `CREATE USER app; CREATE USER alice; CREATE USER bob;
		CREATE ROLE eng; CREATE ROLE staff;
		GRANT eng TO alice; GRANT staff TO eng`)
	app, alice, bob := session(t, db, "app"), session(t, db, "alice"), session(t, db, "bob")
	exec(t, app, `CREATE TABLE docs (id bigint PRIMARY KEY, dept text);
		INSERT INTO docs VALUES (1,'eng'),(2,'hr');
		ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
		CREATE POLICY app_all ON docs TO app USING (true) WITH CHECK (true)`)
	// Grant to a role alice holds transitively (alice -> eng -> staff).
	exec(t, app, "GRANT SELECT ON docs TO staff")
	exec(t, app, "CREATE POLICY eng_pol ON docs TO eng USING (dept = 'eng')")
	expectRows(t, alice, "SELECT id FROM docs", "1")
	mustErr(t, bob, "SELECT id FROM docs", "42501")
	// PUBLIC grant + policy.
	exec(t, app, "GRANT SELECT ON docs TO PUBLIC")
	exec(t, app, "CREATE POLICY pub ON docs FOR SELECT TO PUBLIC USING (id = 2)")
	expectRows(t, bob, "SELECT id FROM docs", "2")
	expectRows(t, alice, "SELECT id FROM docs ORDER BY id", "1", "2")
	// Revoking role membership bites on the open connection.
	exec(t, admin, "REVOKE eng FROM alice")
	expectRows(t, alice, "SELECT id FROM docs", "2")
	// Cycles refused.
	mustErr(t, admin, "GRANT staff TO staff", "0LP01")
	exec(t, admin, "CREATE ROLE a1; CREATE ROLE a2; GRANT a1 TO a2")
	mustErr(t, admin, "GRANT a2 TO a1", "0LP01")
	// Column revoke and DROP INDEX paths.
	exec(t, app, "CREATE INDEX docs_dept ON docs (dept)")
	exec(t, app, "GRANT SELECT (dept) ON docs TO bob")
	exec(t, app, "REVOKE SELECT (dept) ON docs FROM bob")
	exec(t, app, "DROP INDEX docs_dept")
	exec(t, app, "DROP INDEX IF EXISTS docs_dept")
	// current_user policy.
	exec(t, app, "CREATE TABLE mine (id bigint PRIMARY KEY, owner text)")
	exec(t, app, "INSERT INTO mine VALUES (1,'alice'),(2,'bob')")
	exec(t, app, `GRANT SELECT ON mine TO PUBLIC;
		ALTER TABLE mine ENABLE ROW LEVEL SECURITY;
		CREATE POLICY own ON mine USING (owner = current_user);
		CREATE POLICY app_mine ON mine TO app USING (true)`)
	expectRows(t, alice, "SELECT id FROM mine", "1")
	expectRows(t, bob, "SELECT id FROM mine", "2")
}

func TestLeftJoinAndInsertSelectPrivacy(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, app, `CREATE TABLE notes (id bigint PRIMARY KEY, doc_id bigint, note text);
		INSERT INTO notes VALUES (1,1,'n1'),(2,0,'CANARY_NOTE'),(3,4,'n4');
		GRANT SELECT ON notes TO alice;
		ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
		CREATE POLICY notes_eng ON notes TO alice USING (doc_id IN (1,2,4));
		CREATE POLICY notes_app ON notes TO app USING (true) WITH CHECK (true)`)
	expectRows(t, alice, `SELECT d.id, n.note FROM docs d LEFT JOIN notes n ON n.doc_id = d.id ORDER BY d.id`,
		"1|n1", "2|<null>", "4|n4")
	exec(t, app, "CREATE TABLE copy_t (id bigint PRIMARY KEY, title text)")
	exec(t, app, "GRANT SELECT, INSERT ON copy_t TO alice")
	exec(t, alice, "INSERT INTO copy_t SELECT id, title FROM docs")
	expectRows(t, alice, "SELECT id FROM copy_t ORDER BY id", "1", "2", "4")
	// HAVING on a hidden group is empty; projection div-zero on hidden row.
	expectRows(t, alice, "SELECT dept FROM docs GROUP BY dept HAVING dept = 'hr'")
	expectRows(t, alice, "SELECT 100 / id FROM docs ORDER BY id", "100", "50", "25")
}

// The production goroutines: replica poller and interval audit flusher,
// under concurrent reads (run with -race in make race).
func TestReplicaPollerAndIntervalAudit(t *testing.T) {
	primary, primaryDir := newTestDB(t)
	_, app, _ := seedFixture(t, primary)
	replicaDir := filepath.Join(t.TempDir(), "replica")
	if err := InitReplica(primaryDir, replicaDir, false); err != nil {
		t.Fatal(err)
	}
	replica, err := Open(replicaDir, Options{
		Logger: slog.New(slog.DiscardHandler), AuditSync: "interval",
		AuditInterval: 20 * time.Millisecond, ReplicaLease: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	replica.StartReplicaPoller()
	alice := session(t, replica, "alice")
	exec(t, app, "INSERT INTO docs VALUES (5,'eng','zeta',50,'s5')")
	exec(t, app, "REVOKE DELETE ON docs FROM alice")
	// Poller must deliver policy+data without any manual catchup.
	deadline := time.Now().Add(10 * time.Second)
	for {
		res, err := execErr(alice, "SELECT id FROM docs ORDER BY id")
		if err == nil && len(res.Rows) == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("poller never caught up: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if replica.Policy().Version != primary.Policy().Version {
		t.Fatal("poller delivered data without policy")
	}
	// Interval audit flushes on close; trail verifies.
	replica.Close()
	if _, err := VerifyDirectory(replicaDir); err != nil {
		t.Fatalf("interval audit verify: %v", err)
	}
}
