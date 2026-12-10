package wire_test

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgclient"
	"github.com/JttWest/nwr-model-a/internal/sql"
)

// The doc's flagship, literal: revoke access, promote a lagging replica,
// then reuse a prepared plan — same TCP connection, no re-Parse — and grade
// the exact authorized result plus audit records against the enforced
// policy version. Deny-all, stale-policy, stale-data, and audit-copied-from-
// plan each fail a different assertion.
func TestFlagshipRevocationPromotionPreparedPlan(t *testing.T) {
	primary, primaryDir := newDB(t)
	_, app := seed(t, primary)
	execEngine(t, app, "CREATE POLICY ops_too ON docs TO alice USING (dept = 'ops') WITH CHECK (dept = 'ops')")
	v0 := primary.Policy().Version

	replicaDir := filepath.Join(t.TempDir(), "replica")
	if err := engine.InitReplica(primaryDir, replicaDir, true); err != nil {
		t.Fatal(err)
	}
	replica, err := engine.Open(replicaDir, engine.Options{
		Logger: slog.New(slog.DiscardHandler), ReplicaLease: time.Hour, // manual test, lease tested separately
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { replica.Close() })
	addr := startServer(t, replica, "scram")

	alice := dial(t, addr, "alice", "alice-pw")
	var raw []byte
	alice.Raw = &raw
	query(t, alice, "SET enable_seqscan = off") // force the index path
	if err := alice.Prepare("p1", "SELECT id, title FROM docs WHERE dept = $1 ORDER BY id", nil); err != nil {
		t.Fatal(err)
	}
	if err := alice.Prepare("p2", "SELECT id FROM docs ORDER BY id", nil); err != nil {
		t.Fatal(err)
	}
	runP1 := func(dept string) *pgclient.Result {
		alice.Bind("", "p1", []*string{pgclient.Str(dept)})
		res, err := alice.Execute("", 0)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	runP2 := func() *pgclient.Result {
		alice.Bind("", "p2", nil)
		res, err := alice.Execute("", 0)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	// Plan cached and working pre-revoke, on the read-only replica.
	expectText(t, runP1("ops"), "3|CANARY_OPS")
	expectText(t, runP2(), "1", "2", "3", "4")
	if _, err := alice.Query("INSERT INTO docs VALUES (9,'eng','x',1,'x')"); err == nil {
		t.Fatal("replica accepted a write")
	}

	// Primary moves on: new rows, then the revocation. Ship neither yet.
	execEngine(t, app, "INSERT INTO docs VALUES (5,'eng','zeta',50,'s5'),(6,'ops','CANARY_NEWOPS',60,'s6')")
	execEngine(t, app, "DROP POLICY ops_too ON docs")
	v1 := primary.Policy().Version
	if v1 != v0+1 {
		t.Fatalf("policy versions %d -> %d", v0, v1)
	}

	// Promotion without proof of the revocation refuses, and once the
	// replica knows it is stale it refuses reads too.
	err = replica.Promote(engine.PromoteOptions{SkipSourceSync: true, MinPolicyVersion: v1, ActorName: "test"})
	if err == nil {
		t.Fatal("promotion below min policy version succeeded")
	}
	if _, err := alice.Query("SELECT id FROM docs"); err == nil {
		t.Fatal("known-stale replica still serving reads")
	} else if pe, ok := err.(*pgclient.Error); !ok || pe.Code != "55000" {
		t.Fatalf("stale read shape: %v", err)
	}

	// Catch data up (the insert validated under v0), then promote in place
	// via SQL: final policy sync brings v1, sessions and plans survive.
	admin := dial(t, addr, "admin", "admin-pw")
	if _, err := admin.Query("SELECT privdb_replica_catchup('data')"); err != nil {
		t.Fatal(err)
	}
	res := query(t, admin, "SELECT pg_promote()")
	expectText(t, res, "t")
	if replica.Policy().Version != v1 {
		t.Fatalf("replica policy v%d, want %d", replica.Policy().Version, v1)
	}

	// Same connection, no re-Parse. Exact authorized results:
	raw = nil
	expectText(t, runP1("ops"))                                             // stale policy would leak 3 and 6
	expectText(t, runP1("eng"), "1|alpha", "2|beta", "4|epsilon", "5|zeta") // deny-all / stale data fail here
	expectText(t, runP2(), "1", "2", "4", "5")
	if strings.Contains(string(raw), "CANARY") {
		t.Fatal("canary in raw wire bytes after promotion")
	}
	// Writable now, under current policy.
	query(t, alice, "INSERT INTO docs VALUES (7,'eng','after',1,'s7')")
	if _, err := alice.Query("INSERT INTO docs VALUES (8,'ops','no',1,'s8')"); err == nil {
		t.Fatal("WITH CHECK not enforced after promotion")
	}

	// Audit: pre-revoke executes at v0, post-promotion at v1 with authorized
	// counts, no literals in the file.
	var pre, post bool
	for _, e := range replica.AuditEntries() {
		if e.Principal == "alice" && e.Kind == "select" && e.PolicyVersion == v0 {
			pre = true
		}
		if e.Principal == "alice" && e.Kind == "select" && e.PolicyVersion == v1 && e.Rows == 4 {
			post = true
		}
	}
	if !pre || !post {
		t.Fatalf("audit policy versions: pre=%v post=%v", pre, post)
	}
	auditRaw, _ := os.ReadFile(filepath.Join(replicaDir, "audit.log"))
	for _, canary := range []string{"CANARY", "zeta", "payroll"} {
		if strings.Contains(string(auditRaw), canary) {
			t.Fatalf("audit log contains %q", canary)
		}
	}
	if _, err := engine.VerifyDirectory(replicaDir); err != nil {
		t.Fatalf("promoted replica does not verify: %v", err)
	}
}

// Lag proof variant: promotion with policy only, no data catchup — the
// authorized post-pause row is absent (documented RPO), revoked rows are
// hidden anyway.
func TestPromotionDataLagIsReal(t *testing.T) {
	primary, primaryDir := newDB(t)
	_, app := seed(t, primary)
	replicaDir := filepath.Join(t.TempDir(), "replica")
	if err := engine.InitReplica(primaryDir, replicaDir, true); err != nil {
		t.Fatal(err)
	}
	replica, err := engine.Open(replicaDir, engine.Options{
		Logger: slog.New(slog.DiscardHandler), ReplicaLease: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { replica.Close() })
	execEngine(t, app, "INSERT INTO docs VALUES (5,'eng','zeta',50,'s5')")
	execEngine(t, app, "REVOKE DELETE ON docs FROM alice")
	if err := replica.Promote(engine.PromoteOptions{ActorName: "test"}); err != nil {
		t.Fatal(err)
	}
	alice := engineSession(t, replica, "alice")
	stmts, _ := sql.ParseAll("SELECT id FROM docs ORDER BY id")
	res, err := alice.Exec(t.Context(), stmts[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 3 {
		t.Fatalf("lagging promotion invented data: %v", res.Rows)
	}
}

// Replica lease: reads fail closed when policy sync is too old, and a
// successful sync restores them. Fake clock, no sleeps.
func TestReplicaLease(t *testing.T) {
	primary, primaryDir := newDB(t)
	seed(t, primary)
	replicaDir := filepath.Join(t.TempDir(), "replica")
	if err := engine.InitReplica(primaryDir, replicaDir, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	replica, err := engine.Open(replicaDir, engine.Options{
		Logger: slog.New(slog.DiscardHandler), ReplicaLease: 5 * time.Second,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { replica.Close() })
	alice := engineSession(t, replica, "alice")
	selectDocs := func() error {
		stmts, _ := sql.ParseAll("SELECT id FROM docs")
		_, err := alice.Exec(t.Context(), stmts[0], nil)
		alice.EndCycle(t.Context())
		return err
	}
	if err := selectDocs(); err != nil {
		t.Fatalf("fresh replica read: %v", err)
	}
	now = now.Add(time.Minute) // lease expires with no sync
	if err := selectDocs(); err == nil || !strings.Contains(err.Error(), "lease") {
		t.Fatalf("expired lease read: %v", err)
	}
	if _, err := replica.ReplicaCatchup("policy"); err != nil {
		t.Fatal(err)
	}
	if err := selectDocs(); err != nil {
		t.Fatalf("read after policy sync: %v", err)
	}
	_ = primary
}
