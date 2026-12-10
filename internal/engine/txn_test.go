package engine

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestIsolationLevels(t *testing.T) {
	db, _ := newTestDB(t)
	a, b := session(t, db, "admin"), session(t, db, "admin")
	exec(t, a, "CREATE TABLE t (id bigint PRIMARY KEY, v bigint); INSERT INTO t VALUES (1,10)")
	// Read committed: statement 2 sees the other commit.
	exec(t, a, "BEGIN")
	expectRows(t, a, "SELECT v FROM t", "10")
	exec(t, b, "UPDATE t SET v = 20")
	expectRows(t, a, "SELECT v FROM t", "20")
	exec(t, a, "COMMIT")
	// Repeatable read: snapshot at first statement, not at BEGIN.
	exec(t, a, "BEGIN ISOLATION LEVEL REPEATABLE READ")
	exec(t, b, "UPDATE t SET v = 30")
	expectRows(t, a, "SELECT v FROM t", "30") // first statement sees it
	exec(t, b, "UPDATE t SET v = 40")
	expectRows(t, a, "SELECT v FROM t", "30")
	exec(t, a, "COMMIT")
	// Read-only txn and aborted txn discipline.
	exec(t, a, "BEGIN READ ONLY")
	mustErr(t, a, "INSERT INTO t VALUES (2, 2)", "25006")
	exec(t, a, "ROLLBACK")
	exec(t, a, "BEGIN")
	mustErr(t, a, "SELECT * FROM nosuch", "42P01")
	mustErr(t, a, "SELECT v FROM t", "25P02")
	if res := exec(t, a, "COMMIT"); res.Tag != "ROLLBACK" {
		t.Fatalf("commit of aborted: %q", res.Tag)
	}
	// DDL and policy in explicit txn are refused, not faked.
	exec(t, a, "BEGIN")
	mustErr(t, a, "CREATE TABLE x (id bigint)", "25001")
	exec(t, a, "ROLLBACK")
	exec(t, a, "BEGIN")
	mustErr(t, a, "GRANT SELECT ON t TO PUBLIC", "25001")
	exec(t, a, "ROLLBACK")
}

func TestWriteWriteConflicts(t *testing.T) {
	db, _ := newTestDB(t)
	a, b := session(t, db, "admin"), session(t, db, "admin")
	exec(t, a, "CREATE TABLE t (id bigint PRIMARY KEY, v bigint); INSERT INTO t VALUES (1,10),(2,20)")
	// First committer wins at every level; loser gets 40001 and loses
	// its other writes too.
	exec(t, a, "BEGIN")
	exec(t, b, "BEGIN")
	exec(t, a, "UPDATE t SET v = 11 WHERE id = 1")
	exec(t, b, "UPDATE t SET v = 12 WHERE id = 1")
	exec(t, b, "UPDATE t SET v = 22 WHERE id = 2")
	exec(t, a, "COMMIT")
	_, err := execErr(b, "COMMIT")
	if err == nil || !strings.HasPrefix(err.Error(), "40001") {
		t.Fatalf("WW loser: %v", err)
	}
	expectRows(t, a, "SELECT v FROM t ORDER BY id", "11", "20")
	// Unique race across transactions: different row IDs, same key.
	exec(t, a, "BEGIN")
	exec(t, b, "BEGIN")
	exec(t, a, "INSERT INTO t VALUES (5, 50)")
	exec(t, b, "INSERT INTO t VALUES (5, 51)")
	exec(t, a, "COMMIT")
	_, err = execErr(b, "COMMIT")
	if err == nil || !strings.HasPrefix(err.Error(), "23505") {
		t.Fatalf("unique race loser: %v", err)
	}
	// DELETE vs UPDATE.
	exec(t, a, "BEGIN")
	exec(t, b, "BEGIN")
	exec(t, a, "DELETE FROM t WHERE id = 2")
	exec(t, b, "UPDATE t SET v = 99 WHERE id = 2")
	exec(t, a, "COMMIT")
	if _, err := execErr(b, "COMMIT"); err == nil {
		t.Fatal("delete-vs-update both committed")
	}
	// Own writes are plan-independent (dirty tables seq-scan).
	exec(t, a, "BEGIN")
	exec(t, a, "INSERT INTO t VALUES (7, 70)")
	exec(t, a, "SET enable_seqscan = off")
	expectRows(t, a, "SELECT v FROM t WHERE id = 7", "70")
	exec(t, a, "UPDATE t SET v = 71 WHERE id = 7")
	expectRows(t, a, "SELECT v FROM t WHERE id = 7", "71")
	exec(t, a, "ROLLBACK")
}

// Write skew: present under RR (proving we did not accidentally serialize),
// aborted under SERIALIZABLE, with liveness controls.
func TestWriteSkew(t *testing.T) {
	setup := func(t *testing.T) (*DB, *Session, *Session) {
		db, _ := newTestDB(t)
		a, b := session(t, db, "admin"), session(t, db, "admin")
		exec(t, a, `CREATE TABLE doctors (name text PRIMARY KEY, on_call boolean);
			INSERT INTO doctors VALUES ('a', true), ('b', true);
			CREATE TABLE other (id bigint PRIMARY KEY); INSERT INTO other VALUES (1)`)
		return db, a, b
	}
	skew := func(t *testing.T, a, b *Session, level string) error {
		exec(t, a, "BEGIN ISOLATION LEVEL "+level)
		exec(t, b, "BEGIN ISOLATION LEVEL "+level)
		expectRows(t, a, "SELECT count(*) FROM doctors WHERE on_call", "2")
		expectRows(t, b, "SELECT count(*) FROM doctors WHERE on_call", "2")
		exec(t, a, "UPDATE doctors SET on_call = false WHERE name = 'a'")
		exec(t, b, "UPDATE doctors SET on_call = false WHERE name = 'b'")
		exec(t, a, "COMMIT")
		_, err := execErr(b, "COMMIT")
		return err
	}
	db, a, b := setup(t)
	if err := skew(t, a, b, "REPEATABLE READ"); err != nil {
		t.Fatalf("RR write skew should commit (anomaly present): %v", err)
	}
	expectRows(t, a, "SELECT count(*) FROM doctors WHERE on_call", "0")
	_ = db

	_, a, b = setup(t)
	err := skew(t, a, b, "SERIALIZABLE")
	if err == nil || !strings.HasPrefix(err.Error(), "40001") {
		t.Fatalf("serializable write skew: %v", err)
	}
	expectRows(t, a, "SELECT count(*) FROM doctors WHERE on_call", "1")
	// Liveness: disjoint tables both commit; read-only never aborts.
	exec(t, a, "BEGIN ISOLATION LEVEL SERIALIZABLE")
	exec(t, b, "BEGIN ISOLATION LEVEL SERIALIZABLE")
	exec(t, a, "SELECT count(*) FROM doctors")
	exec(t, b, "SELECT count(*) FROM other")
	exec(t, a, "UPDATE doctors SET on_call = true WHERE name = 'a'")
	exec(t, b, "UPDATE other SET id = 2")
	exec(t, a, "COMMIT")
	exec(t, b, "COMMIT") // must not abort: disjoint
	exec(t, a, "BEGIN ISOLATION LEVEL SERIALIZABLE")
	exec(t, a, "SELECT count(*) FROM doctors")
	exec(t, b, "UPDATE doctors SET on_call = false WHERE name = 'a'")
	exec(t, a, "COMMIT") // read-only: never aborts
}

func TestConcurrentUniqueAndIncrement(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v bigint); INSERT INTO t VALUES (1, 0)")
	// 16 goroutines, same PK: exactly one wins.
	var wg sync.WaitGroup
	results := make(chan error, 16)
	start := make(chan struct{})
	for range 16 {
		wg.Go(func() {
			s := session(t, db, "admin")
			<-start
			_, err := execErr(s, "INSERT INTO t VALUES (42, 1)")
			results <- err
		})
	}
	close(start)
	wg.Wait()
	close(results)
	wins := 0
	for err := range results {
		if err == nil {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("unique race wins = %d", wins)
	}
	// UPDATE x=x+1 with 40001 retry: exactly N increments, none lost.
	const workers, per = 8, 25
	for range workers {
		wg.Go(func() {
			s := session(t, db, "admin")
			for range per {
				for {
					_, err := execErr(s, "UPDATE t SET v = v + 1 WHERE id = 1")
					if err == nil {
						break
					}
					if !strings.HasPrefix(err.Error(), "40001") {
						t.Errorf("increment: %v", err)
						return
					}
				}
			}
		})
	}
	wg.Wait()
	expectRows(t, admin, "SELECT v FROM t WHERE id = 1", fmt.Sprint(workers*per))
}

// Policy change concurrent with readers: every result wholly old or wholly
// new, and any statement after the ack sees the new set.
func TestPolicyFlapAtomicity(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, _ := seedFixture(t, db)
	exec(t, app, "CREATE POLICY ops_too ON docs TO alice USING (dept = 'ops')")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	bad := make(chan string, 1)
	for range 4 {
		wg.Go(func() {
			s := session(t, db, "alice")
			for {
				select {
				case <-stop:
					return
				default:
				}
				res, err := execErr(s, "SELECT id FROM docs ORDER BY id")
				if err != nil {
					continue
				}
				got := strings.Join(rows(res), ",")
				if got != "1,2,3,4" && got != "1,2,4" {
					select {
					case bad <- got:
					default:
					}
					return
				}
			}
		})
	}
	for range 20 {
		exec(t, app, "DROP POLICY ops_too ON docs")
		exec(t, app, "CREATE POLICY ops_too ON docs TO alice USING (dept = 'ops')")
	}
	exec(t, app, "DROP POLICY ops_too ON docs")
	close(stop)
	wg.Wait()
	select {
	case got := <-bad:
		t.Fatalf("mixed policy result: %s", got)
	default:
	}
	alice := session(t, db, "alice")
	expectRows(t, alice, "SELECT id FROM docs ORDER BY id", "1", "2", "4")
}

// Index superset: old snapshot finds the old key, new snapshot must not.
func TestIndexVersionSuperset(t *testing.T) {
	db, _ := newTestDB(t)
	a, b := session(t, db, "admin"), session(t, db, "admin")
	exec(t, a, "CREATE TABLE t (id bigint PRIMARY KEY, k bigint, v text)")
	exec(t, a, "CREATE INDEX t_k ON t (k)")
	for i := range 200 {
		exec(t, a, fmt.Sprintf("INSERT INTO t VALUES (%d, %d, 'x')", i, i))
	}
	exec(t, a, "BEGIN ISOLATION LEVEL REPEATABLE READ")
	exec(t, a, "SET enable_seqscan = off")
	expectRows(t, a, "SELECT v FROM t WHERE k = 5", "x")
	exec(t, b, "UPDATE t SET k = 5000, v = 'moved' WHERE id = 5")
	expectRows(t, a, "SELECT v FROM t WHERE k = 5", "x") // old snapshot, old key
	exec(t, a, "COMMIT")
	exec(t, b, "SET enable_seqscan = off")
	expectRows(t, b, "SELECT v FROM t WHERE k = 5") // recheck rejects stale entry
	expectRows(t, b, "SELECT v FROM t WHERE k = 5000", "moved")
	exec(t, b, "DELETE FROM t WHERE id = 6")
	expectRows(t, b, "SELECT v FROM t WHERE k = 6")
}

func TestSavepoints(t *testing.T) {
	db, _ := newTestDB(t)
	a := session(t, db, "admin")
	exec(t, a, "CREATE TABLE t (id bigint PRIMARY KEY); INSERT INTO t VALUES (1)")
	mustErr(t, a, "SAVEPOINT s", "25P01")
	exec(t, a, "BEGIN")
	exec(t, a, "INSERT INTO t VALUES (2)")
	exec(t, a, "SAVEPOINT s1")
	exec(t, a, "INSERT INTO t VALUES (3)")
	exec(t, a, "SAVEPOINT s2")
	mustErr(t, a, "INSERT INTO t VALUES (1)", "23505") // aborts txn
	mustErr(t, a, "SELECT * FROM t", "25P02")
	exec(t, a, "ROLLBACK TO SAVEPOINT s2") // un-aborts
	expectRows(t, a, "SELECT id FROM t ORDER BY id", "1", "2", "3")
	exec(t, a, "ROLLBACK TO s1")
	expectRows(t, a, "SELECT id FROM t ORDER BY id", "1", "2")
	exec(t, a, "RELEASE s1")
	exec(t, a, "COMMIT")
	expectRows(t, a, "SELECT id FROM t ORDER BY id", "1", "2")
	exec(t, a, "BEGIN")
	mustErr(t, a, "ROLLBACK TO nosuch", "3B001")
	exec(t, a, "ROLLBACK")
}

// VACUUM horizon: an open RR snapshot keeps its versions; after it ends,
// they are reclaimed and indexes rebuilt correctly.
func TestVacuumHorizon(t *testing.T) {
	db, _ := newTestDB(t)
	a, b := session(t, db, "admin"), session(t, db, "admin")
	exec(t, a, "CREATE TABLE t (id bigint PRIMARY KEY, k bigint, v text)")
	exec(t, a, "CREATE INDEX t_k ON t (k)")
	exec(t, a, "INSERT INTO t VALUES (1, 5, 'old'), (2, 6, 'gone')")
	exec(t, a, "BEGIN ISOLATION LEVEL REPEATABLE READ")
	expectRows(t, a, "SELECT v FROM t WHERE id = 1", "old")
	for range 5 {
		exec(t, b, "UPDATE t SET k = k + 100, v = 'new' WHERE id = 1")
	}
	exec(t, b, "DELETE FROM t WHERE id = 2")
	if _, err := db.Vacuum(""); err != nil {
		t.Fatal(err)
	}
	expectRows(t, a, "SELECT v FROM t WHERE id = 1", "old") // snapshot preserved
	expectRows(t, a, "SELECT count(*) FROM t", "2")
	exec(t, a, "COMMIT")
	reclaimed, err := db.Vacuum("")
	if err != nil {
		t.Fatal(err)
	}
	if reclaimed == 0 {
		t.Fatal("vacuum reclaimed nothing after snapshot ended")
	}
	expectRows(t, b, "SELECT v FROM t WHERE k = 505", "new")
	expectRows(t, b, "SELECT count(*) FROM t", "1")
	db.mu.RLock()
	versions := 0
	for _, chain := range db.heaps[db.latestCatalog().Tables["t"].ID].rows {
		versions += len(chain)
	}
	db.mu.RUnlock()
	if versions != 1 {
		t.Fatalf("versions after vacuum = %d, want 1", versions)
	}
}

// Group commit: concurrent committers batch fsyncs, every acked commit is
// visible and durable, no reader sees a pending seq.
func TestGroupCommitConcurrent(t *testing.T) {
	db, dir := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v bigint)")
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			s := session(t, db, "admin")
			for i := range 50 {
				if _, err := execErr(s, fmt.Sprintf("INSERT INTO t VALUES (%d, %d)", w*1000+i, i)); err != nil {
					t.Errorf("concurrent commit: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
	expectRows(t, admin, "SELECT count(*) FROM t", "400")
	db = reopen(t, db, dir)
	expectRows(t, session(t, db, "admin"), "SELECT count(*) FROM t", "400")
}
