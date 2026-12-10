package engine

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Concurrent writers + checkpoint + vacuum + truncation + readers under
// -race: the lock-order and group-commit stress the reviews asked for.
func TestConcurrentStress(t *testing.T) {
	db, dir := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v bigint)")
	var wg sync.WaitGroup
	for w := range 6 {
		wg.Go(func() {
			s := session(t, db, "admin")
			for i := range 40 {
				for {
					_, err := execErr(s, fmt.Sprintf("INSERT INTO t VALUES (%d, %d)", w*1000+i, i))
					if err == nil {
						break
					}
					if !strings.HasPrefix(err.Error(), "40001") {
						t.Errorf("writer: %v", err)
						return
					}
				}
			}
		})
	}
	for range 3 {
		wg.Go(func() {
			s := session(t, db, "admin")
			for range 30 {
				if _, err := execErr(s, "SELECT count(*) FROM t"); err != nil {
					t.Errorf("reader: %v", err)
					return
				}
			}
		})
	}
	wg.Go(func() {
		for range 4 {
			db.Checkpoint()
			db.Vacuum("")
		}
	})
	wg.Wait()
	if err := db.TruncateWAL(); err != nil {
		t.Fatal(err)
	}
	expectRows(t, admin, "SELECT count(*) FROM t", "240")
	db = reopen(t, db, dir)
	expectRows(t, session(t, db, "admin"), "SELECT count(*) FROM t", "240")
	if _, err := VerifyDirectory(dir); err != nil {
		t.Fatalf("verify after stress+truncate: %v", err)
	}
	inserts := 0
	for _, e := range db.AuditEntries() {
		if e.Kind == "insert" {
			inserts++
		}
	}
	if inserts != 240 {
		t.Fatalf("audit inserts %d, want 240 exactly once", inserts)
	}
}

// Live clones during commits must always open (checkpoint/WAL/audit cuts).
func TestLiveCloneDuringWrites(t *testing.T) {
	db, dir := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id serial PRIMARY KEY, v bigint)")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		s := session(t, db, "admin")
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			execErr(s, "INSERT INTO t (v) VALUES (1)")
			if i%20 == 0 {
				db.Checkpoint()
			}
		}
	})
	for i := range 8 {
		clone := filepath.Join(t.TempDir(), fmt.Sprint(i))
		if err := InitReplica(dir, clone, true); err != nil {
			t.Fatalf("clone %d: %v", i, err)
		}
		cdb, err := Open(clone, quietOpts())
		if err != nil {
			t.Fatalf("clone %d does not open: %v", i, err)
		}
		cdb.Close()
	}
	close(stop)
	wg.Wait()
}
