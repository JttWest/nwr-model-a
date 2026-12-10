package wire_test

import (
	"bufio"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgclient"
	"github.com/JttWest/nwr-model-a/internal/sql"
)

// Crash-during-commit: kill -9 a real server subprocess mid-stream and
// grade against the parent's acknowledged-commit ledger. The parent
// survives, so the ledger cannot lie; acked means CommandComplete for
// COMMIT was fully read. Invariant: present transactions are a prefix
// {1..n} with n in {acked, acked+1} (the in-flight commit may have fsynced
// before its ack was lost), each all-4-rows-or-none, meta agrees, and
// unauthorized rows stay hidden after restart.
//
// kill -9 is not power loss — the page cache survives — so this proves
// write-before-ack and recovery shape; torn-write shapes are covered
// deterministically in storage and recovery tests. Docs say so.

var privdbBinary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "privdb-crash-bin")
	if err != nil {
		panic(err)
	}
	privdbBinary = filepath.Join(dir, "privdb")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-o", privdbBinary, "./cmd/privdb")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		panic(fmt.Sprintf("build privdb: %v\n%s", err, out))
	}
	os.Exit(m.Run())
}

func startSubprocess(t *testing.T, dir string) (*exec.Cmd, string) {
	t.Helper()
	cmd := exec.Command(privdbBinary, "serve", "--data-dir", dir,
		"--addr", "127.0.0.1:0", "--auth", "trust")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	// Server logs discarded; failures surface as restart errors.
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		if addr, ok := strings.CutPrefix(scanner.Text(), "READY "); ok {
			return cmd, addr
		}
	}
	cmd.Process.Kill()
	t.Fatal("server never became ready")
	return nil, ""
}

func TestCrashDuringCommit(t *testing.T) {
	if testing.Short() {
		t.Skip("crash harness")
	}
	rng := rand.New(rand.NewPCG(42, 7))
	for iteration := range 10 {
		t.Run(fmt.Sprint(iteration), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "db")
			if err := engine.Init(dir, "admin", "admin-pw", "postgres"); err != nil {
				t.Fatal(err)
			}
			db, err := engine.Open(dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			seed(t, db) // docs + alice policy, checked after every crash
			admin := engineSession(t, db, "admin")
			execEngine(t, admin, `CREATE TABLE a (id bigint PRIMARY KEY, txn bigint);
				CREATE TABLE b (id bigint PRIMARY KEY, txn bigint);
				CREATE TABLE meta (id bigint PRIMARY KEY, last bigint);
				INSERT INTO meta VALUES (1, 0)`)
			db.Close()

			cmd, addr := startSubprocess(t, dir)
			client, err := pgclient.Dial(addr, "admin", "", "postgres")
			if err != nil {
				t.Fatal(err)
			}
			var acked atomic.Int64
			var writerErr atomic.Value // error
			done := make(chan struct{})
			go func() {
				defer close(done)
				for i := int64(1); ; i++ {
					src := fmt.Sprintf(`BEGIN;
						INSERT INTO a VALUES (%d,%d),(%d,%d);
						INSERT INTO b VALUES (%d,%d),(%d,%d);
						UPDATE meta SET last = %d;
						COMMIT`, i*10, i, i*10+1, i, i*10+2, i, i*10+3, i, i)
					if _, err := client.Simple(src); err != nil {
						writerErr.Store(err)
						return
					}
					acked.Store(i)
				}
			}()
			time.Sleep(time.Duration(30+rng.IntN(150)) * time.Millisecond)
			select {
			case <-done:
				// A server error ended the writer: killing an idle server
				// would prove nothing.
				t.Fatalf("writer stopped before kill: %v", writerErr.Load())
			default:
			}
			cmd.Process.Signal(syscall.SIGKILL)
			cmd.Wait()
			<-done
			client.Close()

			// Restart and grade.
			db, err = engine.Open(dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatalf("restart after kill -9: %v (dir %s)", err, dir)
			}
			defer db.Close()
			admin = engineSession(t, db, "admin")
			rowsA := countByTxn(t, admin, "a")
			rowsB := countByTxn(t, admin, "b")
			meta := scalarEngine(t, admin, "SELECT last FROM meta")
			n := meta
			if acked.Load() == 0 {
				t.Fatal("no transactions acked before kill; harness proved nothing")
			}
			if n != acked.Load() && n != acked.Load()+1 {
				t.Fatalf("present=%d acked=%d: acknowledged commit lost or phantom", n, acked.Load())
			}
			for txn := int64(1); txn <= n; txn++ {
				if rowsA[txn] != 2 || rowsB[txn] != 2 {
					t.Fatalf("txn %d partial: a=%d b=%d", txn, rowsA[txn], rowsB[txn])
				}
			}
			for _, rows := range []map[int64]int{rowsA, rowsB} {
				for txn := range rows {
					if txn > n {
						t.Fatalf("txn %d present beyond meta %d", txn, n)
					}
				}
			}
			if _, err := engine.VerifyDirectory(dir); err != nil {
				t.Fatalf("verify after crash: %v", err)
			}
			// Unauthorized rows stay hidden after restart, exact set.
			alice := engineSession(t, db, "alice")
			stmts, _ := sql.ParseAll("SELECT id FROM docs ORDER BY id")
			res, err := alice.Exec(t.Context(), stmts[0], nil)
			if err != nil {
				t.Fatal(err)
			}
			var ids []int64
			for _, row := range res.Rows {
				ids = append(ids, row[0].I)
			}
			if fmt.Sprint(ids) != "[1 2 4]" {
				t.Fatalf("alice sees %v after crash, want [1 2 4]", ids)
			}
			// Next commit and a second restart are clean.
			execEngine(t, admin, "INSERT INTO a VALUES (999999, 999999)")
			db.Close()
			db, err = engine.Open(dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatalf("second restart: %v", err)
			}
			defer db.Close()
			if got := scalarEngine(t, engineSession(t, db, "admin"),
				"SELECT count(*) FROM a WHERE id = 999999"); got != 1 {
				t.Fatal("post-crash commit lost on second restart")
			}
		})
	}
}

func countByTxn(t *testing.T, s *engine.Session, table string) map[int64]int {
	t.Helper()
	stmts, _ := sql.ParseAll("SELECT txn, count(*) FROM " + table + " GROUP BY txn")
	res, err := s.Exec(t.Context(), stmts[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	s.EndCycle(t.Context())
	out := map[int64]int{}
	for _, row := range res.Rows {
		out[row[0].I] = int(row[1].I)
	}
	return out
}

func scalarEngine(t *testing.T, s *engine.Session, src string) int64 {
	t.Helper()
	stmts, _ := sql.ParseAll(src)
	res, err := s.Exec(t.Context(), stmts[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	s.EndCycle(t.Context())
	return res.Rows[0][0].I
}
