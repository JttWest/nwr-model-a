package engine

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Shared test harness. The canonical fixture F (from the adversarial test
// design) is built by seedFixture: hidden rows sort first, hold the max
// amount, and include id 0 so 1/id divides by zero only on a hidden row.

func newTestDB(t *testing.T) (*DB, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	if err := Init(dir, "admin", "admin-pw", "postgres"); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir, Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, dir
}

func reopen(t *testing.T, db *DB, dir string) *DB {
	t.Helper()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir, Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func session(t *testing.T, db *DB, user string) *Session {
	t.Helper()
	id, _, _, ok := db.PrincipalByName(user)
	if !ok {
		t.Fatalf("no principal %q", user)
	}
	return db.NewSession(id, nil)
}

// exec runs SQL the way the wire does: parse whole string, execute in
// order, end the cycle (implicit txn commits here).
func exec(t *testing.T, s *Session, src string) *Result {
	t.Helper()
	res, err := execErr(s, src)
	if err != nil {
		t.Fatalf("exec %q: %v", src, err)
	}
	return res
}

func execErr(s *Session, src string) (*Result, error) {
	stmts, err := sql.ParseAll(src)
	if err != nil {
		return nil, err
	}
	var last *Result
	for _, stmt := range stmts {
		res, err := s.Exec(context.Background(), stmt, nil)
		if err != nil {
			return nil, err
		}
		last = res
	}
	if err := s.EndCycle(context.Background()); err != nil {
		return nil, err
	}
	return last, nil
}

func mustErr(t *testing.T, s *Session, src, code string) {
	t.Helper()
	_, err := execErr(s, src)
	if err == nil {
		t.Fatalf("exec %q succeeded, want %s", src, code)
	}
	if code != "" && !strings.HasPrefix(err.Error(), code) {
		t.Fatalf("exec %q err = %v, want SQLSTATE %s", src, err, code)
	}
}

// rows renders a result as comparable lines: "1|eng|alpha", NULL as <null>.
func rows(res *Result) []string {
	var out []string
	for _, row := range res.Rows {
		parts := make([]string, len(row))
		for i, v := range row {
			if v.IsNull() {
				parts[i] = "<null>"
			} else {
				parts[i] = v.Text()
			}
		}
		out = append(out, strings.Join(parts, "|"))
	}
	return out
}

func expectRows(t *testing.T, s *Session, src string, want ...string) *Result {
	t.Helper()
	res := exec(t, s, src)
	got := rows(res)
	if fmt.Sprint(got) != fmt.Sprint(want) && !(len(got) == 0 && len(want) == 0) {
		t.Fatalf("%q\n got %v\nwant %v", src, got, want)
	}
	return res
}

func scalar(t *testing.T, s *Session, src string) types.Value {
	t.Helper()
	res := exec(t, s, src)
	if len(res.Rows) != 1 || len(res.Rows[0]) != 1 {
		t.Fatalf("%q: %d rows", src, len(res.Rows))
	}
	return res.Rows[0][0]
}

// seedFixture builds fixture F and returns (admin, app, alice) sessions.
// app owns docs; alice sees exactly eng rows {1,2,4} of 5.
func seedFixture(t *testing.T, db *DB) (admin, app, alice *Session) {
	t.Helper()
	admin = session(t, db, "admin")
	exec(t, admin, `CREATE USER app WITH PASSWORD 'app-pw';
		CREATE USER alice WITH PASSWORD 'alice-pw';
		CREATE USER carol WITH PASSWORD 'carol-pw'`)
	app = session(t, db, "app")
	alice = session(t, db, "alice")
	exec(t, app, `CREATE TABLE docs (id bigint PRIMARY KEY, dept text NOT NULL,
		title text, amount bigint, secret text)`)
	exec(t, app, `CREATE INDEX docs_dept ON docs (dept)`)
	exec(t, app, `INSERT INTO docs VALUES
		(0, 'hr', 'CANARY_HR', 9999, 'payroll'),
		(1, 'eng', 'alpha', 10, 's1'),
		(2, 'eng', 'beta', 20, 's2'),
		(3, 'ops', 'CANARY_OPS', 40, 's3'),
		(4, 'eng', 'epsilon', 30, 's4')`)
	exec(t, app, `GRANT SELECT, INSERT, UPDATE, DELETE ON docs TO alice;
		ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
		CREATE POLICY eng_only ON docs TO alice USING (dept = 'eng') WITH CHECK (dept = 'eng');
		CREATE POLICY app_all ON docs TO app USING (true) WITH CHECK (true)`)
	return admin, app, alice
}
