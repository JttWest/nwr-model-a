package sql

import (
	"strings"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

func mustParse(t *testing.T, src string) []Statement {
	t.Helper()
	stmts, err := ParseAll(src)
	if err != nil {
		t.Fatalf("ParseAll(%q): %v", src, err)
	}
	return stmts
}

func TestParseSubset(t *testing.T) {
	for _, src := range []string{
		"CREATE TABLE docs (id bigint PRIMARY KEY, dept text NOT NULL, amount bigint DEFAULT 0, title varchar(80), ok boolean, score double precision)",
		"create table if not exists t (a int, b text, primary key (a, b), unique (b))",
		"CREATE TABLE t (text text, value int, status text, role text, level int)",
		"INSERT INTO docs (id, dept) VALUES (1, 'eng'), (2, 'ops') RETURNING id",
		"INSERT INTO t DEFAULT VALUES",
		"INSERT INTO t SELECT * FROM s WHERE x > 1",
		"SELECT id, count(*) FROM docs WHERE dept = 'eng' AND amount BETWEEN 1 AND 9 GROUP BY id HAVING count(*) > 1 ORDER BY id DESC NULLS LAST LIMIT $1 OFFSET 2",
		"SELECT DISTINCT a.* FROM a LEFT JOIN b ON a.id = b.id, c WHERE NOT (a.x IS NULL)",
		"SELECT CASE WHEN x = 1 THEN 'a' ELSE 'b' END, coalesce(y, 0), 'x' || z::text FROM t",
		"UPDATE t AS u SET a = a + 1, b = DEFAULT WHERE id = $1 RETURNING *",
		"DELETE FROM t WHERE id IN (1, 2, 3)",
		"CREATE UNIQUE INDEX i ON t USING btree (a)",
		"ALTER TABLE t ADD COLUMN c bigint DEFAULT 7",
		"ALTER TABLE t ENABLE ROW LEVEL SECURITY",
		"CREATE POLICY p ON docs FOR SELECT TO alice, bob USING (dept = current_user)",
		"CREATE POLICY p ON docs USING (true) WITH CHECK (amount >= 0)",
		"GRANT SELECT (id, title), INSERT ON docs TO alice",
		"REVOKE ALL PRIVILEGES ON TABLE docs FROM PUBLIC",
		"GRANT eng TO alice",
		"CREATE USER alice WITH PASSWORD 'x' NOSUPERUSER",
		"CREATE ROLE eng NOLOGIN",
		"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
		"START TRANSACTION ISOLATION LEVEL SERIALIZABLE",
		"SET statement_timeout = '5s'",
		"SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE",
		"SET TIME ZONE 'UTC'",
		"SHOW server_version",
		"COPY docs (id, title) TO STDOUT",
		"COPY docs FROM STDIN WITH (FORMAT text, DELIMITER ',', NULL 'NA')",
		"EXPLAIN SELECT * FROM t WHERE id = 1",
		"PREPARE q (bigint, text) AS SELECT * FROM t WHERE id = $1",
		"EXECUTE q (1, 'x')",
		"DEALLOCATE ALL",
		"DISCARD ALL",
		"SELECT pg_catalog.version(), current_user, $1::bigint",
		"SELECT $$dollar ' quoted$$, E'esc\\nape', 'it''s'",
		"-- comment\nSELECT 1 /* outer /* inner */ still */ ; SELECT 2;",
		"SELECT -9223372036854775808",
		"VACUUM docs",
		"TABLE docs",
	} {
		mustParse(t, src)
	}
}

// Unsupported constructs must be 0A000, never silently dropped clauses.
func TestUnsupportedIsLoud(t *testing.T) {
	for _, src := range []string{
		"SELECT * FROM t INTERSECT SELECT * FROM s",
		"WITH RECURSIVE x AS (SELECT 1) SELECT * FROM x",
		"SELECT * FROM (SELECT id FROM s) x",
		"SELECT row_number() OVER () FROM t",
		"SELECT * FROM t FOR UPDATE",
		"CREATE TABLE t (at date)",
		"TRUNCATE t",
		"CREATE POLICY p ON t AS RESTRICTIVE USING (true)",
		"GRANT SELECT ON t TO alice WITH GRANT OPTION",
		"ALTER TABLE t OWNER TO bob",
		"SELECT * FROM t RIGHT JOIN s ON t.id = s.id",
		"EXPLAIN ANALYZE SELECT 1",
		"CREATE INDEX i ON t (a, b)",
		"DECLARE c CURSOR FOR SELECT 1",
		"COPY t TO STDOUT WITH (FORMAT csv)",
		"SET ROLE alice",
		"SELECT DISTINCT ON (a) a FROM t",
	} {
		_, err := ParseAll(src)
		if pgerr.CodeOf(err) != pgerr.FeatureNotSupported {
			t.Errorf("ParseAll(%q) err = %v, want 0A000", src, err)
		}
	}
}

func TestParseAllIsAtomic(t *testing.T) {
	// A syntax error anywhere means no statements at all.
	if stmts, err := ParseAll("INSERT INTO t VALUES (1); SELEC 1"); err == nil || stmts != nil {
		t.Fatalf("got %v, %v", stmts, err)
	}
	if _, err := ParseOne("SELECT 1; SELECT 2"); err == nil {
		t.Fatal("ParseOne accepted two statements")
	}
	if s, err := ParseOne("  -- nothing\n"); s != nil || err != nil {
		t.Fatalf("empty: %v %v", s, err)
	}
	if stmts := mustParse(t, "SELECT 1;;SELECT 2;"); len(stmts) != 2 {
		t.Fatalf("empty statements: %d", len(stmts))
	}
}

func TestIdentifierFolding(t *testing.T) {
	s := mustParse(t, `SELECT Amount, "Amount", "a""b" FROM Docs`)[0].(*Select)
	names := []string{
		s.Targets[0].Expr.(*ColumnRef).Name,
		s.Targets[1].Expr.(*ColumnRef).Name,
		s.Targets[2].Expr.(*ColumnRef).Name,
		s.From.Name,
	}
	want := []string{"amount", "Amount", `a"b`, "docs"}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("names = %v want %v", names, want)
		}
	}
	long := strings.Repeat("x", 70)
	s = mustParse(t, "SELECT "+long+" FROM t")[0].(*Select)
	if got := s.Targets[0].Expr.(*ColumnRef).Name; len(got) != 63 {
		t.Fatalf("ident truncation: %d bytes", len(got))
	}
}

// Deparse -> reparse -> deparse must be a fixed point: stored policies
// cannot change meaning across a restart.
func TestPrintExprRoundTrip(t *testing.T) {
	for _, src := range []string{
		"dept = 'eng' AND amount >= 10 OR NOT ok",
		"(a + b) * c - -d / 2 % 3",
		"x IS NOT NULL AND y IN (1, 2, NULL) AND z NOT BETWEEN 1.0 AND 2.5",
		"title LIKE 'a%' AND owner = current_user",
		"CASE WHEN a = 1 THEN 'x''y' ELSE CAST(b AS text) END",
		"coalesce(a, 0) || 'z' = '0z'",
		"NOT a = b",
		"a = b IS TRUE",
		"-9223372036854775808",
		"1.0 + 2",
		"\"Mixed Case\" = 'v'",
	} {
		e, err := ParseExprText(src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		once := PrintExpr(e)
		e2, err := ParseExprText(once)
		if err != nil {
			t.Fatalf("%q -> %q: %v", src, once, err)
		}
		if twice := PrintExpr(e2); twice != once {
			t.Fatalf("%q: %q != %q", src, once, twice)
		}
	}
}

func TestPrecedenceShape(t *testing.T) {
	// NOT a = b  is  NOT (a = b);  a OR b AND c  is  a OR (b AND c).
	e, _ := ParseExprText("NOT a = b")
	if _, ok := e.(*Unary); !ok {
		t.Fatalf("NOT shape: %T", e)
	}
	e, _ = ParseExprText("a OR b AND c")
	if b, ok := e.(*Binary); !ok || b.Op != "or" {
		t.Fatalf("OR shape: %#v", e)
	}
	e, _ = ParseExprText("'a' || 1 + 2")
	if b, ok := e.(*Binary); !ok || b.Op != "||" {
		t.Fatalf("concat shape: %#v", e)
	}
}

func TestSyntaxErrorsDoNotEchoLiterals(t *testing.T) {
	_, err := ParseAll("SELECT 'CANARY_SECRET' FROM")
	if err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("err = %v", err)
	}
	_, err = ParseAll("SELECT 'unterminated CANARY")
	if err == nil || strings.Contains(err.Error(), "CANARY") {
		t.Fatalf("err = %v", err)
	}
}
