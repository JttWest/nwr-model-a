package engine

import (
	"strings"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/sql"
)

// The parser subset, executed with exact results — parse-only tests cannot
// catch dropped delimiters, lengths, or constraints.
func TestExecutedSubset(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, code varchar(3) UNIQUE, v bigint DEFAULT 7)")
	mustErr(t, admin, "INSERT INTO t (id, code) VALUES (1, 'toolong')", "22001")
	exec(t, admin, "INSERT INTO t (id, code) VALUES (1, 'abc')")
	mustErr(t, admin, "INSERT INTO t (id, code) VALUES (2, 'abc')", "23505")
	expectRows(t, admin, "SELECT v FROM t", "7")
	exec(t, admin, "UPDATE t SET v = DEFAULT WHERE id = 1")
	exec(t, admin, "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE")
	expectRows(t, admin, "SHOW default_transaction_isolation", "serializable")
	exec(t, admin, "RESET default_transaction_isolation")
	expectRows(t, admin, "SELECT id FROM t LIMIT 1 OFFSET 0", "1")
	expectRows(t, admin, "SELECT substr('abcdef', 2, 3), left('abc', 2), right('abc', -1)", "bcd|ab|bc")
	expectRows(t, admin, "SELECT round(3.14159, 2), ceil(1.2), floor(1.8), mod(10, 3)", "3.14|2|1|1")
	expectRows(t, admin, "SELECT greatest(1, 9, 3), least(1, 9, 3), nullif(1, 1), concat('a', NULL, 'b')", "9|1|<null>|ab")
	expectRows(t, admin, "SELECT string_agg(code, ',') FROM t", "abc")
	expectRows(t, admin, "SELECT bool_and(id > 0), bool_or(id > 99) FROM t", "t|f")
	// GROUP BY primary key functional dependency.
	expectRows(t, admin, "SELECT id, code FROM t GROUP BY id", "1|abc")
	// Bool prefixes, E-string escapes.
	expectRows(t, admin, "SELECT 'tr'::boolean, 'of'::boolean, E'\\x41\\u0042'", "t|f|AB")
	// COPY delimiter/null options executed, not just parsed.
	res := exec(t, admin, "COPY t (id, code) TO STDOUT WITH (FORMAT text, DELIMITER ',', NULL 'NA')")
	if res.CopyOut.Delimiter != ',' || res.CopyOut.NullText != "NA" {
		t.Fatalf("copy options dropped: %+v", res.CopyOut)
	}
	// Deparse semantic equivalence: original and reparsed policy-shaped
	// expressions evaluate identically over the fixture rows.
	for _, src := range []string{
		"dept = 'eng' AND amount >= 10 OR NOT (id = 0)",
		"NOT (a = 1) AND b IN (1, 2, NULL)",
		"CASE WHEN x IS NULL THEN true ELSE x > 2 END",
	} {
		e, err := sql.ParseExprText(src)
		if err != nil {
			t.Fatal(err)
		}
		once := sql.PrintExpr(e)
		e2, err := sql.ParseExprText(once)
		if err != nil {
			t.Fatal(err)
		}
		if sql.PrintExpr(e2) != once {
			t.Fatalf("deparse not stable for %q", src)
		}
		// NOT must survive the first print, not just be stable after it.
		if src[:3] == "NOT" && !strings.Contains(once, "NOT") {
			t.Fatalf("deparse dropped NOT: %q", once)
		}
	}
}

func TestSubqueriesPrivacy(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, app, "CREATE TABLE ids (id bigint PRIMARY KEY); INSERT INTO ids VALUES (1),(0),(4)")
	exec(t, app, "GRANT SELECT ON ids TO alice")
	// IN subquery cannot widen docs visibility.
	expectRows(t, alice, "SELECT id FROM docs WHERE id IN (SELECT id FROM ids) ORDER BY id", "1", "4")
	expectRows(t, alice, "SELECT count(*) FROM docs WHERE amount > (SELECT avg(amount) FROM docs)", "1")
	expectRows(t, alice, "SELECT (SELECT count(*) FROM docs)", "3")
	expectRows(t, alice, "SELECT EXISTS (SELECT 1 FROM docs WHERE dept = 'hr')", "f")
	expectRows(t, alice, "SELECT EXISTS (SELECT 1 FROM docs WHERE dept = 'eng')", "t")
	mustErr(t, alice, "SELECT (SELECT id FROM docs)", "21000")
	// Subquery in UPDATE WHERE, policy on both sides.
	exec(t, alice, "UPDATE docs SET amount = 99 WHERE id IN (SELECT id FROM ids)")
	expectRows(t, app, "SELECT amount FROM docs WHERE id = 0", "9999")
	expectRows(t, alice, "SELECT amount FROM docs WHERE id = 1", "99")
}

func TestSequencesAndSerial(t *testing.T) {
	db, dir := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id serial PRIMARY KEY, v text)")
	exec(t, admin, "INSERT INTO t (v) VALUES ('a'), ('b') RETURNING id")
	expectRows(t, admin, "SELECT id, v FROM t ORDER BY id", "1|a", "2|b")
	expectRows(t, admin, "SELECT currval('t_id_seq')", "2")
	// Rollback leaves gaps, never reuses.
	exec(t, admin, "BEGIN")
	exec(t, admin, "INSERT INTO t (v) VALUES ('rolled')")
	exec(t, admin, "ROLLBACK")
	exec(t, admin, "INSERT INTO t (v) VALUES ('c')")
	expectRows(t, admin, "SELECT max(id) FROM t", "4")
	exec(t, admin, "CREATE SEQUENCE s START 100 INCREMENT 10")
	expectRows(t, admin, "SELECT nextval('s'), nextval('s')", "100|110")
	expectRows(t, admin, "SELECT setval('s', 500)", "500")
	expectRows(t, admin, "SELECT nextval('s')", "510")
	// Restart: block high-water persisted, values never reissued.
	db = reopen(t, db, dir)
	admin = session(t, db, "admin")
	if v := scalar(t, admin, "SELECT nextval('s')"); v.I <= 510 {
		t.Fatalf("sequence reused after restart: %d", v.I)
	}
	exec(t, admin, "INSERT INTO t (v) VALUES ('d')")
	if v := scalar(t, admin, "SELECT max(id) FROM t"); v.I <= 4 {
		t.Fatalf("serial reused after restart: %d", v.I)
	}
	exec(t, admin, "DROP SEQUENCE s")
	mustErr(t, admin, "SELECT nextval('s')", "42P01")
	// Dropping the table drops its serial sequence.
	exec(t, admin, "DROP TABLE t")
	mustErr(t, admin, "SELECT nextval('t_id_seq')", "42P01")
}

func TestUnionPrivacy(t *testing.T) {
	db, _ := newTestDB(t)
	_, _, alice := seedFixture(t, db)
	expectRows(t, alice, "SELECT id FROM docs WHERE id = 1 UNION SELECT id FROM docs WHERE id >= 2 ORDER BY id", "1", "2", "4")
	expectRows(t, alice, "SELECT id FROM docs UNION ALL SELECT id FROM docs WHERE id = 1 ORDER BY id", "1", "1", "2", "4")
	expectRows(t, alice, "SELECT 1 UNION SELECT 1 UNION SELECT 2 ORDER BY 1", "1", "2")
}

func TestCTEPrivacy(t *testing.T) {
	db, _ := newTestDB(t)
	_, _, alice := seedFixture(t, db)
	expectRows(t, alice, "WITH eng AS (SELECT id, amount FROM docs) SELECT count(*), sum(amount) FROM eng", "3|60")
	expectRows(t, alice, `WITH a AS (SELECT id FROM docs WHERE id >= 2),
		b AS (SELECT id FROM a WHERE id >= 4) SELECT * FROM b`, "4")
	expectRows(t, alice, "WITH x AS (SELECT id FROM docs) SELECT count(*) FROM x a JOIN x b ON a.id = b.id", "3")
	if _, err := execErr(alice, "WITH RECURSIVE x AS (SELECT 1) SELECT * FROM x"); err == nil {
		t.Fatal("recursive CTE accepted")
	}
}

func TestTimestamps(t *testing.T) {
	db, dir := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE ev (id bigint PRIMARY KEY, at timestamptz NOT NULL DEFAULT now())")
	exec(t, admin, "INSERT INTO ev VALUES (1, '2026-12-09 12:00:00+00'), (2, '2026-12-09 14:00:00+02'), (3, '2027-01-01')")
	// Same instant in two offsets compares equal; stored UTC.
	expectRows(t, admin, "SELECT at FROM ev WHERE id = 1", "2026-12-09 12:00:00+00")
	expectRows(t, admin, "SELECT count(*) FROM ev WHERE at = '2026-12-09 12:00:00+00'", "2")
	expectRows(t, admin, "SELECT id FROM ev ORDER BY at, id", "1", "2", "3")
	exec(t, admin, "INSERT INTO ev (id) VALUES (4)")
	if v := scalar(t, admin, "SELECT at > '2020-01-01'::timestamptz FROM ev WHERE id = 4"); !v.B {
		t.Fatal("now() default not sane")
	}
	mustErr(t, admin, "INSERT INTO ev VALUES (5, 'not a time')", "22P02")
	db = reopen(t, db, dir)
	expectRows(t, session(t, db, "admin"), "SELECT at FROM ev WHERE id = 3", "2027-01-01 00:00:00+00")
}

func TestCheckConstraints(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v bigint CHECK (v >= 0), w bigint, CHECK (w IS NULL OR w > v))")
	exec(t, admin, "INSERT INTO t VALUES (1, 10, 20), (2, NULL, NULL)")
	mustErr(t, admin, "INSERT INTO t VALUES (3, -1, 0)", "23514")
	mustErr(t, admin, "UPDATE t SET w = 5 WHERE id = 1", "23514")
	expectRows(t, admin, "SELECT count(*) FROM t", "2")
}

func TestUnionLeftAssoc(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	expectRows(t, admin, "SELECT 100 UNION ALL SELECT 1 UNION ALL SELECT 2 ORDER BY 1 LIMIT 2", "1", "2")
	expectRows(t, admin, "SELECT 1 UNION SELECT 1 UNION ALL SELECT 1", "1", "1")
	expectRows(t, admin, "SELECT 1 UNION ALL SELECT 1.5 ORDER BY 1", "1", "1.5")
}

func TestForeignKeys(t *testing.T) {
	db, _ := newTestDB(t)
	a, b := session(t, db, "admin"), session(t, db, "admin")
	exec(t, a, "CREATE TABLE p (id bigint PRIMARY KEY, v text); INSERT INTO p VALUES (1,'a'),(2,'b')")
	exec(t, a, "CREATE TABLE c (id bigint PRIMARY KEY, p_id bigint REFERENCES p(id))")
	exec(t, a, "INSERT INTO c VALUES (1,1),(2,NULL)")
	mustErr(t, a, "INSERT INTO c VALUES (3, 99)", "23503")
	mustErr(t, a, "DELETE FROM p WHERE id = 1", "23503")
	mustErr(t, a, "UPDATE p SET id = 10 WHERE id = 1", "23503")
	mustErr(t, a, "DROP TABLE p", "2BP01")
	// Concurrent: child insert vs parent delete, one must lose at commit.
	exec(t, a, "BEGIN")
	exec(t, a, "INSERT INTO c VALUES (5, 2)")
	exec(t, b, "DELETE FROM p WHERE id = 2")
	if _, err := execErr(a, "COMMIT"); err == nil {
		t.Fatal("child committed against deleted parent")
	}
	// Self-reference and table-level FK.
	exec(t, a, "CREATE TABLE node (id bigint PRIMARY KEY, parent bigint, FOREIGN KEY (parent) REFERENCES node(id))")
	exec(t, a, "INSERT INTO node VALUES (1, NULL), (2, 1)")
	mustErr(t, a, "INSERT INTO node VALUES (3, 99)", "23503")
	if _, err := execErr(a, "CREATE TABLE bad (x bigint REFERENCES p(v))"); err == nil {
		t.Fatal("FK to non-unique column accepted")
	}
}

func TestOnConflict(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v text, n bigint); INSERT INTO t VALUES (1,'a',1)")
	res := exec(t, admin, "INSERT INTO t VALUES (1,'x',9),(2,'b',2) ON CONFLICT DO NOTHING")
	if res.Tag != "INSERT 0 1" {
		t.Fatalf("do nothing tag %q", res.Tag)
	}
	exec(t, admin, "INSERT INTO t VALUES (1,'updated',5) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v, n = t.n + EXCLUDED.n")
	expectRows(t, admin, "SELECT v, n FROM t WHERE id = 1", "updated|6")
	mustErr(t, admin, "INSERT INTO t VALUES (3,'c',3) ON CONFLICT (v) DO NOTHING", "42P16")
}

func TestTimestampFunctions(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	expectRows(t, admin, "SELECT date_trunc('day', '2026-12-09 12:34:56+00'::timestamptz)", "2026-12-09 00:00:00+00")
	expectRows(t, admin, "SELECT EXTRACT(year FROM '2026-12-09'::timestamptz), EXTRACT(month FROM '2026-12-09'::timestamptz)", "2026|12")
	expectRows(t, admin, "SELECT format_type(1184, -1)", "timestamp with time zone")
}

func TestIntervals(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	expectRows(t, admin, "SELECT '2026-12-09 12:00:00+00'::timestamptz + interval '1 day'", "2026-12-10 12:00:00+00")
	expectRows(t, admin, "SELECT '2026-01-31'::timestamptz + interval '1 mon'", "2026-02-28 00:00:00+00")
	expectRows(t, admin, "SELECT interval '2 hours 30 minutes'", "02:30:00")
	exec(t, admin, "CREATE TABLE ev (id bigint PRIMARY KEY, dur interval)")
	exec(t, admin, "INSERT INTO ev VALUES (1, interval '1 day 02:00:00')")
	expectRows(t, admin, "SELECT dur FROM ev", "1 days 02:00:00")
}

func TestCorrelatedSubqueries(t *testing.T) {
	db, _ := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, app, "CREATE TABLE notes (id bigint PRIMARY KEY, doc_id bigint, note text)")
	exec(t, app, "INSERT INTO notes VALUES (1,1,'n1'),(2,0,'CANARY_NOTE'),(3,4,'n4')")
	exec(t, app, "GRANT SELECT ON notes TO alice")
	expectRows(t, alice, "SELECT id FROM docs d WHERE EXISTS (SELECT 1 FROM notes n WHERE n.doc_id = d.id) ORDER BY id", "1", "4")
	expectRows(t, alice, "SELECT id, (SELECT count(*) FROM notes n WHERE n.doc_id = d.id) FROM docs d ORDER BY id",
		"1|1", "2|0", "4|1")
	expectRows(t, alice, "SELECT id FROM docs d WHERE amount > (SELECT avg(amount) FROM docs) ORDER BY id", "4")
}

func TestCorrelatedPanicShapes(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY); INSERT INTO t VALUES (1),(2),(3)")
	exec(t, admin, "CREATE TABLE u (x bigint); INSERT INTO u VALUES (1)")
	exec(t, admin, "CREATE TABLE v (x bigint); INSERT INTO v VALUES (1)")
	expectRows(t, admin, "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM u WHERE t.id > 0 AND u.x = t.id)", "1")
	expectRows(t, admin, "SELECT id, (SELECT 1 WHERE t.id = 1) FROM t ORDER BY id", "1|1", "2|<null>", "3|<null>")
	// Transitive correlation must not cache the first row's answer.
	expectRows(t, admin, "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM u WHERE EXISTS (SELECT 1 FROM v WHERE v.x = t.id))", "1")
	expectRows(t, admin, "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM u JOIN v ON v.x = t.id)", "1")
	exec(t, admin, "DELETE FROM t WHERE EXISTS (SELECT 1 FROM u WHERE EXISTS (SELECT 1 FROM v WHERE v.x = t.id))")
	expectRows(t, admin, "SELECT id FROM t ORDER BY id", "2", "3")
}
