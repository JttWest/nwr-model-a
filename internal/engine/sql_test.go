package engine

import (
	"strconv"
	"testing"
)

func TestThreeValuedLogic(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	cases := map[string]string{
		"SELECT NULL = NULL":                      "<null>",
		"SELECT 1 IN (2, NULL)":                   "<null>",
		"SELECT 1 IN (1, NULL)":                   "t",
		"SELECT 1 NOT IN (2, NULL)":               "<null>",
		"SELECT false AND NULL":                   "f",
		"SELECT true OR NULL":                     "t",
		"SELECT NOT NULL":                         "<null>",
		"SELECT NULL IS TRUE":                     "f",
		"SELECT NULL IS NOT TRUE":                 "t",
		"SELECT CASE WHEN NULL THEN 1 ELSE 2 END": "2",
		"SELECT coalesce(NULL, NULL, 3)":          "3",
		"SELECT '1' + 1":                          "2",
		"SELECT 1 = '1'":                          "t",
		"SELECT -5 / 2":                           "-2",
		"SELECT -5 % 2":                           "-1",
		"SELECT CAST(2.5 AS bigint)":              "2", // round half to even
		"SELECT CAST(3.5 AS bigint)":              "4",
		"SELECT 'a' || 1 + 2":                     "a3",
		"SELECT length('héllo')":                  "5",
		"SELECT current_user":                     "admin",
		"SELECT 1 WHERE false":                    "",
	}
	for src, want := range cases {
		if want == "" {
			expectRows(t, admin, src)
			continue
		}
		expectRows(t, admin, src, want)
	}
	mustErr(t, admin, "SELECT 1 / 0", "22012")
	mustErr(t, admin, "SELECT 1.0 / 0", "22012") // float too, not IEEE Inf
	mustErr(t, admin, "SELECT 9223372036854775807 + 1", "22003")
	mustErr(t, admin, "SELECT abs(-9223372036854775808)", "22003")
	mustErr(t, admin, "SELECT nosuchfunc(1)", "42883")
	mustErr(t, admin, "SELECT * FROM nosuch", "42P01")
}

func TestSelectSemantics(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, `CREATE TABLE t (id bigint PRIMARY KEY, g text, v bigint);
		INSERT INTO t VALUES (1,'a',10),(2,'a',NULL),(3,'b',30),(4,NULL,40),(5,'b',50)`)
	// Aggregates ignore NULLs; empty set without GROUP BY is one row.
	expectRows(t, admin, "SELECT count(*), count(v), sum(v), avg(v) FROM t", "5|4|130|32.5")
	expectRows(t, admin, "SELECT count(*), sum(v) FROM t WHERE id > 99", "0|<null>")
	expectRows(t, admin, "SELECT g, count(*) FROM t WHERE id > 99 GROUP BY g")
	// NULLs group together, distinct together.
	expectRows(t, admin, "SELECT g, count(*) FROM t GROUP BY g ORDER BY g",
		"a|2", "b|2", "<null>|1")
	expectRows(t, admin, "SELECT DISTINCT g FROM t ORDER BY g", "a", "b", "<null>")
	// ORDER BY null placement.
	expectRows(t, admin, "SELECT id FROM t ORDER BY v", "1", "3", "4", "5", "2")
	expectRows(t, admin, "SELECT id FROM t ORDER BY v DESC", "2", "5", "4", "3", "1")
	expectRows(t, admin, "SELECT id FROM t ORDER BY v ASC NULLS FIRST LIMIT 2", "2", "1")
	// Ordinal and alias.
	expectRows(t, admin, "SELECT id AS x FROM t ORDER BY x DESC LIMIT 1", "5")
	expectRows(t, admin, "SELECT id FROM t ORDER BY 1 DESC LIMIT 1", "5")
	mustErr(t, admin, "SELECT id FROM t ORDER BY 9", "42P10")
	mustErr(t, admin, "SELECT id, count(*) FROM t", "42803")
	mustErr(t, admin, "SELECT * FROM t WHERE count(*) > 1", "42803")
	mustErr(t, admin, "SELECT * FROM t LIMIT -1", "2201W")
	// Typed column vs wrong type is an error; untyped literal coerces.
	expectRows(t, admin, "SELECT id FROM t WHERE id = '3'", "3")
	mustErr(t, admin, "SELECT id FROM t WHERE g = 1", "42883")
	// LIKE / IN / BETWEEN / CASE.
	expectRows(t, admin, "SELECT id FROM t WHERE g LIKE 'a%' ORDER BY id", "1", "2")
	expectRows(t, admin, "SELECT id FROM t WHERE v BETWEEN 30 AND 40 ORDER BY id", "3", "4")
	expectRows(t, admin, "SELECT CASE id WHEN 1 THEN 'one' ELSE 'other' END FROM t WHERE id <= 2 ORDER BY id", "one", "other")
	// count distinct.
	expectRows(t, admin, "SELECT count(DISTINCT g) FROM t", "2")
}

func TestJoins(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, `CREATE TABLE a (id bigint PRIMARY KEY, x text);
		CREATE TABLE b (id bigint PRIMARY KEY, a_id bigint, y text);
		INSERT INTO a VALUES (1,'a1'),(2,'a2'),(3,'a3');
		INSERT INTO b VALUES (10,1,'b1'),(11,1,'b2'),(12,2,'b3'),(13,NULL,'bn')`)
	expectRows(t, admin, "SELECT a.id, b.y FROM a JOIN b ON b.a_id = a.id ORDER BY b.id",
		"1|b1", "1|b2", "2|b3")
	expectRows(t, admin, "SELECT a.id, b.y FROM a LEFT JOIN b ON b.a_id = a.id ORDER BY a.id, b.id",
		"1|b1", "1|b2", "2|b3", "3|<null>")
	// WHERE on the right side of LEFT JOIN sees null-extended rows.
	expectRows(t, admin, "SELECT a.id FROM a LEFT JOIN b ON b.a_id = a.id WHERE b.id IS NULL", "3")
	expectRows(t, admin, "SELECT count(*) FROM a, b", "12")
	mustErr(t, admin, "SELECT id FROM a JOIN b ON b.a_id = a.id", "42702")
	mustErr(t, admin, "SELECT z.id FROM a", "42P01")
	// Self-join.
	expectRows(t, admin, "SELECT count(*) FROM a x JOIN a y ON x.id < y.id", "3")
}

func TestConstraintsAndDML(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, `CREATE TABLE t (id bigint PRIMARY KEY, email text UNIQUE,
		name text NOT NULL DEFAULT 'anon', code varchar(3))`)
	exec(t, admin, "INSERT INTO t (id, email) VALUES (1, 'a@x')")
	expectRows(t, admin, "SELECT name FROM t", "anon")
	mustErr(t, admin, "INSERT INTO t (id) VALUES (1)", "23505")
	mustErr(t, admin, "INSERT INTO t (id, email) VALUES (2, 'a@x')", "23505")
	mustErr(t, admin, "INSERT INTO t (id, name) VALUES (2, NULL)", "23502")
	mustErr(t, admin, "INSERT INTO t (id, code) VALUES (2, 'toolong')", "22001")
	mustErr(t, admin, "INSERT INTO t (id) VALUES (NULL)", "23502")
	// Two NULLs in a unique column are fine; failed multi-row insert is atomic.
	exec(t, admin, "INSERT INTO t (id) VALUES (2), (3)")
	mustErr(t, admin, "INSERT INTO t (id) VALUES (4), (1)", "23505")
	expectRows(t, admin, "SELECT count(*) FROM t", "3")
	// UPDATE swap reads old row for all RHS; Halloween: x=x+1 once per row.
	exec(t, admin, "CREATE TABLE n (id bigint PRIMARY KEY, a bigint, b bigint); INSERT INTO n VALUES (1,1,2),(2,3,4)")
	exec(t, admin, "UPDATE n SET a = b, b = a WHERE id = 1")
	expectRows(t, admin, "SELECT a, b FROM n WHERE id = 1", "2|1")
	exec(t, admin, "UPDATE n SET a = a + 1 WHERE a < 10")
	expectRows(t, admin, "SELECT a FROM n ORDER BY id", "3", "4")
	// INSERT..SELECT from itself sees the pre-statement snapshot.
	exec(t, admin, "INSERT INTO n SELECT id + 10, a, b FROM n")
	expectRows(t, admin, "SELECT count(*) FROM n", "4")
	// RETURNING.
	res := exec(t, admin, "INSERT INTO n VALUES (99, 1, 1) RETURNING id, a + b AS s")
	if got := rows(res); len(got) != 1 || got[0] != "99|2" {
		t.Fatalf("returning %v", got)
	}
	res = exec(t, admin, "DELETE FROM n WHERE id = 99 RETURNING id")
	if res.Tag != "DELETE 1" || rows(res)[0] != "99" {
		t.Fatalf("delete returning %q %v", res.Tag, rows(res))
	}
	// Composite PK.
	exec(t, admin, "CREATE TABLE c (a bigint, b bigint, v text, PRIMARY KEY (a, b)); INSERT INTO c VALUES (1,1,'x')")
	mustErr(t, admin, "INSERT INTO c VALUES (1,1,'y')", "23505")
	exec(t, admin, "INSERT INTO c VALUES (1,2,'y')")
	// DEFAULT VALUES and defaults with current_user.
	exec(t, admin, "CREATE TABLE d (who text DEFAULT current_user, n bigint DEFAULT 7)")
	exec(t, admin, "INSERT INTO d DEFAULT VALUES")
	expectRows(t, admin, "SELECT who, n FROM d", "admin|7")
	// ADD COLUMN: existing rows read the default, no rewrite.
	exec(t, admin, "ALTER TABLE n ADD COLUMN extra bigint DEFAULT 42")
	expectRows(t, admin, "SELECT DISTINCT extra FROM n", "42")
	exec(t, admin, "ALTER TABLE n DROP COLUMN extra")
	exec(t, admin, "ALTER TABLE n ADD COLUMN extra text")
	expectRows(t, admin, "SELECT DISTINCT extra FROM n", "<null>") // slot never reused
}

func TestPlannerChoice(t *testing.T) {
	db, _ := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, g bigint, v text)")
	exec(t, admin, "CREATE INDEX t_g ON t (g)")
	// 2000 rows in batches.
	for base := 0; base < 2000; base += 500 {
		src := "INSERT INTO t VALUES "
		for i := base; i < base+500; i++ {
			if i > base {
				src += ","
			}
			src += "(" + strconv.Itoa(i) + "," + strconv.Itoa(i%10) + ",'x')"
		}
		exec(t, admin, src)
	}
	exec(t, admin, "ANALYZE t")
	res := exec(t, admin, "EXPLAIN SELECT * FROM t WHERE id = 1234")
	if got := rows(res)[0]; got != "Index Scan using t_pkey on t" {
		t.Fatalf("point lookup plan: %q", got)
	}
	res = exec(t, admin, "EXPLAIN SELECT * FROM t WHERE v = 'x'")
	if got := rows(res)[0]; got != "Seq Scan on t" {
		t.Fatalf("unindexed plan: %q", got)
	}
	// enable_seqscan=off forces index; results identical either way.
	exec(t, admin, "SET enable_seqscan = off")
	expectRows(t, admin, "SELECT count(*) FROM t WHERE g = 3", "200")
	exec(t, admin, "SET enable_seqscan = on; SET enable_indexscan = off")
	expectRows(t, admin, "SELECT count(*) FROM t WHERE g = 3", "200")
	expectRows(t, admin, "SELECT id FROM t WHERE id >= 1998 ORDER BY id", "1998", "1999")
}
