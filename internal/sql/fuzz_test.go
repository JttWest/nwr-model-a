package sql

import (
	"strings"
	"testing"
)

// FuzzParseAll: the parser must never panic on client input, and any
// expression it accepts must deparse to something that reparses.
func FuzzParseAll(f *testing.F) {
	for _, seed := range []string{
		"SELECT id, count(*) FROM docs WHERE dept = 'eng' GROUP BY id ORDER BY 1 LIMIT $1",
		"INSERT INTO t (a,b) VALUES (1,'x'),(2,NULL) RETURNING *",
		"CREATE POLICY p ON t TO alice USING (dept = current_user AND amount >= 10)",
		"SELECT CASE WHEN a IN (1,2,NULL) THEN 'x' ELSE CAST(b AS text) END FROM t",
		"COPY t (id, title) FROM STDIN WITH (FORMAT text, DELIMITER ',')",
		"BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY",
		"SELECT $$dollar$$, E'esc\\n', 'it''s', -9223372036854775808",
		"GRANT SELECT (id, title), INSERT ON docs TO alice, PUBLIC",
		"ALTER TABLE t ADD COLUMN c varchar(10) DEFAULT 'x' NOT NULL",
		"SELECT a.* FROM a LEFT JOIN b ON a.id = b.id WHERE NOT (b.x IS NULL)",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		stmts, err := ParseAll(src)
		if err != nil {
			return
		}
		for _, stmt := range stmts {
			if sel, ok := stmt.(*Select); ok && sel.Where != nil {
				printed := PrintExpr(sel.Where)
				if strings.Contains(printed, "(SELECT ...)") {
					continue // subqueries are never stored; deparse is a placeholder
				}
				if _, err := ParseExprText(printed); err != nil {
					t.Fatalf("deparse %q from %q does not reparse: %v", printed, src, err)
				}
			}
		}
	})
}
