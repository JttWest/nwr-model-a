package wire_test

import (
	"encoding/binary"
	"strings"
	"testing"
)

// Driver-shaped queries, taken from pgx v5.7.2 source (conn.go LoadType,
// composite fields) and common JDBC/psycopg shapes. The driver itself could
// not be executed here (no sandbox for downloaded code, no psql), so these
// are its exact queries through the wire, not a claim of driver verification.
func TestDriverShapedQueries(t *testing.T) {
	db, _ := newDB(t)
	seed(t, db)
	addr := startServer(t, db, "scram")
	c := dial(t, addr, "alice", "alice-pw")

	// pgx LoadType sequence.
	res, err := c.QueryParams("select $1::text::regtype::oid", []*string{strp("int8")})
	if err != nil {
		t.Fatal(err)
	}
	expectText(t, res, "20")
	res, err = c.QueryParams("select typtype::text, typbasetype from pg_type where oid=$1", []*string{strp("20")})
	if err != nil {
		t.Fatal(err)
	}
	expectText(t, res, "b|0")
	for _, q := range []string{
		"select typelem from pg_type where oid=$1",
		"select typrelid from pg_type where oid=$1",
	} {
		if _, err := c.QueryParams(q, []*string{strp("20")}); err != nil {
			t.Fatalf("%q: %v", q, err)
		}
	}
	res, err = c.QueryParams("select rngsubtype from pg_range where rngtypid=$1", []*string{strp("20")})
	if err != nil || len(res.Rows) != 0 {
		t.Fatalf("pg_range: %v %d rows", err, len(res.Rows))
	}
	// Catalog reflection shapes.
	expectText(t, query(t, c, "SELECT relname, relkind, relrowsecurity FROM pg_class WHERE relname='docs'"),
		"docs|r|t")
	res, err = c.QueryParams(`select attname, atttypid from pg_attribute
		where attrelid=$1 and not attisdropped and attnum > 0 order by attnum`, []*string{strp("16385")})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 5 || res.Text()[0] != "id|20" {
		t.Fatalf("pg_attribute: %v", res.Text())
	}
	// JDBC/psycopg session shapes.
	expectText(t, query(t, c, "SHOW TRANSACTION ISOLATION LEVEL"), "read committed")
	expectText(t, query(t, c, "SHOW TIME ZONE"), "UTC")
	query(t, c, "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL READ COMMITTED")
	query(t, c, "SET client_min_messages TO warning")
	query(t, c, "SET extra_float_digits = 3")
	expectText(t, query(t, c, "SELECT current_setting('server_version_num')"), "150000")
	// pgx tx options begin SQL.
	query(t, c, "begin isolation level repeatable read read only deferrable")
	query(t, c, "rollback")
}

func strp(s string) *string { return &s }

func TestInformationSchema(t *testing.T) {
	db, _ := newDB(t)
	seed(t, db)
	addr := startServer(t, db, "trust")
	c := dial(t, addr, "alice", "")
	expectText(t, query(t, c, "SELECT table_name, table_type FROM information_schema.tables WHERE table_schema='public'"),
		"docs|BASE TABLE")
	res := query(t, c, "SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name='docs' ORDER BY ordinal_position")
	if len(res.Rows) != 5 || res.Text()[0] != "id|bigint|NO" {
		t.Fatalf("information_schema.columns: %v", res.Text())
	}
}

// pgx CopyFrom speaks binary COPY exclusively: hand-built PGCOPY stream in,
// binary COPY TO out, policy enforced both ways.
func TestBinaryCopy(t *testing.T) {
	db, _ := newDB(t)
	seed(t, db)
	addr := startServer(t, db, "trust")
	c := dial(t, addr, "alice", "")
	var buf []byte
	buf = append(buf, []byte("PGCOPY\n\xff\r\n\x00")...)
	buf = binary.BigEndian.AppendUint32(buf, 0)
	buf = binary.BigEndian.AppendUint32(buf, 0)
	row := func(id int64, dept, title string) {
		buf = binary.BigEndian.AppendUint16(buf, 3)
		buf = binary.BigEndian.AppendUint32(buf, 8)
		buf = binary.BigEndian.AppendUint64(buf, uint64(id))
		for _, s := range []string{dept, title} {
			buf = binary.BigEndian.AppendUint32(buf, uint32(len(s)))
			buf = append(buf, s...)
		}
	}
	row(20, "eng", "binary")
	row(21, "eng", "copied")
	buf = binary.BigEndian.AppendUint16(buf, 0xffff)
	res, err := c.CopyIn("copy docs ( id, dept, title ) from stdin binary;", buf)
	if err != nil || res.Tag != "COPY 2" {
		t.Fatalf("binary copy in: %v %q", err, res.Tag)
	}
	expectText(t, query(t, c, "SELECT title FROM docs WHERE id = 20"), "binary")
	// WITH CHECK violation in binary: zero rows.
	buf = buf[:19]
	row(22, "hr", "CANARY_NO")
	buf = binary.BigEndian.AppendUint16(buf, 0xffff)
	if _, err := c.CopyIn("COPY docs (id, dept, title) FROM STDIN BINARY", buf); err == nil {
		t.Fatal("binary copy check violation accepted")
	}
	res = query(t, c, "COPY docs (id, title) TO STDOUT BINARY")
	if !strings.HasPrefix(string(res.CopyData), "PGCOPY\n") || strings.Contains(string(res.CopyData), "CANARY") {
		t.Fatalf("binary copy out header/canary: %q", res.CopyData[:min(40, len(res.CopyData))])
	}
}
