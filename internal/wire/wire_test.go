package wire_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgclient"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/wire"
)

func startServer(t *testing.T, db *engine.DB, auth string) string {
	t.Helper()
	server := wire.NewServer(db, wire.Options{
		Addr: "127.0.0.1:0", Auth: auth, Logger: slog.New(slog.DiscardHandler),
	})
	if err := server.Listen(); err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	t.Cleanup(func() { server.Close() })
	return server.Addr().String()
}

func newDB(t *testing.T) (*engine.DB, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	if err := engine.Init(dir, "admin", "admin-pw", "postgres"); err != nil {
		t.Fatal(err)
	}
	db, err := engine.Open(dir, engine.Options{Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, dir
}

func execEngine(t *testing.T, s *engine.Session, src string) {
	t.Helper()
	stmts, err := sql.ParseAll(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range stmts {
		if _, err := s.Exec(context.Background(), stmt, nil); err != nil {
			t.Fatalf("%q: %v", src, err)
		}
	}
	if err := s.EndCycle(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func engineSession(t *testing.T, db *engine.DB, user string) *engine.Session {
	t.Helper()
	id, _, _, ok := db.PrincipalByName(user)
	if !ok {
		t.Fatalf("no user %q", user)
	}
	return db.NewSession(id, nil)
}

func seed(t *testing.T, db *engine.DB) (admin, app *engine.Session) {
	t.Helper()
	admin = engineSession(t, db, "admin")
	execEngine(t, admin, `CREATE USER app WITH PASSWORD 'app-pw';
		CREATE USER alice WITH PASSWORD 'alice-pw'`)
	app = engineSession(t, db, "app")
	execEngine(t, app, `CREATE TABLE docs (id bigint PRIMARY KEY, dept text NOT NULL, title text, amount bigint, secret text);
		CREATE INDEX docs_dept ON docs (dept);
		INSERT INTO docs VALUES (0,'hr','CANARY_HR',9999,'payroll'),(1,'eng','alpha',10,'s1'),
		(2,'eng','beta',20,'s2'),(3,'ops','CANARY_OPS',40,'s3'),(4,'eng','epsilon',30,'s4');
		GRANT SELECT, INSERT, UPDATE, DELETE ON docs TO alice;
		ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
		CREATE POLICY eng_only ON docs TO alice USING (dept = 'eng') WITH CHECK (dept = 'eng');
		CREATE POLICY app_all ON docs TO app USING (true) WITH CHECK (true)`)
	return admin, app
}

func dial(t *testing.T, addr, user, password string) *pgclient.Client {
	t.Helper()
	c, err := pgclient.Dial(addr, user, password, "postgres")
	if err != nil {
		t.Fatalf("dial %s: %v", user, err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func query(t *testing.T, c *pgclient.Client, src string) *pgclient.Result {
	t.Helper()
	res, err := c.Query(src)
	if err != nil {
		t.Fatalf("%q: %v", src, err)
	}
	return res
}

func expectText(t *testing.T, res *pgclient.Result, want ...string) {
	t.Helper()
	got := res.Text()
	if fmt.Sprint(got) != fmt.Sprint(want) && !(len(got) == 0 && len(want) == 0) {
		t.Fatalf("got %v want %v", got, want)
	}
}

// ---- golden bytes: hand-encoded from the protocol spec, sharing no codec
// with the server or the client library ----

type rawConn struct {
	conn net.Conn
	r    *bufio.Reader
	t    *testing.T
}

func (c *rawConn) write(b []byte) {
	if _, err := c.conn.Write(b); err != nil {
		c.t.Fatal(err)
	}
}

func (c *rawConn) readN(n int) []byte {
	b := make([]byte, n)
	if _, err := io.ReadFull(c.r, b); err != nil {
		c.t.Fatal(err)
	}
	return b
}

// readMsg returns type + payload, asserting the length field is honest.
func (c *rawConn) readMsg() (byte, []byte) {
	header := c.readN(5)
	length := int(binary.BigEndian.Uint32(header[1:]))
	if length < 4 {
		c.t.Fatalf("bad length %d", length)
	}
	return header[0], c.readN(length - 4)
}

func u32(v uint32) []byte  { return binary.BigEndian.AppendUint32(nil, v) }
func u16(v uint16) []byte  { return binary.BigEndian.AppendUint16(nil, v) }
func cstr(s string) []byte { return append([]byte(s), 0) }

func msg(typ byte, payload []byte) []byte {
	out := []byte{typ}
	out = append(out, u32(uint32(len(payload)+4))...)
	return append(out, payload...)
}

func TestGoldenBytes(t *testing.T) {
	db, _ := newDB(t)
	addr := startServer(t, db, "trust")
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	c := &rawConn{conn: raw, r: bufio.NewReader(raw), t: t}

	// GSSENCRequest then SSLRequest, as modern libpq in prefer mode.
	c.write(append(u32(8), u32(80877104)...))
	if got := c.readN(1)[0]; got != 'N' {
		t.Fatalf("GSS response %q", got)
	}
	c.write(append(u32(8), u32(80877103)...))
	if got := c.readN(1)[0]; got != 'N' {
		t.Fatalf("SSL response %q", got)
	}
	// StartupMessage 3.0.
	body := u32(196608)
	body = append(body, cstr("user")...)
	body = append(body, cstr("admin")...)
	body = append(body, cstr("database")...)
	body = append(body, cstr("postgres")...)
	body = append(body, 0)
	c.write(append(u32(uint32(len(body)+4)), body...))

	typ, payload := c.readMsg()
	if typ != 'R' || string(payload) != string(u32(0)) {
		t.Fatalf("AuthenticationOk: %q %v", typ, payload)
	}
	params := map[string]string{}
	for {
		typ, payload = c.readMsg()
		if typ == 'S' {
			parts := strings.Split(string(payload), "\x00")
			params[parts[0]] = parts[1]
			continue
		}
		break
	}
	if typ != 'K' || len(payload) != 8 {
		t.Fatalf("BackendKeyData: %q %d bytes", typ, len(payload))
	}
	for k, want := range map[string]string{
		"server_version": "15.0", "server_encoding": "UTF8",
		"standard_conforming_strings": "on", "integer_datetimes": "on",
		"DateStyle": "ISO, MDY", "is_superuser": "on",
	} {
		if params[k] != want {
			t.Fatalf("ParameterStatus %s = %q, want %q (all: %v)", k, params[k], want, params)
		}
	}
	typ, payload = c.readMsg()
	if typ != 'Z' || string(payload) != "I" {
		t.Fatalf("ReadyForQuery: %q %q", typ, payload)
	}

	simple := func(src string) []struct {
		typ     byte
		payload []byte
	} {
		c.write(msg('Q', cstr(src)))
		var out []struct {
			typ     byte
			payload []byte
		}
		for {
			typ, payload := c.readMsg()
			if typ == 'Z' {
				if string(payload) != "I" {
					t.Fatalf("status %q after %q", payload, src)
				}
				return out
			}
			out = append(out, struct {
				typ     byte
				payload []byte
			}{typ, payload})
		}
	}
	tags := func(msgs []struct {
		typ     byte
		payload []byte
	}) []string {
		var out []string
		for _, m := range msgs {
			if m.typ == 'C' {
				out = append(out, strings.TrimRight(string(m.payload), "\x00"))
			}
		}
		return out
	}

	if got := tags(simple("CREATE TABLE t (id bigint PRIMARY KEY, name text, ok boolean, score double precision)")); fmt.Sprint(got) != "[CREATE TABLE]" {
		t.Fatalf("create tags %v", got)
	}
	if got := tags(simple("INSERT INTO t VALUES (1, 'a', true, 1.5)")); fmt.Sprint(got) != "[INSERT 0 1]" {
		t.Fatalf("insert tags %v", got)
	}
	msgs := simple("SELECT id, name, ok, score FROM t")
	if msgs[0].typ != 'T' {
		t.Fatalf("first select msg %q", msgs[0].typ)
	}
	// RowDescription: 4 fields, OIDs 20/25/16/701 in order.
	p := msgs[0].payload
	if int(binary.BigEndian.Uint16(p)) != 4 {
		t.Fatalf("field count %d", binary.BigEndian.Uint16(p))
	}
	pos := 2
	var oids []uint32
	for range 4 {
		for p[pos] != 0 {
			pos++
		}
		pos++ // NUL
		pos += 4 + 2
		oids = append(oids, binary.BigEndian.Uint32(p[pos:]))
		pos += 4 + 2 + 4 + 2
	}
	if fmt.Sprint(oids) != "[20 25 16 701]" {
		t.Fatalf("OIDs %v", oids)
	}
	if msgs[1].typ != 'D' || tags(msgs)[0] != "SELECT 1" {
		t.Fatalf("select msgs %v", tags(msgs))
	}
	// Empty query and error shape.
	msgs = simple("  -- nothing\n")
	if len(msgs) != 1 || msgs[0].typ != 'I' {
		t.Fatalf("empty query: %+v", msgs)
	}
	msgs = simple("SELECT * FROM nosuch")
	if msgs[0].typ != 'E' || !strings.Contains(string(msgs[0].payload), "C42P01\x00") ||
		!strings.Contains(string(msgs[0].payload), "SERROR\x00") {
		t.Fatalf("error response: %q", msgs[0].payload)
	}
	// Parse-whole-string-first: the INSERT must not happen.
	simple("INSERT INTO t VALUES (2, 'b', true, 1); SELEC broken")
	msgs = simple("SELECT count(*) FROM t")
	if !strings.Contains(string(msgs[1].payload), "1") || strings.Contains(string(msgs[1].payload), "2") {
		t.Fatalf("parse-all-first violated: %q", msgs[1].payload)
	}
	// Implicit txn atomicity in one simple string.
	simple("INSERT INTO t VALUES (3, 'c', true, 1); INSERT INTO t VALUES (1, 'dup', true, 1)")
	msgs = simple("SELECT count(*) FROM t")
	if strings.Contains(string(msgs[1].payload), "2") {
		t.Fatalf("implicit txn not atomic: %q", msgs[1].payload)
	}
}

// Hand-encoded extended protocol: Parse/Bind/Describe/Execute/Sync, error
// skip-until-Sync, and pipelined implicit-transaction rollback.
func TestGoldenExtended(t *testing.T) {
	db, _ := newDB(t)
	admin := engineSession(t, db, "admin")
	execEngine(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v text); INSERT INTO t VALUES (1,'one'),(2,'two')")
	addr := startServer(t, db, "trust")
	raw, _ := net.Dial("tcp", addr)
	defer raw.Close()
	c := &rawConn{conn: raw, r: bufio.NewReader(raw), t: t}
	body := append(u32(196608), cstr("user")...)
	body = append(body, cstr("admin")...)
	body = append(body, cstr("database")...)
	body = append(body, cstr("postgres")...)
	body = append(body, 0)
	c.write(append(u32(uint32(len(body)+4)), body...))
	for {
		if typ, _ := c.readMsg(); typ == 'Z' {
			break
		}
	}
	parse := func(name, query string) []byte {
		p := append(cstr(name), cstr(query)...)
		p = append(p, u16(0)...)
		return msg('P', p)
	}
	bind := func(portal, stmt string, params ...string) []byte {
		p := append(cstr(portal), cstr(stmt)...)
		p = append(p, u16(0)...) // param formats
		p = append(p, u16(uint16(len(params)))...)
		for _, param := range params {
			p = append(p, u32(uint32(len(param)))...)
			p = append(p, param...)
		}
		p = append(p, u16(0)...) // result formats
		return msg('B', p)
	}
	describe := func(kind byte, name string) []byte {
		return msg('D', append([]byte{kind}, cstr(name)...))
	}
	execute := func(portal string, maxRows uint32) []byte {
		return msg('E', append(cstr(portal), u32(maxRows)...))
	}
	type gotMsg struct {
		typ     byte
		payload []byte
	}
	var lastMsgs []gotMsg
	collect := func() []byte {
		var types []byte
		lastMsgs = nil
		for {
			typ, payload := c.readMsg()
			types = append(types, typ)
			lastMsgs = append(lastMsgs, gotMsg{typ, payload})
			if typ == 'Z' {
				return types
			}
		}
	}

	// Parse + Describe(statement) + Bind + Execute + Sync in one pipeline.
	var pipeline []byte
	pipeline = append(pipeline, parse("q", "SELECT v FROM t WHERE id = $1")...)
	pipeline = append(pipeline, describe('S', "q")...)
	pipeline = append(pipeline, bind("", "q", "2")...)
	pipeline = append(pipeline, execute("", 0)...)
	pipeline = append(pipeline, msg('S', nil)...)
	c.write(pipeline)
	if got := string(collect()); got != "1tT2DCZ" {
		t.Fatalf("extended pipeline messages %q, want 1tT2DCZ", got)
	}
	// Payloads, not just type bytes: param OID 20, DataRow 'two', exact tag.
	if p := lastMsgs[1].payload; int(binary.BigEndian.Uint16(p)) != 1 ||
		binary.BigEndian.Uint32(p[2:]) != 20 {
		t.Fatalf("ParameterDescription %v", p)
	}
	if p := lastMsgs[4].payload; !strings.Contains(string(p), "two") {
		t.Fatalf("DataRow %q", p)
	}
	if p := lastMsgs[5].payload; string(p) != "SELECT 1\x00" {
		t.Fatalf("CommandComplete %q", p)
	}
	// Transaction status bytes T and E, golden.
	c.write(msg('Q', cstr("BEGIN")))
	collect()
	if lastMsgs[len(lastMsgs)-1].payload[0] != 'T' {
		t.Fatal("status after BEGIN is not T")
	}
	c.write(msg('Q', cstr("SELECT * FROM nosuch")))
	collect()
	if lastMsgs[len(lastMsgs)-1].payload[0] != 'E' {
		t.Fatal("status after error in txn is not E")
	}
	c.write(msg('Q', cstr("ROLLBACK")))
	collect()
	if lastMsgs[len(lastMsgs)-1].payload[0] != 'I' {
		t.Fatal("status after ROLLBACK is not I")
	}
	// Close and Flush driver shapes.
	c.write(msg('C', append([]byte{'S'}, cstr("q")...)))
	c.write(msg('H', nil))
	if typ, _ := c.readMsg(); typ != '3' {
		t.Fatalf("CloseComplete %q", typ)
	}
	c.write(msg('S', nil))
	collect()

	// Error recovery: bad Parse, then Bind/Execute of an INSERT in the same
	// pipeline must never execute.
	pipeline = nil
	pipeline = append(pipeline, parse("bad", "SELECT * FROM nosuch")...)
	pipeline = append(pipeline, parse("ins", "INSERT INTO t VALUES (9, 'evil')")...)
	pipeline = append(pipeline, bind("", "ins")...)
	pipeline = append(pipeline, execute("", 0)...)
	pipeline = append(pipeline, msg('S', nil)...)
	c.write(pipeline)
	if got := string(collect()); got != "EZ" {
		t.Fatalf("error pipeline %q, want EZ", got)
	}

	// Implicit txn spans the pipeline: first INSERT completes, second
	// errors, Sync rolls back both even though CommandComplete was sent.
	pipeline = nil
	pipeline = append(pipeline, parse("", "INSERT INTO t VALUES (5, 'five')")...)
	pipeline = append(pipeline, bind("", "")...)
	pipeline = append(pipeline, execute("", 0)...)
	pipeline = append(pipeline, parse("", "INSERT INTO t VALUES (1, 'dup')")...)
	pipeline = append(pipeline, bind("", "")...)
	pipeline = append(pipeline, execute("", 0)...)
	pipeline = append(pipeline, msg('S', nil)...)
	c.write(pipeline)
	collect()
	c.write(msg('Q', cstr("SELECT id FROM t ORDER BY id")))
	var ids string
	for {
		typ, payload := c.readMsg()
		if typ == 'D' {
			ids += string(payload[6:]) + ","
		}
		if typ == 'Z' {
			break
		}
	}
	if ids != "1,2," {
		t.Fatalf("pipeline rollback failed, ids %q (evil or five landed)", ids)
	}
}

func TestWireIntegration(t *testing.T) {
	db, _ := newDB(t)
	seed(t, db)
	addr := startServer(t, db, "scram")
	// SCRAM: correct, wrong, unknown — wrong and unknown indistinguishable.
	alice := dial(t, addr, "alice", "alice-pw")
	expectText(t, query(t, alice, "SELECT id FROM docs ORDER BY id"), "1", "2", "4")
	if alice.Params["server_version"] != "15.0" {
		t.Fatalf("params %v", alice.Params)
	}
	_, wrongErr := pgclient.Dial(addr, "alice", "wrong", "postgres")
	_, unknownErr := pgclient.Dial(addr, "ghost", "wrong", "postgres")
	for _, err := range []error{wrongErr, unknownErr} {
		pe, ok := err.(*pgclient.Error)
		if !ok || pe.Code != "28P01" {
			t.Fatalf("auth failure shape: %v", err)
		}
	}
	if _, err := pgclient.Dial(addr, "alice", "alice-pw", "nosuchdb"); err == nil {
		t.Fatal("unknown database accepted")
	}
	// Parameters: inference, text and binary.
	res, err := alice.QueryParams("SELECT title FROM docs WHERE id = $1", []*string{pgclient.Str("2")})
	if err != nil {
		t.Fatal(err)
	}
	expectText(t, res, "beta")
	if err := alice.Prepare("byid", "SELECT title, amount FROM docs WHERE id = $1", nil); err != nil {
		t.Fatal(err)
	}
	oids, fields, err := alice.DescribeStatement("byid")
	if err != nil || fmt.Sprint(oids) != "[20]" || len(fields) != 2 || fields[1].OID != 20 {
		t.Fatalf("describe: %v %v %v", oids, fields, err)
	}
	// Binary int8 param, binary results.
	alice.BindRaw("", "byid", [][]byte{binary.BigEndian.AppendUint64(nil, 4)}, []int16{1}, []int16{1})
	res, err = alice.Execute("", 0)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Rows[0][0]) != "epsilon" || binary.BigEndian.Uint64(res.Rows[0][1]) != 30 {
		t.Fatalf("binary round trip: %q %v", res.Rows[0][0], res.Rows[0][1])
	}
	// COPY out and in through the wire, policy enforced.
	res = query(t, alice, "COPY docs (id, title) TO STDOUT")
	if strings.Contains(string(res.CopyData), "CANARY") || !strings.Contains(string(res.CopyData), "alpha") {
		t.Fatalf("copy out: %q", res.CopyData)
	}
	app := dial(t, addr, "app", "app-pw")
	res, err = app.CopyIn("COPY docs (id, dept, title, amount) FROM STDIN",
		[]byte("10\teng\tcopied\t5\n11\teng\twith\\ttab\t6\n12\teng\t\\N\t7\n\\.\n"))
	if err != nil || res.Tag != "COPY 3" {
		t.Fatalf("copy in: %v %q", err, res.Tag)
	}
	expectText(t, query(t, alice, "SELECT title FROM docs WHERE id = 11"), "with\ttab")
	// COPY FROM with a WITH CHECK violation mid-file: zero rows.
	_, err = alice.CopyIn("COPY docs (id, dept, title) FROM STDIN",
		[]byte("20\teng\tok\n21\thr\tCANARY_NO\n22\teng\tafter\n"))
	if err == nil {
		t.Fatal("copy check violation accepted")
	}
	expectText(t, query(t, app, "SELECT count(*) FROM docs WHERE id >= 20"), "0")
	// Session facts drivers ask for.
	expectText(t, query(t, alice, "SELECT 1"), "1")
	if got := query(t, alice, "SELECT version()").Text()[0]; !strings.HasPrefix(got, "PostgreSQL 15.0") {
		t.Fatalf("version %q", got)
	}
	expectText(t, query(t, alice, "SHOW server_version_num"), "150000")
	expectText(t, query(t, alice, "SELECT current_database(), current_schema(), current_user"),
		"postgres|public|alice")
	// pg_type connect-path query shape.
	res = query(t, alice, "SELECT oid, typname FROM pg_catalog.pg_type WHERE typname = 'int8'")
	expectText(t, res, "20|int8")
	// DISCARD ALL clears prepared statements.
	query(t, alice, "DISCARD ALL")
	if err := alice.Prepare("byid", "SELECT 1", nil); err != nil {
		t.Fatalf("prepare after discard: %v", err)
	}
}

// Portal row limits, and resume-after-revocation abort.
func TestPortalLimitAndRevocation(t *testing.T) {
	db, _ := newDB(t)
	_, app := seed(t, db)
	addr := startServer(t, db, "scram")
	alice := dial(t, addr, "alice", "alice-pw")
	query(t, alice, "BEGIN")
	if err := alice.Prepare("q", "SELECT id FROM docs ORDER BY id", nil); err != nil {
		t.Fatal(err)
	}
	alice.Bind("portal", "q", nil)
	res, err := alice.Execute("portal", 1)
	if err != nil || !res.Suspended {
		t.Fatalf("first fetch: %+v %v", res, err)
	}
	expectText(t, res, "1")
	// Revoke while the portal is suspended: resume must abort, not dribble.
	execEngine(t, app, "REVOKE SELECT ON docs FROM alice")
	if _, err := alice.Execute("portal", 0); err == nil {
		t.Fatal("suspended portal resumed under new policy")
	} else if pe, ok := err.(*pgclient.Error); !ok || pe.Code != "42501" {
		t.Fatalf("portal abort shape: %v", err)
	}
	query(t, alice, "ROLLBACK")
}

// Composite-expression parameters must be described with the type the
// server will use (round-2 review: coalesce/abs/bool/CASE shapes).
func TestParamPropagation(t *testing.T) {
	db, _ := newDB(t)
	admin := engineSession(t, db, "admin")
	execEngine(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, active boolean); INSERT INTO t VALUES (1,true),(2,false)")
	addr := startServer(t, db, "trust")
	c := dial(t, addr, "admin", "")
	cases := []struct {
		query  string
		oids   string
		params []*string
	}{
		{"SELECT id FROM t WHERE id = coalesce($1, 0)", "[20]", []*string{pgclient.Str("1")}},
		{"SELECT id FROM t WHERE id = abs($1)", "[20]", []*string{pgclient.Str("-1")}},
		{"SELECT id FROM t WHERE $1 AND active", "[16]", []*string{pgclient.Str("true")}},
		{"SELECT id FROM t WHERE NOT $1", "[16]", []*string{pgclient.Str("false")}},
		{"SELECT CASE WHEN $1 THEN 1 ELSE 2 END", "[16]", []*string{pgclient.Str("true")}},
		{"SELECT id FROM t WHERE id = -$1", "[20]", []*string{pgclient.Str("-1")}},
		{"INSERT INTO t VALUES (coalesce($1, 7), true)", "[20]", []*string{pgclient.Str("7")}},
	}
	for i, tc := range cases {
		name := fmt.Sprintf("q%d", i)
		if err := c.Prepare(name, tc.query, nil); err != nil {
			t.Fatalf("%q prepare: %v", tc.query, err)
		}
		oids, _, err := c.DescribeStatement(name)
		if err != nil || fmt.Sprint(oids) != tc.oids {
			t.Fatalf("%q oids %v want %s (%v)", tc.query, oids, tc.oids, err)
		}
		c.Bind("", name, tc.params)
		if _, err := c.Execute("", 0); err != nil {
			t.Fatalf("%q execute: %v", tc.query, err)
		}
	}
	// Admin functions in any clause of a bare SELECT route lock-free
	// (never deadlock); inside DML they are binder-rejected.
	for _, src := range []string{
		"SELECT 1 ORDER BY pg_promote()",
		"SELECT 1 GROUP BY pg_promote()",
	} {
		if _, err := c.Query(src); err != nil {
			t.Fatalf("%q: %v", src, err)
		}
	}
	if _, err := c.Query("INSERT INTO t SELECT 31, pg_promote()"); err == nil {
		t.Fatal("admin function inside INSERT..SELECT accepted")
	}
	expectText(t, query(t, c, "SELECT 1"), "1") // server still alive
}
