package wire

import (
	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
	"strings"
)

func (c *conn) messageLoop() {
	for {
		typ, payload, err := readMessage(c.r)
		if err != nil {
			return // EOF or framing violation: close, txn rolls back
		}
		if c.skipSync {
			// Extended-protocol error recovery: discard until Sync, but
			// still honor Flush or a client waiting on it deadlocks.
			switch typ {
			case 'S':
				c.skipSync = false
				c.sync()
			case 'H':
				c.w.flush()
			case 'X':
				return
			}
			continue
		}
		switch typ {
		case 'Q':
			b := &buffer{data: payload}
			c.simpleQuery(b.cstring())
		case 'P':
			c.extended(c.parse(payload))
		case 'B':
			c.extended(c.bind(payload))
		case 'D':
			c.extended(c.describe(payload))
		case 'E':
			c.extended(c.execute(payload))
		case 'C':
			c.extended(c.closeMsg(payload))
		case 'H':
			c.w.flush()
		case 'S':
			c.sync()
		case 'F':
			c.extended(pgerr.Unsupported("FunctionCall (fast-path)"))
		case 'X':
			return
		case 'd', 'c', 'f', 'p':
			// Copy/password data outside its phase: protocol violation,
			// but recoverable at Sync.
			c.extended(pgerr.New(pgerr.ProtocolViolation, "unexpected message %q", typ))
		default:
			c.fatal(pgerr.New(pgerr.ProtocolViolation, "unknown frontend message %q", typ))
			return
		}
	}
}

// extended sends an error and enters skip-until-Sync.
func (c *conn) extended(err error) {
	if err != nil {
		// Any extended-protocol error aborts the transaction state:
		// implicit batches roll back whole, explicit txns go to E.
		// (Engine statement errors already did this; Bind/Describe/portal
		// errors reach here first.)
		c.session.AbortOnError()
		c.w.sendError("ERROR", err)
		c.skipSync = true
	}
}

// sync is the implicit-transaction boundary.
func (c *conn) sync() {
	ctx, done := c.server.stmtContext(c)
	err := c.session.EndCycle(ctx)
	done()
	if err != nil {
		c.w.sendError("ERROR", err)
	}
	// Portals die at transaction end.
	if c.session.TxnStatus() == 'I' {
		c.portals = map[string]*portal{}
	}
	c.sendParameterStatus(false)
	c.ready()
	c.w.flush()
}

func (c *conn) simpleQuery(src string) {
	stmts, err := sql.ParseAll(src)
	if err != nil {
		c.session.AbortOnError()
		c.w.sendError("ERROR", err)
		c.ready()
		c.w.flush()
		return
	}
	if len(stmts) == 0 {
		c.w.begin('I').send()
		c.ready()
		c.w.flush()
		return
	}
	for _, stmt := range stmts {
		if err := c.runSimpleStatement(stmt); err != nil {
			if c.session.TxnStatus() == 'I' {
				c.portals = map[string]*portal{}
			}
			c.w.sendError("ERROR", err)
			c.sendParameterStatus(false)
			c.ready()
			c.w.flush()
			return
		}
	}
	ctx, done := c.server.stmtContext(c)
	err = c.session.EndCycle(ctx)
	done()
	if err != nil {
		c.w.sendError("ERROR", err)
	}
	if c.session.TxnStatus() == 'I' {
		c.portals = map[string]*portal{}
	}
	c.sendParameterStatus(false)
	c.ready()
	c.w.flush()
}

func (c *conn) runSimpleStatement(stmt sql.Statement) error {
	if hasAnyParam(stmt) {
		c.session.AbortOnError()
		return pgerr.New(pgerr.UndefinedParameter, "there is no parameter $1")
	}
	ctx, done := c.server.stmtContext(c)
	defer done()
	if cp, ok := stmt.(*sql.Copy); ok && !cp.To {
		res, err := c.copyIn(ctx, cp)
		if err != nil {
			return err
		}
		c.sendResult(res, nil, true)
		return nil
	}
	res, err := c.session.Exec(ctx, stmt, nil)
	if err != nil {
		return err
	}
	c.sendResult(res, nil, true)
	return nil
}

// hasAnyParam detects $n in simple query (42P02). DML/select only in
// practice; the parser keeps params inside expressions.
func hasAnyParam(stmt sql.Statement) bool {
	found := false
	// The engine evaluator also raises 42P02 for missing params; this early
	// check only needs the common shapes.
	switch st := stmt.(type) {
	case *sql.Select:
		for _, t := range st.Targets {
			found = found || exprHasParam(t.Expr)
		}
		found = found || exprHasParam(st.Where) || exprHasParam(st.Limit) || exprHasParam(st.Offset)
	case *sql.Insert:
		for _, row := range st.Rows {
			for _, e := range row {
				found = found || exprHasParam(e)
			}
		}
	case *sql.Update:
		found = exprHasParam(st.Where)
		for _, s := range st.Set {
			found = found || exprHasParam(s.Expr)
		}
	case *sql.Delete:
		found = exprHasParam(st.Where)
	}
	return found
}

func exprHasParam(e sql.Expr) bool {
	if e == nil {
		return false
	}
	found := false
	var rec func(sql.Expr)
	rec = func(x sql.Expr) {
		if x == nil || found {
			return
		}
		switch x := x.(type) {
		case *sql.Param:
			found = true
		case *sql.Unary:
			rec(x.X)
		case *sql.Binary:
			rec(x.L)
			rec(x.R)
		case *sql.IsNull:
			rec(x.X)
		case *sql.IsBool:
			rec(x.X)
		case *sql.Cast:
			rec(x.X)
		case *sql.In:
			rec(x.X)
			for _, i := range x.List {
				rec(i)
			}
		case *sql.Between:
			rec(x.X)
			rec(x.Lo)
			rec(x.Hi)
		case *sql.Like:
			rec(x.X)
			rec(x.Pattern)
		case *sql.FuncCall:
			for _, a := range x.Args {
				rec(a)
			}
		case *sql.Case:
			rec(x.Operand)
			for _, w := range x.Whens {
				rec(w.Cond)
				rec(w.Result)
			}
			rec(x.Else)
		}
	}
	rec(e)
	return found
}

// sendResult emits notices, optional RowDescription, rows, and
// CommandComplete — or the CopyOut subprotocol.
func (c *conn) sendResult(res *engine.Result, formats []int16, describe bool) {
	for _, n := range res.Notices {
		if c.noticeVisible(n.Severity) {
			c.w.sendNotice(n.Severity, n.Code, n.Message)
		}
	}
	if res.CopyOut != nil {
		c.sendCopyOut(res)
		return
	}
	if describe && res.Fields != nil {
		c.sendRowDescription(res.Fields, formats)
	}
	for _, row := range res.Rows {
		c.sendDataRow(row, formats)
	}
	c.w.begin('C').cstring(res.Tag).send()
}

func formatFor(formats []int16, i int) int16 {
	if len(formats) == 0 {
		return 0
	}
	if len(formats) == 1 {
		return formats[0]
	}
	if i < len(formats) {
		return formats[i]
	}
	return 0
}

func (c *conn) sendRowDescription(fields []engine.Field, formats []int16) {
	c.w.begin('T').int16(int16(len(fields)))
	for i, f := range fields {
		c.w.cstring(f.Name)
		c.w.int32(0) // table OID: 0 stops JDBC catalog probing
		c.w.int16(0) // attribute number
		c.w.int32(int32(f.Type.OID()))
		c.w.int16(f.Type.Size())
		c.w.int32(-1) // type modifier
		c.w.int16(formatFor(formats, i))
	}
	c.w.send()
}

func (c *conn) sendDataRow(row []types.Value, formats []int16) {
	c.w.begin('D').int16(int16(len(row)))
	for i, v := range row {
		if v.IsNull() {
			c.w.int32(-1)
			continue
		}
		data := encodeValue(v, formatFor(formats, i))
		c.w.int32(int32(len(data))).bytes(data)
	}
	c.w.send()
}

func (c *conn) noticeVisible(severity string) bool {
	level, _ := c.session.GUC("client_min_messages")
	rank := map[string]int{"debug": 0, "log": 1, "info": 2, "notice": 3, "warning": 4, "error": 5}
	min, ok := rank[strings.ToLower(level)]
	if !ok {
		min = 3
	}
	return rank[strings.ToLower(severity)] >= min
}
