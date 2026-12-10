package wire

import (
	"fmt"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Extended protocol. The semantics that matter:
//   - Parse analyzes (names, parameter inference) but checks no privileges;
//   - Bind converts parameters but captures no snapshot or policy — that is
//     first Execute, so a revocation between Bind and Execute is honored;
//   - any error discards messages until Sync;
//   - the implicit transaction spans until Sync, not per Execute.

func (c *conn) parse(payload []byte) error {
	b := &buffer{data: payload}
	name := b.cstring()
	query := b.cstring()
	nTypes := int(b.int16())
	var declared []types.Type
	var declaredOIDs []uint32
	for i := 0; i < nTypes; i++ {
		oid := uint32(b.int32())
		declaredOIDs = append(declaredOIDs, oid)
		declared = append(declared, types.FromOID(oid))
	}
	if b.err != nil || nTypes < 0 {
		return pgerr.New(pgerr.ProtocolViolation, "malformed Parse message")
	}
	for _, oid := range declaredOIDs {
		if oid == 1700 {
			return pgerr.Unsupported("numeric parameters (no numeric type in v1)")
		}
		if oid != 0 && oid != 705 && types.FromOID(oid) == types.TypeUnknown {
			return pgerr.Unsupported(fmt.Sprintf("parameter type OID %d", oid))
		}
	}
	stmt, err := sql.ParseOne(query)
	if err != nil {
		c.session.AbortOnError()
		return err
	}
	if c.session.TxnStatus() == 'E' {
		switch stmt.(type) {
		case *sql.Commit, *sql.Rollback, *sql.RollbackTo, nil:
		default:
			return pgerr.New(pgerr.FailedSQLTransaction,
				"current transaction is aborted, commands ignored until end of transaction block")
		}
	}
	if stmt == nil {
		// Empty prepared statement is legal.
		prep, err := c.session.PrepareEmpty(name)
		_ = prep
		if err != nil {
			return err
		}
		c.w.begin('1').send()
		return nil
	}
	if _, err := c.session.Prepare(name, stmt, declared); err != nil {
		c.session.AbortOnError()
		return err
	}
	c.w.begin('1').send()
	return nil
}

func (c *conn) bind(payload []byte) error {
	b := &buffer{data: payload}
	portalName := b.cstring()
	stmtName := b.cstring()
	nFormats := int(b.int16())
	var formats []int16
	for i := 0; i < nFormats; i++ {
		formats = append(formats, b.int16())
	}
	nParams := int(b.int16())
	var rawParams [][]byte
	for i := 0; i < nParams; i++ {
		n := b.int32()
		if n == -1 {
			rawParams = append(rawParams, nil)
		} else if n < 0 {
			return pgerr.New(pgerr.ProtocolViolation, "invalid parameter length %d", n)
		} else {
			rawParams = append(rawParams, b.bytes(int(n)))
		}
	}
	nResultFormats := int(b.int16())
	var resultFormats []int16
	for i := 0; i < nResultFormats; i++ {
		resultFormats = append(resultFormats, b.int16())
	}
	if b.err != nil || nFormats < 0 || nParams < 0 || nResultFormats < 0 {
		return pgerr.New(pgerr.ProtocolViolation, "malformed Bind message")
	}
	prep, err := c.session.PreparedByName(stmtName)
	if err != nil {
		return err
	}
	if err := c.session.RefreshPrepared(prep); err != nil {
		return err
	}
	if portalName != "" {
		if old, exists := c.portals[portalName]; exists && old.txnGen == c.session.TxnGeneration() && c.portalAlive(old) {
			return pgerr.New(pgerr.DuplicateCursor, "cursor %q already exists", portalName)
		}
	}
	for _, f := range append(formats, resultFormats...) {
		if f != 0 && f != 1 {
			return pgerr.New(pgerr.ProtocolViolation, "unknown format code %d", f)
		}
	}
	paramTypes := prep.ParamTypes()
	if len(rawParams) != len(paramTypes) {
		return pgerr.New(pgerr.ProtocolViolation,
			"bind message supplies %d parameters, but prepared statement %q requires %d",
			len(rawParams), stmtName, len(paramTypes))
	}
	if len(formats) > 1 && len(formats) != len(rawParams) {
		return pgerr.New(pgerr.ProtocolViolation, "bind message has %d parameter formats for %d parameters",
			len(formats), len(rawParams))
	}
	params := make([]types.Value, len(rawParams))
	for i, raw := range rawParams {
		if raw == nil {
			params[i] = types.Null
			continue
		}
		v, err := decodeParam(raw, formatFor(formats, i), paramTypes[i])
		if err != nil {
			return err
		}
		params[i] = v
	}
	c.portals[portalName] = &portal{prep: prep, params: params, resultFormats: resultFormats, txnGen: c.session.TxnGeneration()}
	c.w.begin('2').send()
	return nil
}

func (c *conn) describe(payload []byte) error {
	b := &buffer{data: payload}
	kind := b.byte()
	name := b.cstring()
	if b.err != nil {
		return pgerr.New(pgerr.ProtocolViolation, "malformed Describe message")
	}
	switch kind {
	case 'S':
		prep, err := c.session.PreparedByName(name)
		if err != nil {
			return err
		}
		if err := c.session.RefreshPrepared(prep); err != nil {
			return err
		}
		c.w.begin('t').int16(int16(len(prep.ParamTypes())))
		for _, t := range prep.ParamTypes() {
			c.w.int32(int32(t.OID()))
		}
		c.w.send()
		if prep.Fields() == nil {
			c.w.begin('n').send()
		} else {
			c.sendRowDescription(prep.Fields(), nil) // formats always 0 here
		}
		return nil
	case 'P':
		p := c.portals[name]
		if p == nil || p.txnGen != c.session.TxnGeneration() || !c.portalAlive(p) {
			return pgerr.New(pgerr.InvalidCursorName, "cursor %q does not exist", name)
		}
		if p.prep.Fields() == nil {
			c.w.begin('n').send()
		} else {
			c.sendRowDescription(p.prep.Fields(), p.resultFormats)
		}
		return nil
	}
	return pgerr.New(pgerr.ProtocolViolation, "invalid Describe kind %q", kind)
}

func (c *conn) execute(payload []byte) error {
	b := &buffer{data: payload}
	name := b.cstring()
	maxRows := b.int32()
	if b.err != nil {
		return pgerr.New(pgerr.ProtocolViolation, "malformed Execute message")
	}
	p := c.portals[name]
	if p == nil || p.txnGen != c.session.TxnGeneration() || !c.portalAlive(p) {
		delete(c.portals, name)
		return pgerr.New(pgerr.InvalidCursorName, "cursor %q does not exist", name)
	}
	if p.result != nil && c.session.TxnAborted() {
		return pgerr.New(pgerr.FailedSQLTransaction,
			"current transaction is aborted, commands ignored until end of transaction block")
	}
	if _, isSelect := p.prep.Stmt.(*sql.Select); !isSelect {
		maxRows = 0 // PostgreSQL ignores the count for non-SELECT
	}
	if p.prep.Stmt == nil {
		c.w.begin('I').send()
		return nil
	}
	if p.done {
		return pgerr.New(pgerr.ObjectNotInPrereqState, "cursor %q has already completed", name)
	}
	if p.result == nil {
		p.spStack = c.session.SavepointStack()
		p.spStamped = true
		// First Execute: snapshot and policy are captured now.
		ctx, done := c.server.stmtContext(c)
		var res *engine.Result
		var err error
		if cp, ok := p.prep.Stmt.(*sql.Copy); ok && !cp.To {
			res, err = c.copyIn(ctx, cp)
			done()
			if err != nil {
				return err
			}
			p.done = true
			c.w.begin('C').cstring(res.Tag).send()
			return nil
		}
		res, err = c.session.ExecPrepared(ctx, p.prep, p.params)
		done()
		if err != nil {
			return err
		}
		p.result = res
		p.policyVersion = res.PolicyVersion
		for _, n := range res.Notices {
			if c.noticeVisible(n.Severity) {
				c.w.sendNotice(n.Severity, n.Code, n.Message)
			}
		}
		if res.CopyOut != nil {
			p.done = true
			c.sendCopyOut(res)
			return nil
		}
	} else if v := c.server.db.Policy().Version; v != p.policyVersion {
		// A suspended portal materialized rows under an older policy.
		// Dribbling them out after a revocation ack would break the bound
		// in spirit; abort the portal instead (fail closed, testable).
		p.done = true
		c.session.AbortOnError()
		return pgerr.New(pgerr.InsufficientPrivilege,
			"cursor aborted: policy version changed from %d to %d since it was executed", p.policyVersion, v)
	}
	rows := p.result.Rows
	end := len(rows)
	if maxRows > 0 && p.offset+int(maxRows) < end {
		end = p.offset + int(maxRows)
	}
	sent := 0
	for ; p.offset < end; p.offset++ {
		c.sendDataRow(rows[p.offset], p.resultFormats)
		sent++
	}
	if p.offset < len(rows) {
		c.w.begin('s').send() // PortalSuspended
		return nil
	}
	p.done = true
	// SELECT n counts rows in this Execute, not the portal total. Other
	// tags (INSERT 0 n, UPDATE n) count affected rows and stay whole.
	tag := p.result.Tag
	if strings.HasPrefix(tag, "SELECT ") {
		tag = fmt.Sprintf("SELECT %d", sent)
	}
	c.w.begin('C').cstring(tag).send()
	return nil
}

func (c *conn) closeMsg(payload []byte) error {
	b := &buffer{data: payload}
	kind := b.byte()
	name := b.cstring()
	if b.err != nil {
		return pgerr.New(pgerr.ProtocolViolation, "malformed Close message")
	}
	switch kind {
	case 'S':
		c.session.ClosePrepared(name)
	case 'P':
		delete(c.portals, name)
	default:
		return pgerr.New(pgerr.ProtocolViolation, "invalid Close kind %q", kind)
	}
	c.w.begin('3').send() // nonexistent is success, as PostgreSQL
	return nil
}

func (c *conn) portalAlive(p *portal) bool {
	if !p.spStamped {
		return true
	}
	for _, id := range p.spStack {
		if !c.session.SavepointAlive(id) {
			return false
		}
	}
	return true
}
