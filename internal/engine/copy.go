package engine

import (
	"context"
	"fmt"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// COPY goes through scan() and stageInserts() like everything else: exports
// are SELECTs with different framing, imports are INSERTs with different
// framing. There is no bulk path around policy.

func copyColumns(schema *TableSchema, names []string) ([]*Column, error) {
	if names == nil {
		var out []*Column
		for i := range schema.Columns {
			out = append(out, &schema.Columns[i])
		}
		return out, nil
	}
	var out []*Column
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			return nil, pgerr.New(pgerr.DuplicateColumn, "column %q specified more than once", name)
		}
		seen[name] = true
		col := schema.columnByName(name)
		if col == nil {
			return nil, pgerr.New(pgerr.UndefinedColumn, "column %q of relation %q does not exist", name, schema.Name)
		}
		out = append(out, col)
	}
	return out, nil
}

func copyFormat(st *sql.Copy, columns int) *CopyFormat {
	f := &CopyFormat{Delimiter: '\t', NullText: `\N`, Columns: columns, Binary: st.Binary}
	if st.Delimiter != 0 {
		f.Delimiter = st.Delimiter
	}
	if st.NullSet {
		f.NullText = st.NullText
	}
	return f
}

func runCopyTo(sc *stmtCtx, st *sql.Copy) (*Result, *auditInfo, error) {
	schema, err := resolveTable(sc.catalog, st.Table)
	if err != nil {
		return nil, &auditInfo{kind: "copy_to"}, err
	}
	info := &auditInfo{kind: "copy_to", tables: []uint64{schema.ID}, skip: schema.Virtual != ""}
	cols, err := copyColumns(schema, st.Columns)
	if err != nil {
		return nil, info, err
	}
	colIDs := map[uint64]bool{}
	for _, c := range cols {
		colIDs[c.ID] = true
	}
	if err := sc.authorizeColumns(schema, colIDs, "SELECT"); err != nil {
		return nil, info, err
	}
	rows, _, err := sc.scan(schema, 0, 1, "SELECT", nil, false)
	if err != nil {
		return nil, info, err
	}
	out := make([][]types.Value, len(rows))
	for i, row := range rows {
		vals := make([]types.Value, len(cols))
		for j, col := range cols {
			vals[j] = colValue(row.values, col)
		}
		out[i] = vals
	}
	info.rows = int64(len(out))
	return &Result{
		Rows: out, Tag: fmt.Sprintf("COPY %d", len(out)),
		CopyOut: withTypes(copyFormat(st, len(cols)), cols),
	}, info, nil
}

// CopyIn is one COPY FROM STDIN in progress. Rows buffer in memory and stage
// atomically at Finish: a WITH CHECK violation mid-file means zero rows.
type CopyIn struct {
	session *Session
	sc      *stmtCtx
	plan    *insertPlan
	filter  *rlsFilter
	built   [][]types.Value
	Format  *CopyFormat
}

// BeginCopyIn authorizes and captures the statement snapshot before the
// client sends any data.
func (s *Session) BeginCopyIn(ctx context.Context, st *sql.Copy) (*CopyIn, error) {
	if err := s.db.checkPoison(); err != nil {
		return nil, err
	}
	if s.txn != nil && s.txn.explicit && s.txn.aborted {
		return nil, pgerr.New(pgerr.FailedSQLTransaction,
			"current transaction is aborted, commands ignored until end of transaction block")
	}
	if err := s.db.replicaReadGate(); err != nil {
		return nil, err
	}
	txn := s.ensureTxn(false)
	txn.started = true
	if txn.readOnly {
		s.statementFailed()
		return nil, pgerr.New(pgerr.ReadOnlySQLTransaction, "cannot execute COPY in a read-only transaction")
	}
	s.db.mu.RLock()
	defer s.db.mu.RUnlock()
	policy := s.db.policy.Load()
	actor := policy.actor(s.principalID)
	if actor == nil {
		s.statementFailed()
		return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
	}
	var snapshot uint64
	if txn.isolation == "read committed" {
		snapshot = s.db.visibleSeq
	} else {
		if txn.snapshot == nil {
			v := s.db.visibleSeq
			txn.snapshot = &v
			s.db.snapsMu.Lock()
			s.db.activeSnaps[v]++
			s.db.snapsMu.Unlock()
		}
		snapshot = *txn.snapshot
	}
	sc := &stmtCtx{
		ctx: ctx, db: s.db, session: s, actor: actor, policy: policy,
		snapshot: snapshot, catalog: s.db.catalogAt(snapshot),
		policyCache: map[string]*rlsFilter{},
	}
	schema, err := resolveTable(sc.catalog, st.Table)
	if err != nil {
		s.statementFailed()
		return nil, err
	}
	if schema.Virtual != "" {
		s.statementFailed()
		return nil, pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
	}
	cols, err := copyColumns(schema, st.Columns)
	if err != nil {
		s.statementFailed()
		return nil, err
	}
	colIDs := map[uint64]bool{}
	for _, c := range cols {
		colIDs[c.ID] = true
	}
	if err := sc.authorizeColumns(schema, colIDs, "INSERT"); err != nil {
		s.auditDirect(sc, &auditInfo{kind: "copy_from", tables: []uint64{schema.ID}}, err)
		s.statementFailed()
		return nil, err
	}
	if err := sc.beginWrite(); err != nil {
		s.statementFailed()
		return nil, err
	}
	defaults, err := bindDefaults(schema, newParamTypes(nil))
	if err != nil {
		s.statementFailed()
		return nil, err
	}
	checks, err := bindChecks(schema, newParamTypes(nil))
	if err != nil {
		s.statementFailed()
		return nil, err
	}
	filter, err := sc.rls(schema, 0, "INSERT")
	if err != nil {
		s.statementFailed()
		return nil, err
	}
	return &CopyIn{
		session: s, sc: sc, filter: filter, Format: withTypes(copyFormat(st, len(cols)), cols),
		plan: &insertPlan{schema: schema, columns: cols, defaults: defaults, checks: checks},
	}, nil
}

// AddRow takes one decoded COPY line: nil field = NULL.
func (c *CopyIn) AddRow(fields []*string) error {
	if len(fields) != len(c.plan.columns) {
		return pgerr.New("22P04", "extra data after last expected column")
	}
	supplied := map[uint64]types.Value{}
	for i, col := range c.plan.columns {
		if fields[i] == nil {
			supplied[col.ID] = types.Null
			continue
		}
		v, err := types.ParseText(*fields[i], col.Type)
		if err != nil {
			return err
		}
		supplied[col.ID] = v
	}
	row, err := c.sc.buildInsertRow(c.plan, supplied)
	if err != nil {
		return err
	}
	ok, err := c.filter.allows(c.sc.env([]rowData{{values: row, present: true}}), c.filter.check)
	if err != nil {
		return err
	}
	if !ok {
		return rlsCheckError(c.plan.schema)
	}
	c.built = append(c.built, row)
	if len(c.built) > c.sc.db.opts.MaxRows {
		return pgerr.New("54000", "statement materialization exceeds %d rows", c.sc.db.opts.MaxRows)
	}
	return nil
}

// Finish stages every row or none, and buffers the audit entry in the txn.
func (c *CopyIn) Finish() (*Result, error) {
	s := c.session
	s.db.mu.RLock()
	for _, row := range c.built {
		if err := c.sc.checkForeignKeys(c.plan.schema, row, c.built...); err != nil {
			s.db.mu.RUnlock()
			s.auditDirect(c.sc, &auditInfo{kind: "copy_from", tables: []uint64{c.plan.schema.ID}}, err)
			s.statementFailed()
			return nil, err
		}
	}
	info := &auditInfo{kind: "copy_from", tables: []uint64{c.plan.schema.ID}, write: true}
	res, info, err := c.sc.stageInserts(c.plan.schema, c.built, nil, info, "COPY %d")
	s.db.mu.RUnlock()
	if err != nil {
		s.auditDirect(c.sc, info, err)
		s.statementFailed()
		return nil, err
	}
	s.txn.audit = append(s.txn.audit, s.auditEntry(c.sc, info, nil))
	res.PolicyVersion = c.sc.policy.Version
	return res, nil
}

// Fail abandons the COPY (client CopyFail or a row error): zero rows, txn
// state per statement-failure rules.
func (c *CopyIn) Fail(err error) {
	c.session.auditDirect(c.sc, &auditInfo{kind: "copy_from", tables: []uint64{c.plan.schema.ID}}, err)
	c.session.statementFailed()
}

func withTypes(f *CopyFormat, cols []*Column) *CopyFormat {
	for _, c := range cols {
		f.Types = append(f.Types, c.Type)
	}
	return f
}

// AddValues is AddRow for binary COPY: values already decoded by the wire.
func (c *CopyIn) AddValues(values []types.Value) error {
	if len(values) != len(c.plan.columns) {
		return pgerr.New("22P04", "extra data after last expected column")
	}
	supplied := map[uint64]types.Value{}
	for i, col := range c.plan.columns {
		supplied[col.ID] = values[i]
	}
	row, err := c.sc.buildInsertRow(c.plan, supplied)
	if err != nil {
		return err
	}
	ok, err := c.filter.allows(c.sc.env([]rowData{{values: row, present: true}}), c.filter.check)
	if err != nil {
		return err
	}
	if !ok {
		return rlsCheckError(c.plan.schema)
	}
	c.built = append(c.built, row)
	if len(c.built) > c.sc.db.opts.MaxRows {
		return pgerr.New("54000", "statement materialization exceeds %d rows", c.sc.db.opts.MaxRows)
	}
	return nil
}
