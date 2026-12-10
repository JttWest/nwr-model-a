package engine

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// DML materializes its target rows through scan() before staging anything
// (the Halloween problem, and INSERT INTO t SELECT FROM t), validates the
// whole statement, and only then stages writes: a statement that fails
// halfway changes nothing, in or out of a transaction.

type insertPlan struct {
	schema    *TableSchema
	columns   []*Column
	rows      [][]*bound
	source    *selectPlan
	defaults  map[uint64]*bound
	checks    []*bound
	returning []targetPlan
	retRefs   map[uint64]bool
	conflict  *conflictPlan
	fields    []Field
}

type updatePlan struct {
	schema    *TableSchema
	where     *bound
	setCols   []*Column
	setExprs  []*bound
	defaults  map[uint64]*bound
	checks    []*bound
	returning []targetPlan
	refs      map[uint64]bool
	fields    []Field
}

type deletePlan struct {
	schema    *TableSchema
	where     *bound
	returning []targetPlan
	refs      map[uint64]bool
	fields    []Field
}

func bindDefaults(schema *TableSchema, params *paramTypes) (map[uint64]*bound, error) {
	out := map[uint64]*bound{}
	b := &binder{params: params}
	for i := range schema.Columns {
		col := &schema.Columns[i]
		if col.Default == "" {
			continue
		}
		expr, err := sql.ParseExprText(col.Default)
		if err != nil {
			return nil, fmt.Errorf("engine: stored default for %s.%s: %w", schema.Name, col.Name, err)
		}
		n, err := b.bind(expr, col.Type)
		if err != nil {
			return nil, err
		}
		out[col.ID] = n
	}
	return out, nil
}

func bindReturning(schema *TableSchema, alias string, targets []sql.Target,
	params *paramTypes, refs map[uint64]map[uint64]bool) ([]targetPlan, []Field, error) {
	if targets == nil {
		return nil, nil, nil
	}
	b := &binder{scope: []scopeEntry{{alias: alias, schema: schema}}, params: params, refs: refs}
	var out []targetPlan
	for _, t := range targets {
		if t.Star {
			if t.StarQualifier != "" && t.StarQualifier != alias {
				return nil, nil, pgerr.New(pgerr.UndefinedTable, "missing FROM-clause entry for table %q", t.StarQualifier)
			}
			for j := range schema.Columns {
				col := &schema.Columns[j]
				b.ref(schema.ID, col.ID)
				out = append(out, targetPlan{
					&bound{kind: bColumn, table: 0, col: col, tableID: schema.ID, typ: col.Type},
					Field{col.Name, col.Type},
				})
			}
			continue
		}
		n, err := b.bind(t.Expr, types.TypeUnknown)
		if err != nil {
			return nil, nil, err
		}
		name := t.Alias
		if name == "" {
			name = exprName(t.Expr)
		}
		out = append(out, targetPlan{n, Field{name, fieldType(n)}})
	}
	return out, targetFields(out), nil
}

// checkRowShape enforces NOT NULL and varchar length on a full-width row.
func checkRowShape(schema *TableSchema, values []types.Value) error {
	for i := range schema.Columns {
		col := &schema.Columns[i]
		v := colValue(values, col)
		if v.IsNull() && col.NotNull {
			return pgerr.New(pgerr.NotNullViolation,
				"null value in column %q of relation %q violates not-null constraint", col.Name, schema.Name)
		}
		if col.VarcharLen > 0 && v.Kind == types.KindText &&
			utf8.RuneCountInString(strings.TrimRight(v.S, " ")) > col.VarcharLen {
			return pgerr.New(pgerr.StringTooLong, "value too long for type character varying(%d)", col.VarcharLen)
		}
	}
	return nil
}

// fullWidth expands a stored row to the schema's physical width, answering
// Fill for slots that postdate it.
func fullWidth(schema *TableSchema, values []types.Value) []types.Value {
	out := make([]types.Value, schema.NextPhys)
	for i := range out {
		out[i] = types.Null
	}
	copy(out, values)
	for i := range schema.Columns {
		col := &schema.Columns[i]
		if col.Phys >= len(values) && col.Fill != nil {
			out[col.Phys] = *col.Fill
		}
	}
	return out
}

// assignValue is assignment cast keyed on untyped-ness: untyped literals
// and numeric widening coerce; a typed int into a text column is 42804,
// and stored text into int never echoes the value.
func assignValue(v types.Value, n *bound, target types.Type) (types.Value, error) {
	if v.IsNull() || v.Type() == target {
		return v, nil
	}
	if n != nil && n.untyped {
		return types.Coerce(v, target)
	}
	if (v.Kind == types.KindInt || v.Kind == types.KindFloat) &&
		(target == types.TypeInt || target == types.TypeFloat) {
		return types.Coerce(v, target)
	}
	if n == nil && v.Kind == types.KindText {
		// INSERT..SELECT typed text: parse without echoing
		out, err := types.Coerce(v, target)
		if err != nil {
			return types.Null, pgerr.New(pgerr.InvalidTextRepr, "invalid input syntax for type %s", target)
		}
		return out, nil
	}
	return types.Null, pgerr.New(pgerr.DatatypeMismatch,
		"column is of type %s but expression is of type %s", target, v.Type())
}

func rlsCheckError(schema *TableSchema) error {
	return pgerr.New(pgerr.InsufficientPrivilege,
		"new row violates row-level security policy for table %q", schema.Name)
}

func planInsertStmt(catalog *Catalog, st *sql.Insert, params *paramTypes) (*insertPlan, error) {
	schema, err := resolveTable(catalog, st.Table)
	if err != nil {
		return nil, err
	}
	if schema.Virtual != "" {
		return nil, pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
	}
	plan := &insertPlan{schema: schema}
	if st.Columns == nil {
		for i := range schema.Columns {
			plan.columns = append(plan.columns, &schema.Columns[i])
		}
	} else {
		seen := map[string]bool{}
		for _, name := range st.Columns {
			col := schema.columnByName(name)
			if col == nil {
				return nil, pgerr.New(pgerr.UndefinedColumn, "column %q of relation %q does not exist", name, schema.Name)
			}
			if seen[name] {
				return nil, pgerr.New(pgerr.DuplicateColumn, "column %q specified more than once", name)
			}
			seen[name] = true
			plan.columns = append(plan.columns, col)
		}
	}
	if plan.defaults, err = bindDefaults(schema, params); err != nil {
		return nil, err
	}
	if plan.checks, err = bindChecks(schema, params); err != nil {
		return nil, err
	}
	b := &binder{params: params, catalog: catalog}
	switch {
	case st.DefaultValues:
		plan.rows = [][]*bound{nil}
		plan.columns = nil
	case st.Select != nil:
		sel, err := planSelectStmt(catalog, st.Select, params)
		if err != nil {
			return nil, err
		}
		if len(sel.fields) != len(plan.columns) {
			return nil, pgerr.New("42601", "INSERT has more %s than target columns",
				map[bool]string{true: "expressions", false: "target columns"}[len(sel.fields) > len(plan.columns)])
		}
		plan.source = sel
	default:
		for _, row := range st.Rows {
			if len(row) != len(plan.columns) {
				return nil, pgerr.New("42601", "INSERT has %d expressions for %d target columns", len(row), len(plan.columns))
			}
			var boundRow []*bound
			for i, e := range row {
				n, err := b.bind(e, plan.columns[i].Type)
				if err != nil {
					return nil, err
				}
				boundRow = append(boundRow, n)
			}
			plan.rows = append(plan.rows, boundRow)
		}
	}
	if st.OnConflict != nil {
		cp := &conflictPlan{doNothing: st.OnConflict.DoNothing}
		if st.OnConflict.Target != "" {
			cp.target = schema.columnByName(st.OnConflict.Target)
			if cp.target == nil {
				return nil, pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", st.OnConflict.Target)
			}
			unique := len(schema.PrimaryKey) == 1 && schema.PrimaryKey[0] == cp.target.ID
			for _, u := range schema.Uniques {
				if len(u) == 1 && u[0] == cp.target.ID {
					unique = true
				}
			}
			if !unique {
				return nil, pgerr.New(pgerr.InvalidTableDefinition,
					"there is no unique constraint matching the ON CONFLICT specification")
			}
		} else if !cp.doNothing {
			return nil, pgerr.New(pgerr.SyntaxError, "ON CONFLICT DO UPDATE requires a conflict target")
		}
		if len(st.OnConflict.Set) > 0 {
			conflictRefs := map[uint64]map[uint64]bool{}
			excludedSchema := schema.clone()
			excludedSchema.ID = 0 // EXCLUDED refs are not reads of the table
			b := &binder{scope: []scopeEntry{
				{alias: schema.Name, schema: schema},
				{alias: "excluded", schema: excludedSchema},
			}, params: params, catalog: catalog, refs: conflictRefs}
			cp.refs = conflictRefs
			for _, set := range st.OnConflict.Set {
				col := schema.columnByName(set.Column)
				if col == nil {
					return nil, pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", set.Column)
				}
				n, err := b.bind(set.Expr, col.Type)
				if err != nil {
					return nil, err
				}
				cp.setCols = append(cp.setCols, col)
				cp.setExprs = append(cp.setExprs, n)
			}
		}
		plan.conflict = cp
	}
	refs := map[uint64]map[uint64]bool{}
	plan.returning, plan.fields, err = bindReturning(schema, schema.Name, st.Returning, params, refs)
	plan.retRefs = refs[schema.ID]
	return plan, err
}

// buildInsertRow assembles a full-width row from supplied values (nil entry
// = DEFAULT), evaluating defaults in the statement environment.
func (sc *stmtCtx) buildInsertRow(plan *insertPlan, supplied map[uint64]types.Value) ([]types.Value, error) {
	values := make([]types.Value, plan.schema.NextPhys)
	for i := range values {
		values[i] = types.Null
	}
	for i := range plan.schema.Columns {
		col := &plan.schema.Columns[i]
		if v, ok := supplied[col.ID]; ok {
			values[col.Phys] = v
			continue
		}
		if def := plan.defaults[col.ID]; def != nil {
			v, err := sc.env(nil).eval(def)
			if err != nil {
				return nil, err
			}
			if v, err = types.Coerce(v, col.Type); err != nil {
				return nil, err
			}
			values[col.Phys] = v
		}
	}
	if err := checkRowShape(plan.schema, values); err != nil {
		return nil, err
	}
	if err := sc.checkConstraints(plan.schema, plan.checks, values); err != nil {
		return nil, err
	}
	return values, nil
}

func runInsert(sc *stmtCtx, st *sql.Insert, prep *Prepared) (*Result, *auditInfo, error) {
	planned, err := cachedOrPlan(sc, prep, func() (any, error) {
		return planInsertStmt(sc.catalog, st, paramTypesFor(sc, prep))
	})
	if err != nil {
		return nil, &auditInfo{kind: "insert"}, err
	}
	plan := planned.(*insertPlan)
	info := &auditInfo{kind: "insert", tables: []uint64{plan.schema.ID}, write: true}
	if plan.source != nil {
		info.tables = append(info.tables, plan.source.allTables()...)
	}
	for _, row := range plan.rows {
		info.tables = append(info.tables, boundSubTables(row...)...)
	}
	if plan.conflict != nil {
		info.tables = append(info.tables, boundSubTables(plan.conflict.setExprs...)...)
	}
	colIDs := map[uint64]bool{}
	for _, c := range plan.columns {
		colIDs[c.ID] = true
	}
	if err := sc.authorizeColumns(plan.schema, colIDs, "INSERT"); err != nil {
		return nil, info, err
	}
	if plan.conflict != nil && !plan.conflict.doNothing {
		setIDs := map[uint64]bool{}
		for _, c := range plan.conflict.setCols {
			setIDs[c.ID] = true
		}
		if err := sc.authorizeColumns(plan.schema, setIDs, "UPDATE"); err != nil {
			return nil, info, err
		}
		// Columns read from the existing row (not EXCLUDED) need SELECT.
		if refs := plan.conflict.refs[plan.schema.ID]; len(refs) > 0 {
			if err := sc.authorizeColumns(plan.schema, refs, "SELECT"); err != nil {
				return nil, info, err
			}
		}
		if plan.conflict.target != nil {
			if err := sc.authorizeColumns(plan.schema, map[uint64]bool{plan.conflict.target.ID: true}, "SELECT"); err != nil {
				return nil, info, err
			}
		}
	}
	if plan.returning != nil && len(plan.retRefs) > 0 {
		if err := sc.authorizeColumns(plan.schema, plan.retRefs, "SELECT"); err != nil {
			return nil, info, err
		}
	}
	if err := sc.beginWrite(); err != nil {
		return nil, info, err
	}
	// Source rows, fully materialized before anything is staged.
	var source [][]types.Value
	if plan.source != nil {
		res, _, err := runSelect(sc, plan.source)
		if err != nil {
			return nil, info, err
		}
		source = res.Rows
	} else {
		for _, row := range plan.rows {
			var vals []types.Value
			for _, n := range row {
				if n.kind == bDefault {
					vals = append(vals, types.Value{Kind: types.KindNull}) // marker below
					continue
				}
				v, err := sc.env(nil).eval(n)
				if err != nil {
					return nil, info, err
				}
				vals = append(vals, v)
			}
			source = append(source, vals)
		}
	}
	filter, err := sc.rls(plan.schema, 0, "INSERT")
	if err != nil {
		return nil, info, err
	}
	if len(source) > sc.db.opts.MaxRows {
		return nil, info, pgerr.New("54000", "statement materialization exceeds %d rows", sc.db.opts.MaxRows)
	}
	var built [][]types.Value
	for r, vals := range source {
		supplied := map[uint64]types.Value{}
		for i, col := range plan.columns {
			if plan.source == nil && plan.rows[r][i].kind == bDefault {
				continue
			}
			var node *bound
			if plan.source == nil && r < len(plan.rows) && i < len(plan.rows[r]) {
				node = plan.rows[r][i]
			}
			v, err := assignValue(vals[i], node, col.Type)
			if err != nil {
				return nil, info, err
			}
			supplied[col.ID] = v
		}
		row, err := sc.buildInsertRow(plan, supplied)
		if err != nil {
			return nil, info, err
		}
		env := sc.env([]rowData{{values: row, present: true}})
		ok, err := filter.allows(env, filter.check)
		if err != nil {
			return nil, info, err
		}
		if !ok {
			return nil, info, rlsCheckError(plan.schema)
		}
		built = append(built, row)
	}
	for _, row := range built {
		if err := sc.checkForeignKeys(plan.schema, row, built...); err != nil {
			return nil, info, err
		}
	}
	if plan.conflict != nil {
		return sc.runInsertConflict(plan, built, info)
	}
	return sc.stageInserts(plan.schema, built, plan.returning, info, "INSERT 0 %d")
}

// stageInserts is shared by INSERT and COPY FROM: unique check, RETURNING
// visibility, then stage. Nothing is staged on any failure.
func (sc *stmtCtx) stageInserts(schema *TableSchema, built [][]types.Value,
	returning []targetPlan, info *auditInfo, tagFormat string) (*Result, *auditInfo, error) {
	txn := sc.session.txn
	candidates := make([]uniqueCandidate, len(built))
	rowIDs := make([]uint64, len(built))
	for i, row := range built {
		rowIDs[i] = sc.db.nextRowID.Add(1) - 1
		candidates[i] = uniqueCandidate{rowIDs[i], row}
	}
	h := sc.db.heaps[schema.ID]
	if h == nil {
		h = newHeapTable()
	}
	if err := checkUnique(schema, h, sc.snapshot, txn.writes[schema.ID], candidates, false); err != nil {
		return nil, info, err
	}
	var out [][]types.Value
	if returning != nil {
		var err error
		if out, err = sc.returningRows(schema, built, returning); err != nil {
			return nil, info, err
		}
	}
	for i, row := range built {
		txn.stage(schema.ID, rowIDs[i], &pendingRow{values: row, inserted: true})
	}
	info.rows = int64(len(built))
	res := &Result{Rows: out, Tag: fmt.Sprintf(tagFormat, len(built))}
	if returning != nil {
		res.Fields = targetFields(returning)
	}
	return res, info, nil
}

// returningRows evaluates RETURNING, enforcing PostgreSQL's rule that a
// returned row must be SELECT-visible: inserting a row you may not see is
// allowed, returning it is 42501 and the statement aborts.
func (sc *stmtCtx) returningRows(schema *TableSchema, rows [][]types.Value, returning []targetPlan) ([][]types.Value, error) {
	filter, err := sc.rls(schema, 0, "SELECT")
	if err != nil {
		return nil, err
	}
	var out [][]types.Value
	for _, values := range rows {
		env := sc.env([]rowData{{values: values, present: true}})
		ok, err := filter.allows(env, filter.using)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, rlsCheckError(schema)
		}
		row := make([]types.Value, len(returning))
		for i, t := range returning {
			v, err := env.eval(t.expr)
			if err != nil {
				return nil, err
			}
			if !v.IsNull() && v.Type() != t.field.Type {
				if v, err = types.Coerce(v, t.field.Type); err != nil {
					return nil, err
				}
			}
			row[i] = v
		}
		out = append(out, row)
	}
	return out, nil
}

func planUpdateStmt(catalog *Catalog, st *sql.Update, params *paramTypes) (*updatePlan, error) {
	schema, err := resolveTable(catalog, st.Table)
	if err != nil {
		return nil, err
	}
	if schema.Virtual != "" {
		return nil, pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
	}
	alias := st.Alias
	if alias == "" {
		alias = schema.Name
	}
	refs := map[uint64]map[uint64]bool{}
	b := &binder{scope: []scopeEntry{{alias: alias, schema: schema}}, params: params, refs: refs, catalog: catalog}
	plan := &updatePlan{schema: schema}
	if plan.defaults, err = bindDefaults(schema, params); err != nil {
		return nil, err
	}
	if plan.checks, err = bindChecks(schema, params); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, set := range st.Set {
		col := schema.columnByName(set.Column)
		if col == nil {
			return nil, pgerr.New(pgerr.UndefinedColumn, "column %q of relation %q does not exist", set.Column, schema.Name)
		}
		if seen[set.Column] {
			return nil, pgerr.New(pgerr.SyntaxError, "multiple assignments to same column %q", set.Column)
		}
		seen[set.Column] = true
		n, err := b.bind(set.Expr, col.Type)
		if err != nil {
			return nil, err
		}
		plan.setCols = append(plan.setCols, col)
		plan.setExprs = append(plan.setExprs, n)
	}
	if st.Where != nil {
		if plan.where, err = b.bind(st.Where, types.TypeBool); err != nil {
			return nil, err
		}
	}
	plan.returning, plan.fields, err = bindReturning(schema, alias, st.Returning, params, refs)
	plan.refs = refs[schema.ID]
	return plan, err
}

func runUpdate(sc *stmtCtx, st *sql.Update, prep *Prepared) (*Result, *auditInfo, error) {
	planned, err := cachedOrPlan(sc, prep, func() (any, error) {
		return planUpdateStmt(sc.catalog, st, paramTypesFor(sc, prep))
	})
	if err != nil {
		return nil, &auditInfo{kind: "update"}, err
	}
	plan := planned.(*updatePlan)
	info := &auditInfo{kind: "update", tables: append([]uint64{plan.schema.ID}, boundSubTables(append(plan.setExprs, plan.where)...)...), write: true}
	setIDs := map[uint64]bool{}
	for _, c := range plan.setCols {
		setIDs[c.ID] = true
	}
	if err := sc.authorizeColumns(plan.schema, setIDs, "UPDATE"); err != nil {
		return nil, info, err
	}
	readsColumns := len(plan.refs) > 0
	if readsColumns {
		if err := sc.authorizeColumns(plan.schema, plan.refs, "SELECT"); err != nil {
			return nil, info, err
		}
	}
	if err := sc.beginWrite(); err != nil {
		return nil, info, err
	}
	targets, _, err := sc.scan(plan.schema, 0, 1, "UPDATE", plan.where, readsColumns)
	if err != nil {
		return nil, info, err
	}
	filter, err := sc.rls(plan.schema, 0, "UPDATE")
	if err != nil {
		return nil, info, err
	}
	txn := sc.session.txn
	type staged struct {
		rowID  uint64
		values []types.Value
		base   uint64
		ins    bool
	}
	var updates []staged
	for _, target := range targets {
		// All RHS read the old row: SET a=b, b=a swaps.
		env := sc.env([]rowData{target})
		values := fullWidth(plan.schema, target.values)
		for i, col := range plan.setCols {
			var v types.Value
			if plan.setExprs[i].kind == bDefault {
				v = types.Null
				if def := plan.defaults[col.ID]; def != nil {
					if v, err = sc.env(nil).eval(def); err != nil {
						return nil, info, err
					}
				}
			} else if v, err = env.eval(plan.setExprs[i]); err != nil {
				return nil, info, err
			}
			if values[col.Phys], err = assignValue(v, plan.setExprs[i], col.Type); err != nil {
				return nil, info, err
			}
		}
		if err := checkRowShape(plan.schema, values); err != nil {
			return nil, info, err
		}
		if err := sc.checkConstraints(plan.schema, plan.checks, values); err != nil {
			return nil, info, err
		}
		if err := sc.checkForeignKeys(plan.schema, values); err != nil {
			return nil, info, err
		}
		if err := sc.checkParentRestrict(plan.schema, target.values, values); err != nil {
			return nil, info, err
		}
		ok, err := filter.allows(sc.env([]rowData{{values: values, present: true}}), filter.check)
		if err != nil {
			return nil, info, err
		}
		if !ok {
			return nil, info, rlsCheckError(plan.schema)
		}
		s := staged{rowID: target.rowID, values: values, base: target.seq}
		if p := txn.writes[plan.schema.ID][target.rowID]; p != nil {
			s.base, s.ins = p.baseSeq, p.inserted
		}
		updates = append(updates, s)
	}
	candidates := make([]uniqueCandidate, len(updates))
	built := make([][]types.Value, len(updates))
	for i, u := range updates {
		candidates[i] = uniqueCandidate{u.rowID, u.values}
		built[i] = u.values
	}
	h := sc.db.heaps[plan.schema.ID]
	if h == nil {
		h = newHeapTable()
	}
	// Immediate constraint semantics: candidates check against the
	// pre-statement overlay, so swapping two unique keys in one UPDATE
	// is 23505, as PostgreSQL without deferred constraints.
	overlay := txn.writes[plan.schema.ID]
	if err := checkUnique(plan.schema, h, sc.snapshot, overlay, candidates, false); err != nil {
		return nil, info, err
	}
	var out [][]types.Value
	if plan.returning != nil {
		if out, err = sc.returningRows(plan.schema, built, plan.returning); err != nil {
			return nil, info, err
		}
	}
	for _, u := range updates {
		txn.stage(plan.schema.ID, u.rowID, &pendingRow{values: u.values, baseSeq: u.base, inserted: u.ins})
	}
	info.rows = int64(len(updates))
	res := &Result{Rows: out, Tag: fmt.Sprintf("UPDATE %d", len(updates))}
	if plan.returning != nil {
		res.Fields = plan.fields
	}
	return res, info, nil
}

func planDeleteStmt(catalog *Catalog, st *sql.Delete, params *paramTypes) (*deletePlan, error) {
	schema, err := resolveTable(catalog, st.Table)
	if err != nil {
		return nil, err
	}
	if schema.Virtual != "" {
		return nil, pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
	}
	alias := st.Alias
	if alias == "" {
		alias = schema.Name
	}
	refs := map[uint64]map[uint64]bool{}
	b := &binder{scope: []scopeEntry{{alias: alias, schema: schema}}, params: params, refs: refs, catalog: catalog}
	plan := &deletePlan{schema: schema}
	if st.Where != nil {
		if plan.where, err = b.bind(st.Where, types.TypeBool); err != nil {
			return nil, err
		}
	}
	plan.returning, plan.fields, err = bindReturning(schema, alias, st.Returning, params, refs)
	plan.refs = refs[schema.ID]
	return plan, err
}

func runDelete(sc *stmtCtx, st *sql.Delete, prep *Prepared) (*Result, *auditInfo, error) {
	planned, err := cachedOrPlan(sc, prep, func() (any, error) {
		return planDeleteStmt(sc.catalog, st, paramTypesFor(sc, prep))
	})
	if err != nil {
		return nil, &auditInfo{kind: "delete"}, err
	}
	plan := planned.(*deletePlan)
	info := &auditInfo{kind: "delete", tables: append([]uint64{plan.schema.ID}, boundSubTables(plan.where)...), write: true}
	if err := sc.authorizeTable(plan.schema, "DELETE"); err != nil {
		return nil, info, err
	}
	readsColumns := len(plan.refs) > 0
	if readsColumns {
		if err := sc.authorizeColumns(plan.schema, plan.refs, "SELECT"); err != nil {
			return nil, info, err
		}
	}
	if err := sc.beginWrite(); err != nil {
		return nil, info, err
	}
	targets, _, err := sc.scan(plan.schema, 0, 1, "DELETE", plan.where, readsColumns)
	if err != nil {
		return nil, info, err
	}
	var out [][]types.Value
	if plan.returning != nil {
		built := make([][]types.Value, len(targets))
		for i, t := range targets {
			built[i] = fullWidth(plan.schema, t.values)
		}
		if out, err = sc.returningRows(plan.schema, built, plan.returning); err != nil {
			return nil, info, err
		}
	}
	txn := sc.session.txn
	for _, target := range targets {
		base, ins := target.seq, false
		if p := txn.writes[plan.schema.ID][target.rowID]; p != nil {
			base, ins = p.baseSeq, p.inserted
		}
		txn.stage(plan.schema.ID, target.rowID, &pendingRow{deleted: true, baseSeq: base, inserted: ins})
	}
	for _, target := range targets {
		if err := sc.checkParentRestrict(plan.schema, target.values, nil); err != nil {
			return nil, info, err
		}
	}
	info.rows = int64(len(targets))
	res := &Result{Rows: out, Tag: fmt.Sprintf("DELETE %d", len(targets))}
	if plan.returning != nil {
		res.Fields = plan.fields
	}
	return res, info, nil
}

func bindChecks(schema *TableSchema, params *paramTypes) ([]*bound, error) {
	var out []*bound
	b := &binder{scope: []scopeEntry{{alias: schema.Name, schema: schema}}, params: params}
	for _, text := range schema.Checks {
		expr, err := sql.ParseExprText(text)
		if err != nil {
			return nil, err
		}
		n, err := b.bind(expr, types.TypeBool)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// checkConstraints: CHECK passes on true or NULL, fails on false.
func (sc *stmtCtx) checkConstraints(schema *TableSchema, checks []*bound, values []types.Value) error {
	env := sc.env([]rowData{{values: values, present: true}})
	for _, check := range checks {
		v, err := env.eval(check)
		if err != nil {
			return err
		}
		if !v.IsNull() && v.Kind == types.KindBool && !v.B {
			return pgerr.New(pgerr.CheckViolation,
				"new row for relation %q violates check constraint", schema.Name)
		}
	}
	return nil
}
