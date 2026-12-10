package engine

import (
	"fmt"
	"slices"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// runData dispatches data statements. Caller holds the state read lock and
// has captured the snapshot pair.
func runData(sc *stmtCtx, stmt sql.Statement, prep *Prepared) (*Result, *auditInfo, error) {
	switch st := stmt.(type) {
	case *sql.Select:
		plan, err := cachedOrPlan(sc, prep, func() (any, error) {
			return planSelectStmt(sc.catalog, st, paramTypesFor(sc, prep))
		})
		if err != nil {
			return nil, &auditInfo{kind: "select"}, err
		}
		return runSelect(sc, plan.(*selectPlan))
	case *sql.Insert:
		return runInsert(sc, st, prep)
	case *sql.Update:
		return runUpdate(sc, st, prep)
	case *sql.Delete:
		return runDelete(sc, st, prep)
	case *sql.Explain:
		return runExplain(sc, st)
	case *sql.Copy:
		if st.To {
			return runCopyTo(sc, st)
		}
		return nil, nil, pgerr.New(pgerr.InternalError, "COPY FROM must go through BeginCopyIn")
	}
	return nil, nil, pgerr.New(pgerr.InternalError, "not a data statement %T", stmt)
}

// cachedOrPlan reuses a prepared plan only at its catalog epoch. A different
// epoch replans against the statement's catalog — dropped tables error
// 42P01, recreated tables are new IDs with their own grants, and no plan
// ever silently binds a dead table.
func cachedOrPlan(sc *stmtCtx, prep *Prepared, build func() (any, error)) (any, error) {
	if prep != nil && prep.plan != nil && prep.epoch == sc.catalog.Seq {
		return prep.plan, nil
	}
	return build()
}

func paramTypesFor(sc *stmtCtx, prep *Prepared) *paramTypes {
	if prep != nil {
		return newParamTypes(prep.declared)
	}
	// Unprepared: parameters arrive already typed by the caller (SQL EXECUTE
	// arguments, CLI). Simple-query $n is rejected by the wire before here.
	declared := make([]types.Type, len(sc.params))
	for i, p := range sc.params {
		declared[i] = p.Type()
	}
	return newParamTypes(declared)
}

func realTableIDs(scope []scopeEntry) []uint64 {
	var out []uint64
	for _, e := range scope {
		if e.schema.Virtual == "" {
			out = append(out, e.schema.ID)
		}
	}
	return out
}

func runSelectNoFrom(sc *stmtCtx, sel *sql.Select) (*Result, error) {
	plan, err := planSelectAdmin(sc.catalog, sel, paramTypesFor(sc, nil), true)
	if err != nil {
		return nil, err
	}
	res, _, err := runSelect(sc, plan)
	if res != nil {
		res.PolicyVersion = sc.policy.Version
	}
	return res, err
}

func runSelect(sc *stmtCtx, plan *selectPlan) (*Result, *auditInfo, error) {
	info := &auditInfo{kind: "select", tables: plan.allTables()}
	info.skip = len(info.tables) == 0
	for _, entry := range plan.scope {
		if err := sc.authorizeColumns(entry.schema, plan.refs[entry.schema.ID], "SELECT"); err != nil {
			return nil, info, err
		}
	}
	// Correlated outer references and subquery tables: every referenced
	// column of every real table needs SELECT, wherever it was bound.
	for tableID, cols := range plan.allRefs() {
		if schema := sc.catalog.byID[tableID]; schema != nil && len(cols) > 0 {
			if err := sc.authorizeColumns(schema, cols, "SELECT"); err != nil {
				return nil, info, err
			}
		}
	}
	var joined [][]rowData
	if plan.noFrom {
		joined = [][]rowData{{}}
		if plan.residual != nil {
			ok, err := sc.env(nil).evalBool(plan.residual)
			if err != nil {
				return nil, info, err
			}
			if !ok {
				joined = nil
			}
		}
	} else {
		var err error
		if joined, err = executeJoins(sc, plan); err != nil {
			return nil, info, err
		}
		if plan.residual != nil {
			kept := joined[:0]
			for _, row := range joined {
				if err := sc.checkCtx(); err != nil {
					return nil, info, err
				}
				ok, err := sc.env(row).evalBool(plan.residual)
				if err != nil {
					return nil, info, err
				}
				if ok {
					kept = append(kept, row)
				}
			}
			joined = kept
		}
	}
	out, err := projectRows(sc, plan, joined)
	if err != nil {
		return nil, info, err
	}
	for _, branch := range plan.branches {
		other, otherInfo, err := runSelect(sc, branch.plan)
		if err != nil {
			return nil, info, err
		}
		info.skip = info.skip && otherInfo.skip
		for _, row := range other.Rows {
			coerced := make([]types.Value, len(row))
			for i, v := range row {
				if !v.IsNull() && v.Type() != plan.fields[i].Type {
					if v, err = types.Coerce(v, plan.fields[i].Type); err != nil {
						return nil, info, err
					}
				}
				coerced[i] = v
			}
			out = append(out, coerced)
		}
		if !branch.all {
			seen := map[string]bool{}
			kept := out[:0]
			for _, row := range out {
				key := types.RowKey(row)
				if !seen[key] {
					seen[key] = true
					kept = append(kept, row)
				}
			}
			out = kept
		}
	}
	if len(plan.branches) > 0 {
		if len(plan.finalOrder) > 0 {
			slices.SortStableFunc(out, func(a, b []types.Value) int {
				for _, o := range plan.finalOrder {
					idx := max(o.output, 0)
					if c := orderCompare(a[idx], b[idx], o); c != 0 {
						return c
					}
				}
				return 0
			})
		}
		if plan.finalLimit != nil || plan.finalOffset != nil {
			rows := make([]outRow, len(out))
			for i, r := range out {
				rows[i] = outRow{values: r}
			}
			limitPlan := &selectPlan{limit: plan.finalLimit, offset: plan.finalOffset}
			var err error
			if out, err = applyLimitOffset(sc, limitPlan, rows); err != nil {
				return nil, info, err
			}
		}
	}
	info.rows = int64(len(out))
	return &Result{
		Fields: plan.fields, Rows: out,
		Tag: fmt.Sprintf("SELECT %d", len(out)),
	}, info, nil
}

// executeJoins scans each table through the choke point (policy per table,
// per alias — a self-join filters both sides), then joins nested-loop or
// hash on an equality conjunct.
func executeJoins(sc *stmtCtx, plan *selectPlan) ([][]rowData, error) {
	scopeSize := len(plan.scope)
	first, _, err := sc.scanEntry(plan.scope[0], 0, scopeSize, plan.push[0])
	if err != nil {
		return nil, err
	}
	rows := make([][]rowData, len(first))
	for i, r := range first {
		row := make([]rowData, scopeSize)
		row[0] = r
		rows[i] = row
	}
	for j, join := range plan.joins {
		idx := j + 1
		right, _, err := sc.scanEntry(plan.scope[idx], idx, scopeSize, plan.push[idx])
		if err != nil {
			return nil, err
		}
		if rows, err = joinRows(sc, plan, join, idx, rows, right); err != nil {
			return nil, err
		}
		if len(rows) > sc.db.opts.MaxRows {
			return nil, pgerr.New("54000", "statement materialization exceeds %d rows", sc.db.opts.MaxRows)
		}
	}
	return rows, nil
}

// hashKeyFor finds an equality conjunct left-column = right-column of the
// same type. The full ON predicate is still evaluated per candidate pair;
// the hash only narrows candidates, and NULL keys never match.
func hashKeyFor(join joinPlan, idx int) (left, right *bound, ok bool) {
	for _, c := range conjuncts(join.on) {
		if c.kind != bBinary || c.op != "=" {
			continue
		}
		a, b := c.args[0], c.args[1]
		if a.kind == bColumn && b.kind == bColumn && a.col.Type == b.col.Type {
			if b.table == idx && a.table < idx {
				return a, b, true
			}
			if a.table == idx && b.table < idx {
				return b, a, true
			}
		}
	}
	return nil, nil, false
}

func joinRows(sc *stmtCtx, plan *selectPlan, join joinPlan, idx int,
	left [][]rowData, right []rowData) ([][]rowData, error) {
	var out [][]rowData
	emit := func(row []rowData) error {
		if err := sc.checkCtx(); err != nil {
			return err
		}
		out = append(out, row)
		if len(out) > sc.db.opts.MaxRows {
			return pgerr.New("54000", "statement materialization exceeds %d rows", sc.db.opts.MaxRows)
		}
		return nil
	}
	leftKey, rightKey, hashable := hashKeyFor(join, idx)
	useHash := hashable && !join.left && sc.session.gucBool("enable_hashjoin") &&
		len(right) > 32 && len(left) > 32
	var table map[string][]rowData
	if useHash {
		table = map[string][]rowData{}
		probe := make([]rowData, len(plan.scope))
		for _, r := range right {
			probe[idx] = r
			v, err := sc.env(probe).eval(rightKey)
			if err != nil {
				return nil, err
			}
			if !v.IsNull() {
				table[v.Key()] = append(table[v.Key()], r)
			}
		}
	}
	for _, l := range left {
		if err := sc.checkCtx(); err != nil {
			return nil, err
		}
		candidates := right
		if useHash {
			v, err := sc.env(l).eval(leftKey)
			if err != nil {
				return nil, err
			}
			if v.IsNull() {
				candidates = nil
			} else {
				candidates = table[v.Key()]
			}
		}
		matched := false
		for _, r := range candidates {
			if err := sc.checkCtx(); err != nil {
				return nil, err
			}
			row := slices.Clone(l)
			row[idx] = r
			if join.on != nil {
				ok, err := sc.env(row).evalBool(join.on)
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
			}
			matched = true
			if err := emit(row); err != nil {
				return nil, err
			}
		}
		if join.left && !matched {
			row := slices.Clone(l)
			row[idx] = rowData{present: false}
			if err := emit(row); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

type outRow struct {
	values []types.Value
	keys   []types.Value // order-by expression values, parallel to plan.orderBy
}

func projectRows(sc *stmtCtx, plan *selectPlan, joined [][]rowData) ([][]types.Value, error) {
	var out []outRow
	project := func(env *evalEnv) error {
		row := outRow{values: make([]types.Value, len(plan.targets)), keys: make([]types.Value, len(plan.orderBy))}
		for i, t := range plan.targets {
			v, err := env.eval(t.expr)
			if err != nil {
				return err
			}
			// The wire field type was already promised; the value must be
			// that type or binary format sends garbage.
			if !v.IsNull() && v.Type() != t.field.Type {
				if v, err = types.Coerce(v, t.field.Type); err != nil {
					return err
				}
			}
			row.values[i] = v
		}
		for i, o := range plan.orderBy {
			if o.expr != nil {
				v, err := env.eval(o.expr)
				if err != nil {
					return err
				}
				row.keys[i] = v
			}
		}
		out = append(out, row)
		return nil
	}
	if plan.grouped {
		if err := projectGrouped(sc, plan, joined, project); err != nil {
			return nil, err
		}
	} else {
		for _, row := range joined {
			if err := sc.checkCtx(); err != nil {
				return nil, err
			}
			if err := project(sc.env(row)); err != nil {
				return nil, err
			}
		}
	}
	if plan.distinct {
		seen := map[string]bool{}
		kept := out[:0]
		for _, row := range out {
			key := types.RowKey(row.values)
			if !seen[key] {
				seen[key] = true
				kept = append(kept, row)
			}
		}
		out = kept
	}
	if len(plan.orderBy) > 0 {
		slices.SortStableFunc(out, func(a, b outRow) int {
			for i, o := range plan.orderBy {
				av, bv := a.keys[i], b.keys[i]
				if o.output >= 0 {
					av, bv = a.values[o.output], b.values[o.output]
				}
				if c := orderCompare(av, bv, o); c != 0 {
					return c
				}
			}
			return 0
		})
	}
	return applyLimitOffset(sc, plan, out)
}

func orderCompare(a, b types.Value, o orderPlan) int {
	nullsFirst := o.desc // PostgreSQL: ASC nulls last, DESC nulls first
	if o.nullsFirst != nil {
		nullsFirst = *o.nullsFirst
	}
	if a.IsNull() || b.IsNull() {
		if a.IsNull() && b.IsNull() {
			return 0
		}
		if a.IsNull() == nullsFirst {
			return -1
		}
		return 1
	}
	c := types.TotalOrder(a, b)
	if o.desc {
		return -c
	}
	return c
}

func applyLimitOffset(sc *stmtCtx, plan *selectPlan, out []outRow) ([][]types.Value, error) {
	offset := int64(0)
	if plan.offset != nil {
		v, err := sc.env(nil).eval(plan.offset)
		if err != nil {
			return nil, err
		}
		if !v.IsNull() {
			n, err := types.Coerce(v, types.TypeInt)
			if err != nil {
				return nil, err
			}
			if n.I < 0 {
				return nil, pgerr.New("2201X", "OFFSET must not be negative")
			}
			offset = n.I
		}
	}
	limit := int64(-1)
	if plan.limit != nil && !plan.limitAll {
		v, err := sc.env(nil).eval(plan.limit)
		if err != nil {
			return nil, err
		}
		if !v.IsNull() {
			n, err := types.Coerce(v, types.TypeInt)
			if err != nil {
				return nil, err
			}
			if n.I < 0 {
				return nil, pgerr.New("2201W", "LIMIT must not be negative")
			}
			limit = n.I
		}
	}
	if offset > int64(len(out)) {
		out = nil
	} else {
		out = out[offset:]
	}
	if limit >= 0 && limit < int64(len(out)) {
		out = out[:limit]
	}
	rows := make([][]types.Value, len(out))
	for i, r := range out {
		rows[i] = r.values
	}
	return rows, nil
}

func projectGrouped(sc *stmtCtx, plan *selectPlan, joined [][]rowData,
	project func(*evalEnv) error) error {
	type group struct {
		rows [][]rowData
	}
	var groups []*group
	if len(plan.groupBy) == 0 {
		groups = []*group{{rows: joined}} // exactly one row, even when empty
	} else {
		byKey := map[string]*group{}
		for _, row := range joined {
			keys := make([]types.Value, len(plan.groupBy))
			for i, g := range plan.groupBy {
				v, err := sc.env(row).eval(g)
				if err != nil {
					return err
				}
				keys[i] = v
			}
			key := types.RowKey(keys) // NULLs group together
			grp := byKey[key]
			if grp == nil {
				grp = &group{}
				byKey[key] = grp
				groups = append(groups, grp)
			}
			grp.rows = append(grp.rows, row)
		}
	}
	for _, grp := range groups {
		aggs := make([]types.Value, len(plan.aggregates))
		for i, agg := range plan.aggregates {
			v, err := computeAggregate(sc, agg, grp.rows)
			if err != nil {
				return err
			}
			aggs[i] = v
		}
		var first []rowData
		if len(grp.rows) > 0 {
			first = grp.rows[0]
		} else {
			first = make([]rowData, len(plan.scope))
		}
		env := sc.env(first)
		env.aggs = aggs
		if plan.having != nil {
			ok, err := env.evalBool(plan.having)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
		}
		if err := project(env); err != nil {
			return err
		}
	}
	return nil
}

func computeAggregate(sc *stmtCtx, agg *bound, rows [][]rowData) (types.Value, error) {
	if agg.name == "count" && agg.star {
		return types.Int(int64(len(rows))), nil
	}
	var values []types.Value
	seen := map[string]bool{}
	for _, row := range rows {
		if err := sc.checkCtx(); err != nil {
			return types.Null, err
		}
		v, err := sc.env(row).eval(agg.args[0])
		if err != nil {
			return types.Null, err
		}
		if v.IsNull() {
			continue // aggregates ignore NULLs except count(*)
		}
		if agg.distinct {
			if seen[v.Key()] {
				continue
			}
			seen[v.Key()] = true
		}
		values = append(values, v)
	}
	switch agg.name {
	case "count":
		return types.Int(int64(len(values))), nil
	case "sum", "avg":
		if len(values) == 0 {
			return types.Null, nil
		}
		isFloat := agg.name == "avg"
		for _, v := range values {
			if v.Kind == types.KindFloat {
				isFloat = true
			} else if v.Kind != types.KindInt {
				return types.Null, pgerr.New(pgerr.UndefinedFunction,
					"function %s(%s) does not exist", agg.name, v.Type())
			}
		}
		if isFloat {
			sum := 0.0
			for _, v := range values {
				sum += v.AsFloat()
			}
			if agg.name == "avg" {
				sum /= float64(len(values))
			}
			return types.CheckFinite(sum)
		}
		sum := types.Int(0)
		for _, v := range values {
			var err error
			if sum, err = arithmetic("+", sum, nil, v, nil); err != nil {
				return types.Null, err // checked int8 sum, documented vs numeric
			}
		}
		return sum, nil
	case "min", "max":
		if len(values) == 0 {
			return types.Null, nil
		}
		best := values[0]
		for _, v := range values[1:] {
			c, err := types.Compare(v, best)
			if err != nil {
				return types.Null, err
			}
			if (agg.name == "min" && c < 0) || (agg.name == "max" && c > 0) {
				best = v
			}
		}
		return best, nil
	case "bool_and", "every", "bool_or":
		if len(values) == 0 {
			return types.Null, nil
		}
		result := agg.name != "bool_or"
		for _, v := range values {
			if v.Kind != types.KindBool {
				return types.Null, pgerr.New(pgerr.UndefinedFunction,
					"function %s(%s) does not exist", agg.name, v.Type())
			}
			if agg.name == "bool_or" {
				result = result || v.B
			} else {
				result = result && v.B
			}
		}
		return types.Bool(result), nil
	case "string_agg":
		if len(values) == 0 {
			return types.Null, nil
		}
		delim := ""
		if len(rows) > 0 {
			d, err := sc.env(rows[0]).eval(agg.args[1])
			if err != nil {
				return types.Null, err
			}
			if d.IsNull() {
				return types.Null, nil
			}
			delim = d.Text()
		}
		parts := make([]string, len(values))
		for i, v := range values {
			parts[i] = v.Text()
		}
		return types.Text(strings.Join(parts, delim)), nil
	}
	return types.Null, pgerr.New(pgerr.InternalError, "unimplemented aggregate %s", agg.name)
}

// runExplain reports plan shape only. No costs, no row estimates: global
// statistics in EXPLAIN leak hidden cardinality to RLS-restricted users.
func runExplain(sc *stmtCtx, st *sql.Explain) (*Result, *auditInfo, error) {
	var lines []string
	var tables []uint64
	switch inner := st.Inner.(type) {
	case *sql.Select:
		plan, err := planSelectStmt(sc.catalog, inner, paramTypesFor(sc, nil))
		if err != nil {
			return nil, &auditInfo{kind: "explain"}, err
		}
		tables = plan.allTables()
		for tableID, cols := range plan.allRefs() {
			if schema := sc.catalog.byID[tableID]; schema != nil {
				if err := sc.authorizeColumns(schema, cols, "SELECT"); err != nil {
					return nil, &auditInfo{kind: "explain", tables: tables}, err
				}
			}
		}
		for _, entry := range plan.scope {
			if err := sc.authorizeColumns(entry.schema, plan.refs[entry.schema.ID], "SELECT"); err != nil {
				return nil, &auditInfo{kind: "explain", tables: tables}, err
			}
		}
		if plan.grouped {
			lines = append(lines, "Aggregate")
		}
		if plan.distinct {
			lines = append(lines, "Unique")
		}
		for i, entry := range plan.scope {
			indent := ""
			if i > 0 {
				kind := "Nested Loop"
				if _, _, ok := hashKeyFor(plan.joins[i-1], i); ok && !plan.joins[i-1].left {
					kind = "Hash Join (when large) / Nested Loop"
				}
				if plan.joins[i-1].left {
					kind = "Nested Loop Left Join"
				}
				lines = append(lines, kind)
				indent = "  "
			}
			choice := sc.explainChoice(entry.schema, i, plan.push[i])
			lines = append(lines, indent+choice.describe(entry.schema))
			if sc.policy.rlsEnabled(entry.schema.ID) && !sc.actor.isSuper() {
				lines = append(lines, indent+"  Row Policy Filter (current policy version)")
			}
		}
		if len(plan.scope) == 0 {
			lines = append(lines, "Result")
		}
		if len(plan.orderBy) > 0 {
			lines = append([]string{"Sort"}, lines...)
		}
		if plan.limit != nil {
			lines = append([]string{"Limit"}, lines...)
		}
	case *sql.Insert, *sql.Update, *sql.Delete:
		name := ""
		switch inner := inner.(type) {
		case *sql.Insert:
			name = inner.Table
		case *sql.Update:
			name = inner.Table
		case *sql.Delete:
			name = inner.Table
		}
		schema, err := resolveTable(sc.catalog, name)
		if err != nil {
			return nil, &auditInfo{kind: "explain"}, err
		}
		tables = []uint64{schema.ID}
		if _, _, _, err := analyzeWith(sc.catalog, st.Inner, paramTypesFor(sc, nil)); err != nil {
			return nil, &auditInfo{kind: "explain", tables: tables}, err
		}
		priv := map[string]string{"INSERT": "INSERT", "UPDATE": "UPDATE", "DELETE": "DELETE"}[statementTag(st.Inner)]
		if err := sc.authorizeColumns(schema, nil, priv); err != nil {
			return nil, &auditInfo{kind: "explain", tables: tables}, err
		}
		lines = []string{fmt.Sprintf("%s on %s", statementTag(st.Inner), schema.Name),
			"  Row Policy Filter (current policy version)"}
	}
	rows := make([][]types.Value, len(lines))
	for i, l := range lines {
		rows[i] = []types.Value{types.Text(l)}
	}
	return &Result{
		Fields: []Field{{"QUERY PLAN", types.TypeText}}, Rows: rows, Tag: "EXPLAIN",
	}, &auditInfo{kind: "explain", tables: tables, rows: int64(len(rows)), skip: len(tables) == 0}, nil
}

// scanEntry materializes a CTE through runSelect (same choke point, policy,
// snapshot; cached per statement) or scans a real table.
func (sc *stmtCtx) scanEntry(entry scopeEntry, scopeIdx, scopeSize int, push *bound) ([]rowData, scanChoice, error) {
	if entry.cte == nil {
		return sc.scan(entry.schema, scopeIdx, scopeSize, "SELECT", push, false)
	}
	if sc.cteCache == nil {
		sc.cteCache = map[*selectPlan][][]types.Value{}
	}
	rows, ok := sc.cteCache[entry.cte]
	if !ok {
		res, _, err := runSelect(sc, entry.cte)
		if err != nil {
			return nil, scanChoice{}, err
		}
		rows = res.Rows
		sc.cteCache[entry.cte] = rows
	}
	var out []rowData
	scope := make([]rowData, scopeSize)
	for i, values := range rows {
		row := rowData{values: values, rowID: uint64(i + 1), present: true}
		scope[scopeIdx] = row
		if push != nil {
			ok, err := sc.env(scope).evalBool(push)
			if err != nil {
				return nil, scanChoice{}, err
			}
			if !ok {
				continue
			}
		}
		out = append(out, row)
	}
	return out, scanChoice{}, nil
}
