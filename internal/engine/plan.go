package engine

import (
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Plans are policy-agnostic by construction: they hold bound user
// expressions, schemas from one catalog epoch, and referenced column IDs —
// never grants, never policy predicates. The executor injects the current
// policy at scan time, so a cached prepared plan cannot bake in old
// permissions. Catalog changes are the other invalidation axis: a plan is
// only reused at the epoch it was built for.

type unionBranch struct {
	plan *selectPlan
	all  bool
}

type targetPlan struct {
	expr  *bound
	field Field
}

type joinPlan struct {
	on   *bound
	left bool
}

type orderPlan struct {
	expr       *bound // nil when output >= 0
	output     int
	desc       bool
	nullsFirst *bool
}

type selectPlan struct {
	scope       []scopeEntry
	joins       []joinPlan
	push        []*bound // per scope index
	residual    *bound
	targets     []targetPlan
	distinct    bool
	groupBy     []*bound
	having      *bound
	aggregates  []*bound
	grouped     bool
	orderBy     []orderPlan
	limit       *bound
	limitAll    bool
	offset      *bound
	refs        map[uint64]map[uint64]bool
	fields      []Field
	noFrom      bool
	branches    []unionBranch
	finalOrder  []orderPlan
	finalLimit  *bound
	finalOffset *bound
	cteTables   []uint64
	correlated  bool
	outer       []scopeEntry
	allowAdmin  bool
}

func resolveTable(catalog *Catalog, name string) (*TableSchema, error) {
	if schema := catalog.Tables[name]; schema != nil {
		return schema, nil
	}
	if schema := virtualTable(name); schema != nil {
		return schema, nil
	}
	return nil, pgerr.New(pgerr.UndefinedTable, "relation %q does not exist", name)
}

func exprName(e sql.Expr) string {
	switch e := e.(type) {
	case *sql.ColumnRef:
		return e.Name
	case *sql.FuncCall:
		return e.Name
	case *sql.Special:
		return e.Name
	case *sql.Cast:
		return exprName(e.X)
	case *sql.Case:
		return "case"
	}
	return "?column?"
}

func fieldType(n *bound) types.Type {
	if n.typ == types.TypeUnknown {
		return types.TypeText // untyped literals/NULL report as text
	}
	return n.typ
}

// boundTables is the set of scope indexes an expression references.
func boundTables(n *bound, out map[int]bool) {
	if n == nil {
		return
	}
	if n.kind == bColumn {
		out[n.table] = true
	}
	for _, a := range n.args {
		boundTables(a, out)
	}
	for _, w := range n.whens {
		boundTables(w.cond, out)
		boundTables(w.result, out)
	}
	boundTables(n.operand, out)
	boundTables(n.els, out)
}

func andBounds(a, b *bound) *bound {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	return &bound{kind: bBinary, op: "and", args: []*bound{a, b}, typ: types.TypeBool}
}

func planSelectStmt(catalog *Catalog, sel *sql.Select, params *paramTypes) (*selectPlan, error) {
	return planSelectAdmin(catalog, sel, params, false)
}

func planSelectAdmin(catalog *Catalog, sel *sql.Select, params *paramTypes, allowAdmin bool) (*selectPlan, error) {
	return planSelectCTE(catalog, sel, params, allowAdmin, nil)
}

func planSelectOuter(catalog *Catalog, sel *sql.Select, params *paramTypes, outer []scopeEntry) (*selectPlan, error) {
	return planSelectCTEOuter(catalog, sel, params, false, nil, outer)
}

func planSelectCTE(catalog *Catalog, sel *sql.Select, params *paramTypes, allowAdmin bool, ctes map[string]*selectPlan) (*selectPlan, error) {
	return planSelectCTEOuter(catalog, sel, params, allowAdmin, ctes, nil)
}

func planSelectCTEOuter(catalog *Catalog, sel *sql.Select, params *paramTypes, allowAdmin bool, ctes map[string]*selectPlan, outer []scopeEntry) (*selectPlan, error) {
	if len(sel.CTEs) > 0 {
		if ctes == nil {
			ctes = map[string]*selectPlan{}
		}
		for _, cte := range sel.CTEs {
			if ctes[cte.Name] != nil {
				return nil, pgerr.New("42P07", "duplicate WITH query name %q", cte.Name)
			}
			inner, err := planSelectCTE(catalog, cte.Select, params, false, ctes)
			if err != nil {
				return nil, err
			}
			ctes[cte.Name] = inner
		}
	}
	if sel.Union != nil {
		return planUnion(catalog, sel, params, allowAdmin, ctes, outer)
	}
	plan := &selectPlan{outer: outer, distinct: sel.Distinct, limitAll: sel.LimitAll, allowAdmin: allowAdmin,
		refs: map[uint64]map[uint64]bool{}}
	for _, cte := range sel.CTEs {
		plan.cteTables = append(plan.cteTables, ctes[cte.Name].allTables()...)
	}
	if sel.From == nil {
		plan.noFrom = true
		for _, t := range sel.Targets {
			if t.Star {
				return nil, pgerr.New(pgerr.SyntaxError, "SELECT * with no tables specified is not valid")
			}
		}
		if err := planSelectBody(catalog, plan, sel, params); err != nil {
			return nil, err
		}
		return plan, nil
	}
	refs := append([]sql.TableRef{*sel.From}, func() []sql.TableRef {
		var out []sql.TableRef
		for _, j := range sel.Joins {
			out = append(out, j.Table)
		}
		return out
	}()...)
	aliases := map[string]bool{}
	for _, ref := range refs {
		var ctePlan *selectPlan
		schema, err := resolveTable(catalog, ref.Name)
		if ctes[ref.Name] != nil {
			ctePlan = ctes[ref.Name]
			schema, err = cteSchema(ref.Name, ctePlan), nil
		}
		if err != nil {
			return nil, err
		}
		alias := ref.Alias
		if alias == "" {
			alias = schema.Name
		}
		if aliases[alias] {
			return nil, pgerr.New("42P09", "table name %q specified more than once", alias)
		}
		aliases[alias] = true
		plan.scope = append(plan.scope, scopeEntry{alias: alias, schema: schema, cte: ctePlan})
	}
	if err := planSelectBody(catalog, plan, sel, params); err != nil {
		return nil, err
	}
	return plan, nil
}

func targetFields(targets []targetPlan) []Field {
	out := make([]Field, len(targets))
	for i, t := range targets {
		out[i] = t.field
	}
	return out
}

func planLimitOffset(plan *selectPlan, sel *sql.Select, outer *binder) error {
	// LIMIT/OFFSET bind in empty scope: LIMIT id is an error, not a panic
	// or a per-row value.
	b := &binder{params: outer.params}
	var err error
	if sel.Limit != nil {
		if plan.limit, err = b.bind(sel.Limit, types.TypeInt); err != nil {
			return err
		}
	}
	if sel.Offset != nil {
		if plan.offset, err = b.bind(sel.Offset, types.TypeInt); err != nil {
			return err
		}
	}
	return nil
}

func planSelectBody(catalog *Catalog, plan *selectPlan, sel *sql.Select, params *paramTypes) error {
	b := &binder{scope: plan.scope, params: params, refs: plan.refs, allowAdmin: plan.allowAdmin, catalog: catalog, outer: plan.outer}
	// Joins and WHERE first: parameter inference should see comparisons
	// before targets report types.
	for ji, j := range sel.Joins {
		jp := joinPlan{left: j.Left}
		if j.On != nil {
			// ON may only reference tables joined so far.
			prefix := &binder{scope: plan.scope[:ji+2], params: params, refs: plan.refs, catalog: catalog, outer: plan.outer}
			on, err := prefix.bind(j.On, types.TypeBool)
			if err != nil {
				return err
			}
			jp.on = on
			b.correlated = b.correlated || prefix.correlated
		}
		plan.joins = append(plan.joins, jp)
	}
	var where *bound
	if sel.Where != nil {
		if containsAggregate(sel.Where) {
			return pgerr.New("42803", "aggregate functions are not allowed in WHERE")
		}
		w, err := b.bind(sel.Where, types.TypeBool)
		if err != nil {
			return err
		}
		where = w
	}
	// Push single-table conjuncts to scans (never into a LEFT JOIN's right
	// side: WHERE b.x IS NULL must see null-extended rows).
	plan.push = make([]*bound, len(plan.scope))
	for _, c := range conjuncts(where) {
		tables := map[int]bool{}
		boundTables(c, tables)
		pushed := false
		if len(tables) == 1 && !boundHasSubquery(c) {
			for idx := range tables {
				if idx < len(plan.scope) && (idx == 0 || !plan.joins[idx-1].left) {
					plan.push[idx] = andBounds(plan.push[idx], c)
					pushed = true
				}
			}
		}
		if !pushed {
			plan.residual = andBounds(plan.residual, c)
		}
	}
	// Targets, stars expanded to column IDs so privilege checks see them.
	b.allowAgg = true
	for _, t := range sel.Targets {
		if t.Star {
			added := 0
			for i, entry := range plan.scope {
				if t.StarQualifier != "" && t.StarQualifier != entry.alias {
					continue
				}
				for j := range entry.schema.Columns {
					col := &entry.schema.Columns[j]
					b.ref(entry.schema.ID, col.ID)
					added++
					plan.targets = append(plan.targets, targetPlan{
						&bound{kind: bColumn, table: i, col: col, tableID: entry.schema.ID, typ: col.Type},
						Field{col.Name, col.Type},
					})
				}
			}
			if t.StarQualifier != "" && added == 0 {
				return pgerr.New(pgerr.UndefinedTable, "missing FROM-clause entry for table %q", t.StarQualifier)
			}
			continue
		}
		n, err := b.bind(t.Expr, types.TypeUnknown)
		if err != nil {
			return err
		}
		name := t.Alias
		if name == "" {
			name = exprName(t.Expr)
		}
		plan.targets = append(plan.targets, targetPlan{n, Field{name, fieldType(n)}})
	}
	b.allowAgg = false
	for _, g := range sel.GroupBy {
		n, err := planGroupKey(plan, b, g)
		if err != nil {
			return err
		}
		plan.groupBy = append(plan.groupBy, n)
	}
	b.allowAgg = true
	if sel.Having != nil {
		h, err := b.bind(sel.Having, types.TypeBool)
		if err != nil {
			return err
		}
		plan.having = h
	}
	for _, o := range sel.OrderBy {
		op, err := planOrderItem(plan, b, o)
		if err != nil {
			return err
		}
		plan.orderBy = append(plan.orderBy, op)
	}
	b.allowAgg = false
	if err := planLimitOffset(plan, sel, b); err != nil {
		return err
	}
	for _, g := range plan.groupBy {
		if boundHasAgg(g) {
			return pgerr.New("42803", "aggregate functions are not allowed in GROUP BY")
		}
	}
	plan.aggregates = b.aggregates
	plan.grouped = len(plan.groupBy) > 0 || len(plan.aggregates) > 0 || plan.having != nil
	if plan.grouped {
		if err := validateGrouped(plan); err != nil {
			return err
		}
	}
	plan.correlated = b.correlated
	plan.fields = targetFields(plan.targets)
	return nil
}

func planGroupKey(plan *selectPlan, b *binder, e sql.Expr) (*bound, error) {
	if lit, ok := e.(*sql.Literal); ok && lit.Val.Kind == types.KindInt {
		if lit.Val.I < 1 || lit.Val.I > int64(len(plan.targets)) {
			return nil, pgerr.New("42P10", "GROUP BY position %d is not in select list", lit.Val.I)
		}
		return plan.targets[lit.Val.I-1].expr, nil
	}
	// Input column beats output alias in GROUP BY (opposite of ORDER BY).
	if n, err := b.bind(e, types.TypeUnknown); err == nil {
		return n, nil
	}
	if ref, ok := e.(*sql.ColumnRef); ok && ref.Qualifier == "" {
		for _, t := range plan.targets {
			if t.field.Name == ref.Name {
				return t.expr, nil
			}
		}
	}
	return b.bind(e, types.TypeUnknown)
}

func planOrderItem(plan *selectPlan, b *binder, o sql.OrderItem) (orderPlan, error) {
	op := orderPlan{output: -1, desc: o.Desc, nullsFirst: o.NullsFirst}
	if lit, ok := o.Expr.(*sql.Literal); ok && lit.Val.Kind == types.KindInt {
		if lit.Val.I < 1 || lit.Val.I > int64(len(plan.targets)) {
			return op, pgerr.New("42P10", "ORDER BY position %d is not in select list", lit.Val.I)
		}
		op.output = int(lit.Val.I - 1)
		return op, nil
	}
	if ref, ok := o.Expr.(*sql.ColumnRef); ok && ref.Qualifier == "" {
		// Output alias beats input column, as PostgreSQL.
		for i, t := range plan.targets {
			if t.field.Name == ref.Name {
				op.output = i
				return op, nil
			}
		}
	}
	n, err := b.bind(o.Expr, types.TypeUnknown)
	op.expr = n
	return op, err
}

// validateGrouped enforces: outside aggregates, targets may only reference
// grouped columns. Complex group keys skip the check (documented) rather
// than false-rejecting matching expressions.
func validateGrouped(plan *selectPlan) error {
	groupCols := map[[2]uint64]bool{}
	for _, g := range plan.groupBy {
		if g.kind != bColumn {
			return nil
		}
		groupCols[[2]uint64{uint64(g.table), g.col.ID}] = true
	}
	// Functional dependency: grouping by a table's full PK allows its
	// other columns (ORM-common).
	for i, entry := range plan.scope {
		if len(entry.schema.PrimaryKey) == 0 {
			continue
		}
		full := true
		for _, id := range entry.schema.PrimaryKey {
			if !groupCols[[2]uint64{uint64(i), id}] {
				full = false
			}
		}
		if full {
			for _, col := range entry.schema.Columns {
				groupCols[[2]uint64{uint64(i), col.ID}] = true
			}
		}
	}
	var check func(n *bound) error
	check = func(n *bound) error {
		if n == nil || n.kind == bAgg {
			return nil
		}
		if n.kind == bColumn && !groupCols[[2]uint64{uint64(n.table), n.col.ID}] {
			return pgerr.New("42803",
				"column %q must appear in the GROUP BY clause or be used in an aggregate function", n.col.Name)
		}
		for _, a := range n.args {
			if err := check(a); err != nil {
				return err
			}
		}
		for _, w := range n.whens {
			if err := check(w.cond); err != nil {
				return err
			}
			if err := check(w.result); err != nil {
				return err
			}
		}
		if err := check(n.operand); err != nil {
			return err
		}
		return check(n.els)
	}
	for _, t := range plan.targets {
		if err := check(t.expr); err != nil {
			return err
		}
	}
	if err := check(plan.having); err != nil {
		return err
	}
	for _, o := range plan.orderBy {
		if err := check(o.expr); err != nil {
			return err
		}
	}
	return nil
}

func boundHasAgg(n *bound) bool {
	if n == nil {
		return false
	}
	if n.kind == bAgg {
		return true
	}
	for _, a := range n.args {
		if boundHasAgg(a) {
			return true
		}
	}
	for _, w := range n.whens {
		if boundHasAgg(w.cond) || boundHasAgg(w.result) {
			return true
		}
	}
	return boundHasAgg(n.operand) || boundHasAgg(n.els)
}

// planUnion flattens the parser's right-deep chain and folds
// left-associatively at execution: 1 UNION 1 UNION ALL 1 is two rows.
// Common column types are resolved across branches (params propagated),
// and only the last branch's ORDER BY/LIMIT apply, to the whole result.
func planUnion(catalog *Catalog, sel *sql.Select, params *paramTypes, allowAdmin bool, ctes map[string]*selectPlan, outer []scopeEntry) (*selectPlan, error) {
	type branchAST struct {
		sel *sql.Select
		all bool
	}
	var chain []branchAST
	for cur := sel; cur != nil; {
		next, all := cur.Union, cur.UnionAll
		branch := *cur
		branch.Union, branch.UnionAll, branch.CTEs = nil, false, nil
		chain = append(chain, branchAST{&branch, all})
		cur = next
		if cur != nil {
			chain[len(chain)-1].all = all
		}
	}
	// chain[i].all is the operator joining i to i+1; shift to branch i+1.
	var root *selectPlan
	for i, b := range chain {
		plan, err := planSelectCTEOuter(catalog, b.sel, params, allowAdmin, ctes, outer)
		if err != nil {
			return nil, err
		}
		if i == 0 {
			root = plan
			continue
		}
		if len(plan.fields) != len(root.fields) {
			return nil, pgerr.New("42601", "each UNION query must have the same number of columns")
		}
		root.branches = append(root.branches, unionBranch{plan, chain[i-1].all})
	}
	// Common types across branches.
	b := &binder{params: params}
	for col := range root.fields {
		common := root.fields[col].Type
		for _, br := range root.branches {
			common = commonType(common, br.plan.fields[col].Type)
		}
		root.fields[col].Type = common
		root.targets[col].field.Type = common
		b.propagate(root.targets[col].expr, common)
		for _, br := range root.branches {
			br.plan.fields[col].Type = common
			br.plan.targets[col].field.Type = common
			b.propagate(br.plan.targets[col].expr, common)
		}
	}
	for _, inner := range ctes {
		root.cteTables = append(root.cteTables, inner.allTables()...)
	}
	tail := root.branches[len(root.branches)-1].plan
	root.finalOrder, root.finalLimit, root.finalOffset = tail.orderBy, tail.limit, tail.offset
	tail.orderBy, tail.limit, tail.offset = nil, nil, nil
	for i, o := range root.finalOrder {
		if o.expr != nil {
			if o.expr.kind != bColumn {
				return nil, pgerr.New("42P10", "for UNION, ORDER BY expressions must appear in select list")
			}
			found := false
			for j, f := range root.fields {
				if f.Name == o.expr.col.Name {
					root.finalOrder[i] = orderPlan{output: j, desc: o.desc, nullsFirst: o.nullsFirst}
					found = true
				}
			}
			if !found {
				return nil, pgerr.New("42P10", "for UNION, ORDER BY expressions must appear in select list")
			}
		}
	}
	return root, nil
}

// allTables is every real table a plan can touch: scope, CTEs, UNION
// branches, and bound subqueries recursively. Audit and skip derive from
// it, so a disclosure cannot hide in a subquery.
func (plan *selectPlan) allTables() []uint64 {
	seen := map[uint64]bool{}
	var out []uint64
	add := func(ids []uint64) {
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	add(realTableIDs(plan.scope))
	add(plan.cteTables)
	var exprs []*bound
	exprs = append(exprs, plan.push...)
	exprs = append(exprs, plan.residual, plan.having, plan.limit, plan.offset, plan.finalLimit, plan.finalOffset)
	exprs = append(exprs, plan.groupBy...)
	exprs = append(exprs, plan.aggregates...)
	for _, j := range plan.joins {
		exprs = append(exprs, j.on)
	}
	for _, o := range append(plan.orderBy, plan.finalOrder...) {
		exprs = append(exprs, o.expr)
	}
	for _, t := range plan.targets {
		exprs = append(exprs, t.expr)
	}
	exprs = append(exprs, plan.groupBy...)
	exprs = append(exprs, plan.aggregates...)
	for _, j := range plan.joins {
		exprs = append(exprs, j.on)
	}
	add(boundSubTables(exprs...))
	for _, b := range plan.branches {
		add(b.plan.allTables())
	}
	return out
}

func boundSubTables(exprs ...*bound) []uint64 {
	seen := map[uint64]bool{}
	var out []uint64
	var walk func(n *bound)
	walk = func(n *bound) {
		if n == nil {
			return
		}
		if n.sub != nil {
			for _, id := range n.sub.allTables() {
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
		}
		for _, a := range n.args {
			walk(a)
		}
		for _, w := range n.whens {
			walk(w.cond)
			walk(w.result)
		}
		walk(n.operand)
		walk(n.els)
	}
	for _, e := range exprs {
		walk(e)
	}
	return out
}

func cteSchema(name string, plan *selectPlan) *TableSchema {
	schema := &TableSchema{Name: name, Virtual: "cte", NextPhys: len(plan.fields)}
	for i, f := range plan.fields {
		schema.Columns = append(schema.Columns, Column{
			ID: uint64(i + 1), Name: f.Name, Type: f.Type, Phys: i,
		})
	}
	return schema
}

// allRefs merges column references across scope, CTEs, UNION branches,
// and subqueries, for EXPLAIN authorization.
func (plan *selectPlan) allRefs() map[uint64]map[uint64]bool {
	out := map[uint64]map[uint64]bool{}
	merge := func(m map[uint64]map[uint64]bool) {
		for table, cols := range m {
			if out[table] == nil {
				out[table] = map[uint64]bool{}
			}
			for c := range cols {
				out[table][c] = true
			}
		}
	}
	merge(plan.refs)
	for _, e := range plan.scope {
		if e.cte != nil {
			merge(e.cte.allRefs())
		}
	}
	for _, b := range plan.branches {
		merge(b.plan.allRefs())
	}
	var exprs []*bound
	exprs = append(exprs, plan.push...)
	exprs = append(exprs, plan.residual, plan.having)
	for _, t := range plan.targets {
		exprs = append(exprs, t.expr)
	}
	var walk func(n *bound)
	walk = func(n *bound) {
		if n == nil {
			return
		}
		if n.sub != nil {
			merge(n.sub.allRefs())
		}
		for _, a := range n.args {
			walk(a)
		}
		for _, w := range n.whens {
			walk(w.cond)
			walk(w.result)
		}
		walk(n.operand)
		walk(n.els)
	}
	for _, e := range exprs {
		walk(e)
	}
	return out
}

func boundHasSubquery(n *bound) bool {
	if n == nil {
		return false
	}
	if n.sub != nil {
		return true
	}
	for _, a := range n.args {
		if boundHasSubquery(a) {
			return true
		}
	}
	for _, w := range n.whens {
		if boundHasSubquery(w.cond) || boundHasSubquery(w.result) {
			return true
		}
	}
	return boundHasSubquery(n.operand) || boundHasSubquery(n.els)
}
