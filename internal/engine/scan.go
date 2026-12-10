package engine

import (
	"fmt"
	"math"

	"github.com/JttWest/nwr-model-a/internal/btree"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// This file is the single row source. Indexes return row IDs only; joins,
// aggregates, COPY, INSERT..SELECT, UPDATE and DELETE all consume scan()
// output. There is no second path to a row, which is what makes the privacy
// contract auditable: visibility, then RLS, then the user predicate, in
// that order, every time. Evaluating a user expression on a hidden row —
// even to discard it — is an oracle (1/id errors only if id 0 exists).

type rlsFilter struct {
	enabled bool
	denyAll bool // RLS on, no applicable policy
	using   []*bound
	check   []*bound
}

func (f *rlsFilter) allows(env *evalEnv, exprs []*bound) (bool, error) {
	if !f.enabled {
		return true, nil
	}
	if f.denyAll || len(exprs) == 0 {
		return false, nil
	}
	for _, e := range exprs {
		ok, err := env.evalBool(e)
		if err != nil {
			return false, err // policy errors fail the statement, never skip rows
		}
		if ok {
			return true, nil // permissive policies OR
		}
	}
	return false, nil
}

// rls returns the bound filter for a table+command in this statement.
func (sc *stmtCtx) rls(schema *TableSchema, scopeIdx int, command string) (*rlsFilter, error) {
	key := fmt.Sprintf("%d/%d/%s", schema.ID, scopeIdx, command)
	if f := sc.policyCache[key]; f != nil {
		return f, nil
	}
	f := &rlsFilter{}
	sc.policyCache[key] = f
	if sc.actor.isSuper() || !sc.policy.rlsEnabled(schema.ID) {
		return f, nil // superuser bypass is audited; owner does not bypass
	}
	f.enabled = true
	policies := sc.policy.applicablePolicies(sc.actor, schema.ID, command)
	if len(policies) == 0 {
		f.denyAll = true
		return f, nil
	}
	bindOne := func(pol Policy, kind string, cols map[string]uint64) (*bound, error) {
		expr := sc.policy.exprs[policyExprKey(schema.ID, pol.Name, kind)]
		if expr == nil {
			return nil, nil
		}
		b := &binder{
			scope:  []scopeEntry{{alias: schema.Name, schema: schema}},
			params: newParamTypes(nil), policyCols: cols,
		}
		n, err := b.bind(expr, types.TypeBool)
		if err != nil {
			return nil, err
		}
		if b.missing {
			// Column dropped since creation: this policy is false, not
			// absent and not a crash.
			return &bound{kind: bLiteral, val: types.Bool(false), typ: types.TypeBool}, nil
		}
		// Policy binds in single-table scope; shift to the statement scope.
		shiftTable(n, scopeIdx)
		return n, nil
	}
	for _, pol := range policies {
		using, err := bindOne(pol, "using", pol.UsingCols)
		if err != nil {
			return nil, err
		}
		check, err := bindOne(pol, "check", pol.CheckCols)
		if err != nil {
			return nil, err
		}
		if check == nil {
			check = using // WITH CHECK defaults to USING
		}
		if using != nil {
			f.using = append(f.using, using)
		}
		if check != nil {
			f.check = append(f.check, check)
		}
	}
	return f, nil
}

func shiftTable(n *bound, scopeIdx int) {
	if n == nil {
		return
	}
	if n.kind == bColumn {
		n.table = scopeIdx
	}
	for _, a := range n.args {
		shiftTable(a, scopeIdx)
	}
	for _, w := range n.whens {
		shiftTable(w.cond, scopeIdx)
		shiftTable(w.result, scopeIdx)
	}
	shiftTable(n.operand, scopeIdx)
	shiftTable(n.els, scopeIdx)
}

// authorizeTable requires a table privilege.
func (sc *stmtCtx) authorizeTable(schema *TableSchema, priv string) error {
	if !sc.policy.hasTablePriv(sc.actor, schema, priv) {
		return pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
	}
	return nil
}

// authorizeColumns requires priv on every referenced column (or the table).
// Static, before any row is touched: WHERE amount > 999999 on a denied
// column is 42501, not an empty result — empty-vs-error would be the oracle.
// The denied column is never named.
func (sc *stmtCtx) authorizeColumns(schema *TableSchema, colIDs map[uint64]bool, priv string) error {
	if sc.policy.hasTablePriv(sc.actor, schema, priv) {
		return nil
	}
	if len(colIDs) == 0 {
		// count(*) and friends: any column grant suffices, as PostgreSQL.
		for _, c := range schema.Columns {
			if sc.policy.hasColumnPriv(sc.actor, schema, c.ID, priv) {
				return nil
			}
		}
		return pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
	}
	for id := range colIDs {
		if !sc.policy.hasColumnPriv(sc.actor, schema, id, priv) {
			return pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
		}
	}
	return nil
}

// scanChoice is the planner's decision for one table scan.
type scanChoice struct {
	index   *IndexDef // nil = sequential
	lo, hi  *btree.Bound
	estRows float64
}

func (c scanChoice) describe(schema *TableSchema) string {
	if c.index != nil {
		return fmt.Sprintf("Index Scan using %s on %s", c.index.Name, schema.Name)
	}
	return fmt.Sprintf("Seq Scan on %s", schema.Name)
}

func conjuncts(n *bound) []*bound {
	if n == nil {
		return nil
	}
	if n.kind == bBinary && n.op == "and" {
		return append(conjuncts(n.args[0]), conjuncts(n.args[1])...)
	}
	return []*bound{n}
}

func isConstExpr(n *bound) bool {
	switch n.kind {
	case bLiteral, bParam, bSpecial:
		return true
	case bCast, bUnary:
		return isConstExpr(n.args[0])
	case bBinary:
		return isConstExpr(n.args[0]) && isConstExpr(n.args[1])
	}
	return false
}

var flipOp = map[string]string{"=": "=", "<": ">", "<=": ">=", ">": "<", ">=": "<="}

// chooseScan is the cost-based planner for a single table: sequential cost
// is live rows; index cost is descent plus estimated candidates at random-
// access weight. Estimates come from ANALYZE distinct counts when present,
// documented defaults otherwise. Only top-level AND conjuncts of the form
// column op constant on an indexed column qualify, and the heap fetch
// rechecks everything — the index can only be wrong about speed.
func (sc *stmtCtx) chooseScan(schema *TableSchema, scopeIdx int, push *bound) scanChoice {
	h := sc.db.heaps[schema.ID]
	live := 0
	if h != nil {
		live = h.live
	}
	seq := scanChoice{estRows: float64(live)}
	if push == nil || h == nil || !sc.session.gucBool("enable_indexscan") {
		return seq
	}
	if sc.session.txn != nil && sc.session.txn.dirty(schema.ID) {
		return seq // own writes are not in the B-tree: seq-scan the overlay
	}
	type candidate struct {
		idx    *IndexDef
		lo, hi *btree.Bound
		eq     bool
	}
	byIndex := map[uint64]*candidate{}
	for _, c := range conjuncts(push) {
		if c.kind != bBinary {
			continue
		}
		if _, ok := flipOp[c.op]; !ok {
			continue
		}
		colNode, constNode, op := c.args[0], c.args[1], c.op
		if colNode.kind != bColumn || !isConstExpr(constNode) {
			colNode, constNode, op = c.args[1], c.args[0], flipOp[c.op]
		}
		if colNode.kind != bColumn || colNode.table != scopeIdx || !isConstExpr(constNode) {
			continue
		}
		idx := schema.indexOn(colNode.col.ID)
		if idx == nil || h.indexes[idx.ID] == nil {
			continue
		}
		v, err := sc.env(nil).eval(constNode)
		if err != nil || v.IsNull() {
			continue // the predicate itself will raise or filter; scan seq
		}
		if constNode.untyped && v.Kind == types.KindText && colNode.col.Type != types.TypeText {
			parsed, err := types.ParseText(v.S, colNode.col.Type)
			if err != nil {
				continue
			}
			v = parsed
		}
		if v.Type() != colNode.col.Type {
			// int constant on a double column (or vice versa): widen the
			// bound, or skip the index when widening could lose precision.
			coerced, err := types.Coerce(v, colNode.col.Type)
			if err != nil || (colNode.col.Type == types.TypeInt && v.Kind == types.KindFloat) {
				continue
			}
			v = coerced
		}
		cand := byIndex[idx.ID]
		if cand == nil {
			cand = &candidate{idx: idx}
			byIndex[idx.ID] = cand
		}
		switch op {
		case "=":
			cand.lo = &btree.Bound{V: v, Inclusive: true}
			cand.hi = &btree.Bound{V: v, Inclusive: true}
			cand.eq = true
		case ">=":
			cand.lo = tighterLo(cand.lo, &btree.Bound{V: v, Inclusive: true})
		case ">":
			cand.lo = tighterLo(cand.lo, &btree.Bound{V: v})
		case "<=":
			cand.hi = tighterHi(cand.hi, &btree.Bound{V: v, Inclusive: true})
		case "<":
			cand.hi = tighterHi(cand.hi, &btree.Bound{V: v})
		}
	}
	best := seq
	bestCost := float64(live)
	if !sc.session.gucBool("enable_seqscan") {
		bestCost = math.Inf(1)
	}
	for _, cand := range byIndex {
		distinct := max(1, live/10)
		if st, ok := sc.db.stats[cand.idx.ID]; ok && st.distinct > 0 {
			distinct = st.distinct
		}
		est := float64(live) / 3
		if cand.eq {
			est = max(1, float64(live)/float64(distinct))
		} else if cand.lo != nil && cand.hi != nil {
			est = float64(live) / 10
		}
		cost := 4*math.Log2(float64(live+2)) + 2*est
		if cost < bestCost {
			bestCost = cost
			best = scanChoice{index: cand.idx, lo: cand.lo, hi: cand.hi, estRows: est}
		}
	}
	return best
}

func tighterLo(a, b *btree.Bound) *btree.Bound {
	if a == nil || types.TotalOrder(b.V, a.V) > 0 {
		return b
	}
	return a
}

func tighterHi(a, b *btree.Bound) *btree.Bound {
	if a == nil || types.TotalOrder(b.V, a.V) < 0 {
		return b
	}
	return a
}

// scan returns visible, policy-authorized rows, with the pushed predicate
// applied last. alsoSelect applies SELECT policies too (UPDATE/DELETE that
// read columns, per PostgreSQL). Caller holds the state read lock.
func (sc *stmtCtx) scan(schema *TableSchema, scopeIdx, scopeSize int, command string,
	push *bound, alsoSelect bool) ([]rowData, scanChoice, error) {
	if sc.session.txn != nil {
		sc.session.txn.readTables[schema.ID] = true
	}
	filter, err := sc.rls(schema, scopeIdx, command)
	if err != nil {
		return nil, scanChoice{}, err
	}
	var selectFilter *rlsFilter
	if alsoSelect && command != "SELECT" {
		if selectFilter, err = sc.rls(schema, scopeIdx, "SELECT"); err != nil {
			return nil, scanChoice{}, err
		}
	}
	if schema.Virtual != "" {
		rows := sc.db.virtualRows(schema, sc)
		out := rows[:0]
		scope := make([]rowData, scopeSize)
		for _, row := range rows {
			scope[scopeIdx] = row
			if push == nil {
				out = append(out, row)
				continue
			}
			ok, err := sc.env(scope).evalBool(push)
			if err != nil {
				return nil, scanChoice{}, err
			}
			if ok {
				out = append(out, row)
			}
		}
		return out, scanChoice{}, nil
	}
	choice := sc.chooseScan(schema, scopeIdx, push)
	h := sc.db.heaps[schema.ID]
	if h == nil {
		h = newHeapTable()
	}
	var candidates []rowData
	if choice.index != nil {
		seen := map[uint64]bool{}
		h.indexes[choice.index.ID].Scan(choice.lo, choice.hi, func(k btree.Key) bool {
			if !seen[k.Row] {
				seen[k.Row] = true
				if v := visibleAt(h.rows[k.Row], sc.snapshot); v != nil {
					candidates = append(candidates, rowData{values: v.Values, rowID: k.Row, seq: v.Seq, present: true})
				}
			}
			return true
		})
	} else {
		candidates = sc.seqCandidates(schema, h)
	}
	out := candidates[:0]
	rows := make([]rowData, scopeSize)
	env := sc.env(rows) // reused per row: scans are the hot path
	for _, row := range candidates {
		if err := sc.checkCtx(); err != nil {
			return nil, choice, err
		}
		rows[scopeIdx] = row
		ok, err := filter.allows(env, filter.using)
		if err != nil {
			return nil, choice, err
		}
		if !ok {
			continue
		}
		if selectFilter != nil {
			ok, err = selectFilter.allows(env, selectFilter.using)
			if err != nil {
				return nil, choice, err
			}
			if !ok {
				continue
			}
		}
		if push != nil {
			ok, err = env.evalBool(push)
			if err != nil {
				return nil, choice, err
			}
			if !ok {
				continue
			}
		}
		out = append(out, row)
		if len(out) > sc.db.opts.MaxRows {
			return nil, choice, pgerr.New("54000",
				"statement materialization exceeds %d rows", sc.db.opts.MaxRows)
		}
	}
	return out, choice, nil
}

// seqCandidates merges committed visibility with the transaction overlay:
// own inserts appear, own updates shadow, own deletes vanish.
func (sc *stmtCtx) seqCandidates(schema *TableSchema, h *heapTable) []rowData {
	var overlay map[uint64]*pendingRow
	if sc.session.txn != nil {
		overlay = sc.session.txn.writes[schema.ID]
	}
	out := make([]rowData, 0, min(h.live+len(overlay), sc.db.opts.MaxRows))
	var seen map[uint64]bool
	if len(overlay) > 0 {
		seen = make(map[uint64]bool, len(h.order))
	}
	for _, rowID := range h.order {
		if seen != nil {
			seen[rowID] = true
		}
		if p, ok := overlay[rowID]; ok {
			if !p.deleted {
				out = append(out, rowData{values: p.values, rowID: rowID, seq: p.baseSeq, present: true})
			}
			continue
		}
		if v := visibleAt(h.rows[rowID], sc.snapshot); v != nil {
			out = append(out, rowData{values: v.Values, rowID: rowID, seq: v.Seq, present: true})
		}
	}
	if sc.session.txn != nil {
		for _, key := range sc.session.txn.writeOrder {
			if key.tableID != schema.ID || seen[key.rowID] {
				continue
			}
			if p := overlay[key.rowID]; p != nil && !p.deleted {
				out = append(out, rowData{values: p.values, rowID: key.rowID, present: true})
			}
		}
	}
	return out
}

// explainChoice reports scan shape from eligibility alone — never live
// counts or ANALYZE statistics, whose thresholds are a hidden-cardinality
// oracle for RLS-restricted users.
func (sc *stmtCtx) explainChoice(schema *TableSchema, scopeIdx int, push *bound) scanChoice {
	if push != nil {
		for _, c := range conjuncts(push) {
			if c.kind != bBinary {
				continue
			}
			if _, ok := flipOp[c.op]; !ok {
				continue
			}
			for _, side := range c.args {
				if side.kind == bColumn && side.table == scopeIdx {
					if idx := schema.indexOn(side.col.ID); idx != nil {
						return scanChoice{index: idx}
					}
				}
			}
		}
	}
	return scanChoice{}
}
