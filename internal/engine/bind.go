package engine

import (
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Bound expressions are the executor's form of SQL: column references
// resolved to (scope index, column), functions validated, aggregates
// lifted out, types inferred. Binding happens against one catalog snapshot
// per statement (or per prepared-plan epoch); the evaluator then never does
// a name lookup, which is both the performance story and the reason a
// privilege check on bound column IDs cannot be evaded by spelling.
type boundKind uint8

const (
	bLiteral boundKind = iota
	bParam
	bColumn
	bSpecial
	bUnary
	bBinary
	bIsNull
	bIsBool
	bIn
	bBetween
	bLike
	bCast
	bFunc
	bCase
	bAgg // index into the statement's aggregate list
	bDefault
	bSubquery
)

type bound struct {
	kind     boundKind
	typ      types.Type
	val      types.Value
	untyped  bool // string/NULL literal: context may reinterpret it
	param    int
	table    int     // scope index, bColumn
	col      *Column // bColumn
	tableID  uint64
	op       string
	name     string // function / special
	not      bool
	star     bool
	ilike    bool
	distinct bool // aggregate DISTINCT
	args     []*bound
	whens    []boundWhen
	operand  *bound // CASE operand, nil for searched
	els      *bound // CASE ELSE, nil = NULL
	agg      int
	castLen  int
	sub      *selectPlan
}

type boundWhen struct{ cond, result *bound }

// scopeEntry is one table visible to an expression.
type scopeEntry struct {
	alias  string
	schema *TableSchema
	cte    *selectPlan
}

// paramTypes accumulates $n type constraints during binding.
type paramTypes struct {
	types    map[int]types.Type
	declared map[int]bool
	max      int
	nodes    []*bound
}

func newParamTypes(declared []types.Type) *paramTypes {
	p := &paramTypes{types: map[int]types.Type{}, declared: map[int]bool{}}
	for i, t := range declared {
		p.max = max(p.max, i+1)
		if t != types.TypeUnknown {
			p.types[i+1] = t
			p.declared[i+1] = true
		}
	}
	return p
}

// constrain records a context's demand on $n. Declared types win; numeric
// demands widen; anything else conflicting is PostgreSQL's 42804.
func (p *paramTypes) constrain(n int, t types.Type) error {
	if t == types.TypeUnknown {
		return nil
	}
	p.max = max(p.max, n)
	if p.declared[n] {
		return nil
	}
	cur, ok := p.types[n]
	if !ok {
		p.types[n] = t
		return nil
	}
	if cur == t {
		return nil
	}
	if isNumericType(cur) && isNumericType(t) {
		p.types[n] = types.TypeFloat
		return nil
	}
	return pgerr.New(pgerr.DatatypeMismatch, "inconsistent types deduced for parameter $%d", n)
}

func isNumericType(t types.Type) bool { return t == types.TypeInt || t == types.TypeFloat }

// finish patches param nodes with final types (unconstrained = text) and
// returns the $1..$max type list for the wire.
func (p *paramTypes) finish() []types.Type {
	out := make([]types.Type, p.max)
	for i := range out {
		if t, ok := p.types[i+1]; ok {
			out[i] = t
		} else {
			out[i] = types.TypeText
		}
	}
	for _, n := range p.nodes {
		n.typ = out[n.param-1]
	}
	return out
}

type binder struct {
	scope  []scopeEntry
	params *paramTypes
	// refs collects user-expression column references by table ID, for
	// column-privilege checks. Policy expressions bind with refs nil:
	// a policy may read columns the caller cannot.
	refs       map[uint64]map[uint64]bool
	allowAgg   bool
	allowAdmin bool // pg_promote/catchup: bare no-FROM SELECT only
	aggregates []*bound
	// policyCols, when set, resolves names through stored column IDs.
	policyCols map[string]uint64
	missing    bool // a policy column ID no longer exists: policy is false
	depth      int
	catalog    *Catalog
	outer      []scopeEntry
	correlated bool
}

func (b *binder) ref(tableID, columnID uint64) {
	if b.refs == nil {
		return
	}
	if b.refs[tableID] == nil {
		b.refs[tableID] = map[uint64]bool{}
	}
	b.refs[tableID][columnID] = true
}

var aggregateNames = map[string]bool{
	"count": true, "sum": true, "avg": true, "min": true, "max": true,
	"bool_and": true, "bool_or": true, "string_agg": true, "every": true,
}

func isAggregate(name string) bool { return aggregateNames[name] }

// containsAggregate reports whether an AST expression mentions an aggregate
// (used to reject aggregates in WHERE and to detect grouped queries).
func containsAggregate(e sql.Expr) bool {
	found := false
	walkExpr(e, func(x sql.Expr) {
		if fc, ok := x.(*sql.FuncCall); ok && isAggregate(fc.Name) {
			found = true
		}
	})
	return found
}

func walkExpr(e sql.Expr, fn func(sql.Expr)) {
	if e == nil {
		return
	}
	fn(e)
	switch e := e.(type) {
	case *sql.Unary:
		walkExpr(e.X, fn)
	case *sql.Binary:
		walkExpr(e.L, fn)
		walkExpr(e.R, fn)
	case *sql.IsNull:
		walkExpr(e.X, fn)
	case *sql.IsBool:
		walkExpr(e.X, fn)
	case *sql.In:
		walkExpr(e.X, fn)
		for _, x := range e.List {
			walkExpr(x, fn)
		}
	case *sql.Between:
		walkExpr(e.X, fn)
		walkExpr(e.Lo, fn)
		walkExpr(e.Hi, fn)
	case *sql.Like:
		walkExpr(e.X, fn)
		walkExpr(e.Pattern, fn)
	case *sql.Cast:
		walkExpr(e.X, fn)
	case *sql.FuncCall:
		for _, a := range e.Args {
			walkExpr(a, fn)
		}
	case *sql.Case:
		walkExpr(e.Operand, fn)
		for _, w := range e.Whens {
			walkExpr(w.Cond, fn)
			walkExpr(w.Result, fn)
		}
		walkExpr(e.Else, fn)
	}
}

// columnNamesOf collects unqualified column names an expression mentions
// (policy creation resolves them to IDs).
func columnNamesOf(e sql.Expr) []string {
	seen := map[string]bool{}
	var out []string
	walkExpr(e, func(x sql.Expr) {
		if c, ok := x.(*sql.ColumnRef); ok && !seen[c.Name] {
			seen[c.Name] = true
			out = append(out, c.Name)
		}
	})
	return out
}

func hasParam(e sql.Expr) bool {
	found := false
	walkExpr(e, func(x sql.Expr) {
		if _, ok := x.(*sql.Param); ok {
			found = true
		}
	})
	return found
}

// bind resolves one expression. hint is the type context demands (assignment
// target, LIMIT, ...), used only for parameter inference.
func (b *binder) bind(e sql.Expr, hint types.Type) (*bound, error) {
	n, err := b.bindInner(e, hint)
	if err == nil && hint != types.TypeUnknown {
		b.propagate(n, hint)
	}
	if err == nil && hint == types.TypeBool && n.typ != types.TypeUnknown && n.typ != types.TypeBool {
		return nil, pgerr.New(pgerr.DatatypeMismatch,
			"argument must be type boolean, not type %s", n.typ)
	}
	return n, err
}

func (b *binder) bindInner(e sql.Expr, hint types.Type) (*bound, error) {
	b.depth++
	defer func() { b.depth-- }()
	if b.depth > 2000 {
		return nil, pgerr.New(pgerr.SyntaxError, "expression too deeply nested")
	}
	switch e := e.(type) {
	case *sql.Literal:
		typ := e.Val.Type()
		if e.Untyped {
			typ = types.TypeUnknown
		}
		return &bound{kind: bLiteral, typ: typ, val: e.Val, untyped: e.Untyped}, nil
	case *sql.Param:
		if err := b.params.constrain(e.N, hint); err != nil {
			return nil, err
		}
		b.params.max = max(b.params.max, e.N)
		n := &bound{kind: bParam, param: e.N, typ: b.params.types[e.N]}
		b.params.nodes = append(b.params.nodes, n)
		return n, nil
	case *sql.ColumnRef:
		return b.bindColumn(e)
	case *sql.Special:
		return &bound{kind: bSpecial, name: e.Name, typ: types.TypeText}, nil
	case *sql.Default:
		return &bound{kind: bDefault}, nil
	case *sql.Unary:
		xHint := hint
		if e.Op == "not" {
			xHint = types.TypeBool
		}
		x, err := b.bind(e.X, xHint)
		if err != nil {
			return nil, err
		}
		typ := x.typ
		if e.Op == "not" {
			typ = types.TypeBool
		} else if typ == types.TypeUnknown {
			typ = types.TypeInt
			b.propagate(x, typ)
		}
		return &bound{kind: bUnary, op: e.Op, args: []*bound{x}, typ: typ}, nil
	case *sql.Binary:
		return b.bindBinary(e)
	case *sql.IsNull:
		x, err := b.bind(e.X, types.TypeUnknown)
		if err != nil {
			return nil, err
		}
		return &bound{kind: bIsNull, not: e.Not, args: []*bound{x}, typ: types.TypeBool}, nil
	case *sql.IsBool:
		x, err := b.bind(e.X, types.TypeBool)
		if err != nil {
			return nil, err
		}
		return &bound{kind: bIsBool, not: e.Not, val: types.Bool(e.Val), args: []*bound{x}, typ: types.TypeBool}, nil
	case *sql.In:
		x, err := b.bind(e.X, types.TypeUnknown)
		if err != nil {
			return nil, err
		}
		if e.Sub != nil {
			plan, err := b.planSubquery(e.Sub)
			if err != nil {
				return nil, err
			}
			if len(plan.fields) != 1 {
				return nil, pgerr.New("42601", "subquery must return only one column")
			}
			b.propagate(x, plan.fields[0].Type)
			return &bound{kind: bIn, not: e.Not, args: []*bound{x}, sub: plan, typ: types.TypeBool}, nil
		}
		args := []*bound{x}
		for _, item := range e.List {
			n, err := b.bind(item, x.typ)
			if err != nil {
				return nil, err
			}
			if err := b.constrainPair(x, n); err != nil {
				return nil, err
			}
			args = append(args, n)
		}
		return &bound{kind: bIn, not: e.Not, args: args, typ: types.TypeBool}, nil
	case *sql.Between:
		x, err := b.bind(e.X, types.TypeUnknown)
		if err != nil {
			return nil, err
		}
		lo, err := b.bind(e.Lo, x.typ)
		if err != nil {
			return nil, err
		}
		hi, err := b.bind(e.Hi, x.typ)
		if err != nil {
			return nil, err
		}
		if err := b.constrainPair(x, lo); err != nil {
			return nil, err
		}
		if err := b.constrainPair(x, hi); err != nil {
			return nil, err
		}
		return &bound{kind: bBetween, not: e.Not, args: []*bound{x, lo, hi}, typ: types.TypeBool}, nil
	case *sql.Like:
		x, err := b.bind(e.X, types.TypeText)
		if err != nil {
			return nil, err
		}
		pat, err := b.bind(e.Pattern, types.TypeText)
		if err != nil {
			return nil, err
		}
		return &bound{kind: bLike, not: e.Not, ilike: e.ILike, args: []*bound{x, pat}, typ: types.TypeBool}, nil
	case *sql.Cast:
		x, err := b.bind(e.X, types.TypeUnknown)
		if err != nil {
			return nil, err
		}
		// $1::bigint describes $1 as bigint (the canonical driver fix-up);
		// innermost cast only, so $1::text::regtype stays text.
		if x.kind == bParam && e.Len >= 0 {
			b.params.constrain(x.param, e.Type)
		}
		return &bound{kind: bCast, args: []*bound{x}, typ: e.Type, castLen: e.Len}, nil
	case *sql.FuncCall:
		return b.bindFunc(e, hint)
	case *sql.Case:
		return b.bindCase(e, hint)
	case *sql.Subquery:
		plan, err := b.planSubquery(e.Select)
		if err != nil {
			return nil, err
		}
		typ := types.TypeBool
		if !e.Exists {
			if len(plan.fields) != 1 {
				return nil, pgerr.New("42601", "subquery must return only one column")
			}
			typ = plan.fields[0].Type
		}
		return &bound{kind: bSubquery, sub: plan, typ: typ, not: e.Exists}, nil
	}
	return nil, pgerr.New(pgerr.InternalError, "unbindable expression %T", e)
}

// constrainPair propagates a known type onto a direct parameter opposite it.
func (b *binder) constrainPair(a, c *bound) error {
	if p := directParam(a); p != nil {
		if err := b.params.constrain(p.param, c.typ); err != nil {
			return err
		}
	}
	if p := directParam(c); p != nil {
		return b.params.constrain(p.param, a.typ)
	}
	return nil
}

func (b *binder) bindBinary(e *sql.Binary) (*bound, error) {
	sideHint := types.TypeUnknown
	if e.Op == "and" || e.Op == "or" {
		sideHint = types.TypeBool
	}
	l, err := b.bind(e.L, sideHint)
	if err != nil {
		return nil, err
	}
	rHint := sideHint
	if rHint == types.TypeUnknown {
		rHint = l.typ
	}
	r, err := b.bind(e.R, rHint)
	if err != nil {
		return nil, err
	}
	if l.typ == types.TypeUnknown || directParam(l) != nil {
		b.propagate(l, r.typ)
	}
	b.propagate(l, r.typ)
	b.propagate(r, l.typ)
	switch e.Op {
	case "=", "<>", "<", "<=", ">", ">=":
		if err := b.constrainPair(l, r); err != nil {
			return nil, err
		}
		if !typesComparable(l.typ, r.typ) {
			return nil, pgerr.New(pgerr.UndefinedFunction,
				"operator does not exist: %s %s %s", l.typ, e.Op, r.typ)
		}
		return &bound{kind: bBinary, op: e.Op, args: []*bound{l, r}, typ: types.TypeBool}, nil
	case "and", "or":
		for _, side := range []*bound{l, r} {
			if side.typ != types.TypeUnknown && side.typ != types.TypeBool {
				return nil, pgerr.New(pgerr.DatatypeMismatch,
					"argument of %s must be type boolean, not type %s", e.Op, side.typ)
			}
		}
		return &bound{kind: bBinary, op: e.Op, args: []*bound{l, r}, typ: types.TypeBool}, nil
	case "||":
		if l.kind == bParam {
			b.params.constrain(l.param, types.TypeText)
		}
		if r.kind == bParam {
			b.params.constrain(r.param, types.TypeText)
		}
		return &bound{kind: bBinary, op: e.Op, args: []*bound{l, r}, typ: types.TypeText}, nil
	default: // arithmetic
		if err := b.constrainPair(l, r); err != nil {
			return nil, err
		}
		for _, side := range []*bound{l, r} {
			if side.typ == types.TypeText || side.typ == types.TypeBool {
				return nil, pgerr.New(pgerr.UndefinedFunction,
					"operator does not exist: %s %s %s", l.typ, e.Op, r.typ)
			}
		}
		typ := types.TypeInt
		if l.typ == types.TypeFloat || r.typ == types.TypeFloat {
			typ = types.TypeFloat
		}
		if l.typ == types.TypeTimestamp && r.typ == types.TypeTimestamp {
			typ = types.TypeInterval
		} else if l.typ == types.TypeTimestamp || r.typ == types.TypeTimestamp {
			typ = types.TypeTimestamp
		} else if l.typ == types.TypeInterval || r.typ == types.TypeInterval {
			typ = types.TypeInterval
		}
		return &bound{kind: bBinary, op: e.Op, args: []*bound{l, r}, typ: typ}, nil
	}
}

func (b *binder) bindColumn(e *sql.ColumnRef) (*bound, error) {
	if b.policyCols != nil {
		// Policy expression: the stored ID decides, not today's name.
		if len(b.scope) != 1 {
			return nil, pgerr.New(pgerr.InternalError, "policy bound outside single-table scope")
		}
		schema := b.scope[0].schema
		id, ok := b.policyCols[e.Name]
		if !ok {
			b.missing = true
			return &bound{kind: bLiteral, val: types.Null, untyped: true}, nil
		}
		col := schema.columnByID(id)
		if col == nil {
			b.missing = true // column dropped since: policy evaluates false
			return &bound{kind: bLiteral, val: types.Null, untyped: true}, nil
		}
		return &bound{kind: bColumn, table: 0, col: col, tableID: schema.ID, typ: col.Type}, nil
	}
	var found *bound
	for i, entry := range b.scope {
		if e.Qualifier != "" && e.Qualifier != entry.alias {
			continue
		}
		col := entry.schema.columnByName(e.Name)
		if col == nil {
			continue
		}
		if found != nil {
			return nil, pgerr.New(pgerr.AmbiguousColumn, "column reference %q is ambiguous", e.Name)
		}
		found = &bound{kind: bColumn, table: i, col: col, tableID: entry.schema.ID, typ: col.Type}
	}
	if found == nil && len(b.outer) > 0 {
		for i, entry := range b.outer {
			if e.Qualifier != "" && e.Qualifier != entry.alias {
				continue
			}
			if col := entry.schema.columnByName(e.Name); col != nil {
				b.correlated = true
				found = &bound{kind: bColumn, table: len(b.scope) + i, col: col, tableID: entry.schema.ID, typ: col.Type}
				break
			}
		}
	}
	if found == nil {
		if e.Qualifier != "" {
			known := false
			for _, entry := range b.scope {
				known = known || entry.alias == e.Qualifier
			}
			if !known {
				return nil, pgerr.New(pgerr.UndefinedTable,
					"missing FROM-clause entry for table %q", e.Qualifier)
			}
			return nil, pgerr.New(pgerr.UndefinedColumn, "column %s.%s does not exist", e.Qualifier, e.Name)
		}
		return nil, pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", e.Name)
	}
	b.ref(found.tableID, found.col.ID)
	return found, nil
}

// scalarFuncs is the closed function set: name -> (minArgs, maxArgs, result
// type rule). Unknown functions are 42883 at bind time, as PostgreSQL.
type funcSig struct {
	min, max int
	result   types.Type // TypeUnknown = first argument's type
	argHint  types.Type
}

var scalarFuncs = map[string]funcSig{
	"lower": {1, 1, types.TypeText, types.TypeText}, "upper": {1, 1, types.TypeText, types.TypeText},
	"length": {1, 1, types.TypeInt, types.TypeText}, "char_length": {1, 1, types.TypeInt, types.TypeText},
	"octet_length": {1, 1, types.TypeInt, types.TypeText},
	"trim":         {1, 1, types.TypeText, types.TypeText}, "btrim": {1, 2, types.TypeText, types.TypeText},
	"ltrim": {1, 2, types.TypeText, types.TypeText}, "rtrim": {1, 2, types.TypeText, types.TypeText},
	"replace": {3, 3, types.TypeText, types.TypeText},
	"substr":  {2, 3, types.TypeText, types.TypeText}, "substring": {2, 3, types.TypeText, types.TypeText},
	"left": {2, 2, types.TypeText, types.TypeText}, "right": {2, 2, types.TypeText, types.TypeText},
	"concat":      {1, 64, types.TypeText, types.TypeUnknown},
	"starts_with": {2, 2, types.TypeBool, types.TypeText},
	"abs":         {1, 1, types.TypeUnknown, types.TypeUnknown},
	"ceil":        {1, 1, types.TypeFloat, types.TypeFloat}, "ceiling": {1, 1, types.TypeFloat, types.TypeFloat},
	"floor": {1, 1, types.TypeFloat, types.TypeFloat}, "round": {1, 2, types.TypeFloat, types.TypeFloat},
	"sqrt": {1, 1, types.TypeFloat, types.TypeFloat}, "power": {2, 2, types.TypeFloat, types.TypeFloat},
	"mod":                    {2, 2, types.TypeUnknown, types.TypeUnknown},
	"coalesce":               {1, 64, types.TypeUnknown, types.TypeUnknown},
	"nullif":                 {2, 2, types.TypeUnknown, types.TypeUnknown},
	"greatest":               {1, 64, types.TypeUnknown, types.TypeUnknown},
	"least":                  {1, 64, types.TypeUnknown, types.TypeUnknown},
	"version":                {0, 0, types.TypeText, types.TypeUnknown},
	"current_database":       {0, 0, types.TypeText, types.TypeUnknown},
	"current_schema":         {0, 0, types.TypeText, types.TypeUnknown},
	"pg_backend_pid":         {0, 0, types.TypeInt, types.TypeUnknown},
	"pg_is_in_recovery":      {0, 0, types.TypeBool, types.TypeUnknown},
	"current_setting":        {1, 2, types.TypeText, types.TypeText},
	"set_config":             {3, 3, types.TypeText, types.TypeText},
	"pg_promote":             {0, 2, types.TypeBool, types.TypeUnknown},
	"privdb_policy_version":  {0, 0, types.TypeInt, types.TypeUnknown},
	"privdb_data_seq":        {0, 0, types.TypeInt, types.TypeUnknown},
	"privdb_replica_catchup": {0, 1, types.TypeText, types.TypeText},
	"to_regclass":            {1, 1, types.TypeInt, types.TypeText},
	"nextval":                {1, 1, types.TypeInt, types.TypeText},
	"currval":                {1, 1, types.TypeInt, types.TypeText},
	"setval":                 {2, 3, types.TypeInt, types.TypeUnknown},
	"now":                    {0, 0, types.TypeTimestamp, types.TypeUnknown},
	"clock_timestamp":        {0, 0, types.TypeTimestamp, types.TypeUnknown},
	"statement_timestamp":    {0, 0, types.TypeTimestamp, types.TypeUnknown},
	"date_trunc":             {2, 2, types.TypeTimestamp, types.TypeUnknown},
	"extract":                {2, 2, types.TypeFloat, types.TypeUnknown},
	"date_part":              {2, 2, types.TypeFloat, types.TypeUnknown},
	"format_type":            {2, 2, types.TypeText, types.TypeInt},
}

func (b *binder) bindFunc(e *sql.FuncCall, hint types.Type) (*bound, error) {
	if isAggregate(e.Name) {
		if !b.allowAgg {
			return nil, pgerr.New("42803", "aggregate functions are not allowed here")
		}
		agg := &bound{kind: bFunc, name: e.Name, star: e.Star, distinct: e.Distinct}
		for _, a := range e.Args {
			if containsAggregate(a) {
				return nil, pgerr.New("42803", "aggregate function calls cannot be nested")
			}
			n, err := b.bind(a, types.TypeUnknown)
			if err != nil {
				return nil, err
			}
			agg.args = append(agg.args, n)
		}
		if len(agg.args) > 0 {
			at := agg.args[0].typ
			if (e.Name == "sum" || e.Name == "avg") && (at == types.TypeText || at == types.TypeBool) {
				return nil, pgerr.New(pgerr.UndefinedFunction, "function %s(%s) does not exist", e.Name, at)
			}
			if (e.Name == "bool_and" || e.Name == "bool_or" || e.Name == "every") &&
				at != types.TypeUnknown && at != types.TypeBool {
				return nil, pgerr.New(pgerr.UndefinedFunction, "function %s(%s) does not exist", e.Name, at)
			}
		}
		if (e.Name == "sum" || e.Name == "avg") && len(agg.args) > 0 && agg.args[0].typ == types.TypeUnknown {
			b.propagate(agg.args[0], types.TypeInt)
			agg.args[0].typ = types.TypeInt
		}
		agg.typ = aggregateType(e.Name, agg.args)
		if err := validateAggregate(agg); err != nil {
			return nil, err
		}
		b.aggregates = append(b.aggregates, agg)
		return &bound{kind: bAgg, agg: len(b.aggregates) - 1, typ: agg.typ, name: e.Name}, nil
	}
	if (e.Name == "pg_promote" || e.Name == "privdb_replica_catchup") && !b.allowAdmin {
		return nil, pgerr.New(pgerr.InsufficientPrivilege,
			"%s may only be called as a bare SELECT (it takes commit/policy locks)", e.Name)
	}
	if e.Distinct {
		return nil, pgerr.New(pgerr.SyntaxError, "DISTINCT is only valid in aggregates")
	}
	sig, ok := scalarFuncs[e.Name]
	if !ok {
		switch e.Name {
		case "current_date":
			return nil, pgerr.Unsupported("date type (use timestamptz)")
		case "pg_advisory_lock", "pg_try_advisory_lock", "pg_advisory_xact_lock":
			return nil, pgerr.Unsupported("advisory locks (a fake-true lock corrupts migrations)")
		case "random", "gen_random_uuid", "uuid_generate_v4":
			return nil, pgerr.Unsupported("function " + e.Name)
		}
		return nil, pgerr.New(pgerr.UndefinedFunction, "function %s does not exist", e.Name)
	}
	if e.Star || len(e.Args) < sig.min || len(e.Args) > sig.max {
		return nil, pgerr.New(pgerr.UndefinedFunction,
			"function %s with %d arguments does not exist", e.Name, len(e.Args))
	}
	n := &bound{kind: bFunc, name: e.Name}
	for i, a := range e.Args {
		argHint := funcArgHint(e.Name, i, sig.argHint)
		if argHint == types.TypeUnknown {
			argHint = hint
		}
		arg, err := b.bind(a, argHint)
		if err != nil {
			return nil, err
		}
		n.args = append(n.args, arg)
	}
	if e.Name == "coalesce" || e.Name == "greatest" || e.Name == "least" || e.Name == "nullif" {
		common := types.TypeUnknown
		for _, a := range n.args {
			common = commonType(common, a.typ)
		}
		for _, a := range n.args {
			b.propagate(a, common)
		}
	}
	n.typ = sig.result
	if n.typ == types.TypeUnknown {
		for _, a := range n.args {
			n.typ = commonType(n.typ, a.typ)
		}
		if e.Name == "abs" || e.Name == "mod" {
			if n.typ == types.TypeText || n.typ == types.TypeUnknown {
				n.typ = types.TypeInt
			}
			for _, a := range n.args {
				b.propagate(a, n.typ)
			}
		}
	}
	return n, nil
}

func aggregateType(name string, args []*bound) types.Type {
	switch name {
	case "count":
		return types.TypeInt
	case "avg":
		return types.TypeFloat
	case "bool_and", "bool_or", "every":
		return types.TypeBool
	case "string_agg":
		return types.TypeText
	}
	if len(args) > 0 {
		return args[0].typ
	}
	return types.TypeUnknown
}

func validateAggregate(agg *bound) error {
	switch agg.name {
	case "count":
		if agg.star || len(agg.args) == 1 {
			return nil
		}
	case "string_agg":
		if len(agg.args) == 2 {
			return nil
		}
	default:
		if len(agg.args) == 1 && !agg.star {
			return nil
		}
	}
	return pgerr.New(pgerr.UndefinedFunction, "aggregate %s with these arguments does not exist", agg.name)
}

func (b *binder) bindCase(e *sql.Case, hint types.Type) (*bound, error) {
	n := &bound{kind: bCase}
	if e.Operand != nil {
		operand, err := b.bind(e.Operand, types.TypeUnknown)
		if err != nil {
			return nil, err
		}
		n.operand = operand
	}
	for _, w := range e.Whens {
		condHint := types.TypeUnknown
		if n.operand == nil {
			condHint = types.TypeBool
		}
		cond, err := b.bind(w.Cond, condHint)
		if err != nil {
			return nil, err
		}
		if n.operand != nil {
			if err := b.constrainPair(n.operand, cond); err != nil {
				return nil, err
			}
		}
		res, err := b.bind(w.Result, hint)
		if err != nil {
			return nil, err
		}
		n.whens = append(n.whens, boundWhen{cond, res})
		n.typ = commonType(n.typ, res.typ)
	}
	if e.Else != nil {
		els, err := b.bind(e.Else, hint)
		if err != nil {
			return nil, err
		}
		n.els = els
		n.typ = commonType(n.typ, els.typ)
	}
	for _, w := range n.whens {
		b.propagate(w.result, n.typ)
	}
	b.propagate(n.els, n.typ)
	return n, nil
}

func funcArgHint(name string, i int, def types.Type) types.Type {
	switch name {
	case "substr", "substring", "left", "right":
		if i == 0 {
			return types.TypeText
		}
		return types.TypeInt
	case "round":
		if i == 1 {
			return types.TypeInt
		}
		return types.TypeFloat
	case "set_config":
		if i == 2 {
			return types.TypeBool
		}
		return types.TypeText
	case "current_setting":
		if i == 1 {
			return types.TypeBool
		}
		return types.TypeText
	}
	return def
}

// directParam unwraps unary minus / casts to the parameter underneath, so
// WHERE id = -$1 infers $1 as bigint.
func directParam(n *bound) *bound {
	for n != nil && (n.kind == bUnary || n.kind == bCast) && len(n.args) == 1 {
		n = n.args[0]
	}
	if n != nil && n.kind == bParam {
		return n
	}
	return nil
}

func typesComparable(a, b types.Type) bool {
	if a == types.TypeUnknown || b == types.TypeUnknown || a == b {
		return true
	}
	return isNumericType(a) && isNumericType(b)
}

// commonType resolves CASE/coalesce-style branches: numeric widens, any
// other mix is text (values coerce at projection), unknown yields.
func commonType(a, b types.Type) types.Type {
	if a == types.TypeUnknown {
		return b
	}
	if b == types.TypeUnknown || a == b {
		return a
	}
	if isNumericType(a) && isNumericType(b) {
		return types.TypeFloat
	}
	return types.TypeText
}

// propagate pushes a known context type onto parameters inside composite
// expressions (coalesce($1,0), abs($1), -$1, CASE, arithmetic), so drivers
// are told the type the server will actually use.
func (b *binder) propagate(n *bound, typ types.Type) {
	if n == nil || typ == types.TypeUnknown {
		return
	}
	switch n.kind {
	case bParam:
		b.params.constrain(n.param, typ)
	case bUnary:
		if n.op != "not" {
			b.propagate(n.args[0], typ)
		}
	case bBinary:
		if n.op == "+" || n.op == "-" || n.op == "*" || n.op == "/" || n.op == "%" {
			b.propagate(n.args[0], typ)
			b.propagate(n.args[1], typ)
		}
	case bFunc:
		switch n.name {
		case "coalesce", "greatest", "least", "nullif", "abs", "mod":
			for _, a := range n.args {
				b.propagate(a, typ)
			}
		}
	case bCase:
		for _, w := range n.whens {
			b.propagate(w.result, typ)
		}
		b.propagate(n.els, typ)
	}
}

func (b *binder) planSubquery(sel *sql.Select) (*selectPlan, error) {
	if b.catalog == nil {
		return nil, pgerr.Unsupported("subqueries in policies, defaults, or LIMIT")
	}
	plan, err := planSelectOuter(b.catalog, sel, b.params, append(append([]scopeEntry(nil), b.scope...), b.outer...))
	if err == nil && plan.correlated {
		b.correlated = true // transitive: a grandparent ref makes us correlated
	}
	return plan, err
}
