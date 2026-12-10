package engine

import (
	"context"
	"math"
	"math/bits"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// rowData is one table's row in an evaluation environment. present=false is
// a LEFT JOIN null-extension: every column is NULL, Fill included.
type rowData struct {
	values  []types.Value
	rowID   uint64
	seq     uint64 // version seq (WW base), 0 for uncommitted inserts
	present bool
}

type evalEnv struct {
	ctx     context.Context
	db      *DB
	session *Session
	actor   *actor
	policy  *PolicySet
	rows    []rowData
	params  []types.Value
	seq     uint64 // statement snapshot; never re-lock the DB to ask
	catalog *Catalog
	aggs    []types.Value
	sc      *stmtCtx
	outer   []rowData
}

// eval computes a bound expression. Errors are pgerr with PostgreSQL
// SQLSTATEs; they never embed stored values (a cast error on a visible row
// may name the type, not the datum — the row might be visible to this
// caller but the error can travel further than the result).
func (env *evalEnv) eval(n *bound) (types.Value, error) {
	switch n.kind {
	case bLiteral:
		return n.val, nil
	case bParam:
		if n.param < 1 || n.param > len(env.params) {
			return types.Null, pgerr.New(pgerr.UndefinedParameter, "there is no parameter $%d", n.param)
		}
		return env.params[n.param-1], nil
	case bColumn:
		var row rowData
		if n.table < len(env.rows) {
			row = env.rows[n.table]
		} else if n.table-len(env.rows) < len(env.outer) {
			row = env.outer[n.table-len(env.rows)]
		} else {
			return types.Null, pgerr.New(pgerr.InternalError, "column scope out of range")
		}
		if !row.present {
			return types.Null, nil
		}
		return colValue(row.values, n.col), nil
	case bSpecial:
		switch n.name {
		case "current_user", "session_user", "current_role", "user":
			return types.Text(env.actor.principal.Name), nil
		case "current_catalog":
			return types.Text(env.db.dbName), nil
		case "current_schema":
			return types.Text("public"), nil
		}
	case bAgg:
		return env.aggs[n.agg], nil
	case bDefault:
		return types.Null, pgerr.New(pgerr.SyntaxError, "DEFAULT is only valid in INSERT/UPDATE")
	case bUnary:
		x, err := env.eval(n.args[0])
		if err != nil || x.IsNull() {
			return x, err
		}
		if n.op == "not" {
			b, err := requireBool(x, n.args[0])
			if err != nil {
				return types.Null, err
			}
			return types.Bool(!b), nil
		}
		return negate(x, n.args[0])
	case bBinary:
		return env.evalBinary(n)
	case bIsNull:
		x, err := env.eval(n.args[0])
		if err != nil {
			return types.Null, err
		}
		return types.Bool(x.IsNull() != n.not), nil
	case bIsBool:
		x, err := env.eval(n.args[0])
		if err != nil {
			return types.Null, err
		}
		if x.IsNull() {
			return types.Bool(n.not), nil // NULL IS TRUE = false, IS NOT TRUE = true
		}
		b, err := requireBool(x, n.args[0])
		if err != nil {
			return types.Null, err
		}
		return types.Bool((b == n.val.B) != n.not), nil
	case bIn:
		return env.evalIn(n)
	case bBetween:
		x, err := env.eval(n.args[0])
		if err != nil {
			return types.Null, err
		}
		lo, err := env.evalComparison(">=", n.args[0], x, n.args[1])
		if err != nil {
			return types.Null, err
		}
		hi, err := env.evalComparison("<=", n.args[0], x, n.args[2])
		if err != nil {
			return types.Null, err
		}
		v := and3(lo, hi)
		if n.not && !v.IsNull() {
			v.B = !v.B
		}
		return v, nil
	case bLike:
		x, err := env.eval(n.args[0])
		if err != nil || x.IsNull() {
			return types.Null, err
		}
		pat, err := env.eval(n.args[1])
		if err != nil || pat.IsNull() {
			return types.Null, err
		}
		if x.Kind != types.KindText || pat.Kind != types.KindText {
			return types.Null, pgerr.New(pgerr.DatatypeMismatch, "LIKE requires text operands")
		}
		s, p := x.S, pat.S
		if n.ilike {
			s, p = strings.ToLower(s), strings.ToLower(p)
		}
		return types.Bool(likeMatch(s, p) != n.not), nil
	case bCast:
		x, err := env.eval(n.args[0])
		if err != nil {
			return types.Null, err
		}
		if n.castLen == -1 {
			return regtypeCast(x)
		}
		if n.castLen == -2 {
			return env.regclassCast(x)
		}
		v, err := castValue(x, n.args[0], n.typ)
		if err == nil && n.castLen > 0 && v.Kind == types.KindText {
			if r := []rune(v.S); len(r) > n.castLen {
				v = types.Text(string(r[:n.castLen])) // cast truncates, as PostgreSQL
			}
		}
		return v, err
	case bSubquery:
		rows, err := env.subqueryRows(n)
		if err != nil {
			return types.Null, err
		}
		if n.not { // EXISTS
			return types.Bool(len(rows) > 0), nil
		}
		if len(rows) == 0 {
			return types.Null, nil
		}
		if len(rows) > 1 {
			return types.Null, pgerr.New("21000", "more than one row returned by a subquery used as an expression")
		}
		return rows[0][0], nil
	case bFunc:
		return env.evalFunc(n)
	case bCase:
		return env.evalCase(n)
	}
	return types.Null, pgerr.New(pgerr.InternalError, "unbound expression kind %d", n.kind)
}

// requireBool enforces a boolean context, reinterpreting untyped literals.
func requireBool(v types.Value, n *bound) (bool, error) {
	if v.Kind == types.KindBool {
		return v.B, nil
	}
	if n != nil && n.untyped && v.Kind == types.KindText {
		b, err := types.ParseText(v.S, types.TypeBool)
		if err != nil {
			return false, err
		}
		return b.B, nil
	}
	return false, pgerr.New(pgerr.DatatypeMismatch,
		"argument must be type boolean, not type %s", v.Type())
}

// evalBool evaluates a predicate: NULL is not true, errors propagate.
func (env *evalEnv) evalBool(n *bound) (bool, error) {
	if n == nil {
		return true, nil
	}
	v, err := env.eval(n)
	if err != nil || v.IsNull() {
		return false, err
	}
	return requireBool(v, n)
}

func and3(a, b types.Value) types.Value {
	if (!a.IsNull() && !a.B) || (!b.IsNull() && !b.B) {
		return types.Bool(false)
	}
	if a.IsNull() || b.IsNull() {
		return types.Null
	}
	return types.Bool(true)
}

func or3(a, b types.Value) types.Value {
	if (!a.IsNull() && a.B) || (!b.IsNull() && b.B) {
		return types.Bool(true)
	}
	if a.IsNull() || b.IsNull() {
		return types.Null
	}
	return types.Bool(false)
}

// coercePair resolves untyped literals against the other side. Typed values
// are never silently reinterpreted: a text column compared to 1 is an
// error, while '1' = 1 is true.
func coercePair(a types.Value, an *bound, b types.Value, bn *bound) (types.Value, types.Value, error) {
	var err error
	if an != nil && an.untyped && a.Kind == types.KindText && b.Kind != types.KindText && !b.IsNull() {
		if a, err = types.ParseText(a.S, b.Type()); err != nil {
			return a, b, err
		}
	}
	if bn != nil && bn.untyped && b.Kind == types.KindText && a.Kind != types.KindText && !a.IsNull() {
		if b, err = types.ParseText(b.S, a.Type()); err != nil {
			return a, b, err
		}
	}
	return a, b, nil
}

func (env *evalEnv) evalComparison(op string, ln *bound, l types.Value, rn *bound) (types.Value, error) {
	r, err := env.eval(rn)
	if err != nil {
		return types.Null, err
	}
	if l.IsNull() || r.IsNull() {
		return types.Null, nil
	}
	l, r, err = coercePair(l, ln, r, rn)
	if err != nil {
		return types.Null, err
	}
	c, err := types.Compare(l, r)
	if err != nil {
		return types.Null, pgerr.New(pgerr.UndefinedFunction,
			"operator does not exist: %s %s %s", l.Type(), op, r.Type())
	}
	switch op {
	case "=":
		return types.Bool(c == 0), nil
	case "<>":
		return types.Bool(c != 0), nil
	case "<":
		return types.Bool(c < 0), nil
	case "<=":
		return types.Bool(c <= 0), nil
	case ">":
		return types.Bool(c > 0), nil
	case ">=":
		return types.Bool(c >= 0), nil
	}
	return types.Null, pgerr.New(pgerr.InternalError, "bad comparison %q", op)
}

func (env *evalEnv) evalBinary(n *bound) (types.Value, error) {
	l, err := env.eval(n.args[0])
	if err != nil {
		return types.Null, err
	}
	switch n.op {
	case "and", "or":
		// Both sides evaluated (PostgreSQL does not guarantee short-circuit),
		// then three-valued combination.
		r, err := env.eval(n.args[1])
		if err != nil {
			return types.Null, err
		}
		for _, side := range []struct {
			v types.Value
			n *bound
		}{{l, n.args[0]}, {r, n.args[1]}} {
			if !side.v.IsNull() {
				if _, err := requireBool(side.v, side.n); err != nil {
					return types.Null, err
				}
			}
		}
		l = boolValue(l, n.args[0])
		r = boolValue(r, n.args[1])
		if n.op == "and" {
			return and3(l, r), nil
		}
		return or3(l, r), nil
	case "=", "<>", "<", "<=", ">", ">=":
		return env.evalComparison(n.op, n.args[0], l, n.args[1])
	}
	r, err := env.eval(n.args[1])
	if err != nil || l.IsNull() || r.IsNull() {
		return types.Null, err
	}
	if n.op == "||" {
		return types.Text(l.Text() + r.Text()), nil
	}
	if l.Kind == types.KindTimestamp || r.Kind == types.KindTimestamp ||
		l.Kind == types.KindInterval || r.Kind == types.KindInterval {
		return timestampArithmetic(n.op, l, n.args[0], r, n.args[1])
	}
	return arithmetic(n.op, l, n.args[0], r, n.args[1])
}

func boolValue(v types.Value, n *bound) types.Value {
	if v.IsNull() || v.Kind == types.KindBool {
		return v
	}
	b, err := requireBool(v, n)
	if err != nil {
		return v // caller already validated
	}
	return types.Bool(b)
}

func (env *evalEnv) evalIn(n *bound) (types.Value, error) {
	x, err := env.eval(n.args[0])
	if err != nil {
		return types.Null, err
	}
	if x.IsNull() {
		return types.Null, nil
	}
	if n.sub != nil {
		rows, err := env.subqueryRows(n)
		if err != nil {
			return types.Null, err
		}
		sawNull := false
		for _, row := range rows {
			if row[0].IsNull() {
				sawNull = true
				continue
			}
			l, r, err := coercePair(x, n.args[0], row[0], nil)
			if err != nil {
				return types.Null, err
			}
			if types.Equal(l, r) {
				return types.Bool(!n.not), nil
			}
		}
		if sawNull {
			return types.Null, nil
		}
		return types.Bool(n.not), nil
	}
	sawNull := false
	for _, item := range n.args[1:] {
		eq, err := env.evalComparison("=", n.args[0], x, item)
		if err != nil {
			return types.Null, err
		}
		if eq.IsNull() {
			sawNull = true
		} else if eq.B {
			return types.Bool(!n.not), nil
		}
	}
	if sawNull {
		return types.Null, nil // 1 IN (2, NULL) and 1 NOT IN (2, NULL) are both NULL
	}
	return types.Bool(n.not), nil
}

func negate(v types.Value, n *bound) (types.Value, error) {
	v, err := numericOperand(v, n, types.TypeUnknown)
	if err != nil {
		return types.Null, err
	}
	if v.Kind == types.KindInt {
		if v.I == math.MinInt64 {
			return types.Null, pgerr.New(pgerr.NumericOutOfRange, "bigint out of range")
		}
		return types.Int(-v.I), nil
	}
	return types.Float(-v.F), nil
}

// numericOperand reinterprets an untyped literal as a number and rejects
// typed non-numbers.
func numericOperand(v types.Value, n *bound, other types.Type) (types.Value, error) {
	if v.Kind == types.KindInt || v.Kind == types.KindFloat {
		return v, nil
	}
	if n != nil && n.untyped && v.Kind == types.KindText {
		if other == types.TypeFloat {
			return types.ParseText(v.S, types.TypeFloat)
		}
		if i, err := types.ParseText(v.S, types.TypeInt); err == nil {
			return i, nil
		}
		return types.ParseText(v.S, types.TypeFloat)
	}
	return types.Null, pgerr.New(pgerr.UndefinedFunction, "operator does not exist for type %s", v.Type())
}

// arithmetic is checked: Go int64 wraps silently, PostgreSQL raises 22003,
// and float division by zero is 22012, not IEEE infinity.
func arithmetic(op string, l types.Value, ln *bound, r types.Value, rn *bound) (types.Value, error) {
	var err error
	if l, err = numericOperand(l, ln, r.Type()); err != nil {
		return types.Null, err
	}
	if r, err = numericOperand(r, rn, l.Type()); err != nil {
		return types.Null, err
	}
	if l.Kind == types.KindFloat || r.Kind == types.KindFloat {
		a, b := l.AsFloat(), r.AsFloat()
		switch op {
		case "+":
			return types.CheckFinite(a + b)
		case "-":
			return types.CheckFinite(a - b)
		case "*":
			return types.CheckFinite(a * b)
		case "/":
			if b == 0 {
				return types.Null, pgerr.New(pgerr.DivisionByZero, "division by zero")
			}
			return types.CheckFinite(a / b)
		case "%":
			if b == 0 {
				return types.Null, pgerr.New(pgerr.DivisionByZero, "division by zero")
			}
			return types.CheckFinite(math.Mod(a, b))
		}
	}
	a, b := l.I, r.I
	overflow := pgerr.New(pgerr.NumericOutOfRange, "bigint out of range")
	switch op {
	case "+":
		sum, carry := bits.Add64(uint64(a), uint64(b), 0)
		_ = carry
		if (a > 0 && b > 0 && int64(sum) < 0) || (a < 0 && b < 0 && int64(sum) > 0) {
			return types.Null, overflow
		}
		return types.Int(int64(sum)), nil
	case "-":
		if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
			return types.Null, overflow
		}
		return types.Int(a - b), nil
	case "*":
		hi, lo := bits.Mul64(uint64(a), uint64(b))
		// Signed correction for unsigned multiply.
		if a < 0 {
			hi -= uint64(b)
		}
		if b < 0 {
			hi -= uint64(a)
		}
		if int64(hi) != int64(lo)>>63 {
			return types.Null, overflow
		}
		return types.Int(int64(lo)), nil
	case "/":
		if b == 0 {
			return types.Null, pgerr.New(pgerr.DivisionByZero, "division by zero")
		}
		if a == math.MinInt64 && b == -1 {
			return types.Null, overflow
		}
		return types.Int(a / b), nil
	case "%":
		if b == 0 {
			return types.Null, pgerr.New(pgerr.DivisionByZero, "division by zero")
		}
		return types.Int(a % b), nil
	}
	return types.Null, pgerr.New(pgerr.InternalError, "bad operator %q", op)
}

func castValue(v types.Value, n *bound, t types.Type) (types.Value, error) {
	if v.IsNull() {
		return v, nil
	}
	// A stored text value that fails to cast must not be echoed: ParseText
	// names its input, which is right for the caller's literal and wrong
	// for a row. Rewrite the message when the source was not a literal.
	out, err := types.Cast(v, t)
	if err != nil && n != nil && n.kind != bLiteral && n.kind != bParam {
		if e := pgerr.As(err); e != nil {
			return types.Null, pgerr.New(e.Code, "invalid input syntax for type %s", t)
		}
	}
	return out, err
}

// likeMatch is SQL LIKE: % any run, _ one rune, \ escapes the next rune.
func likeMatch(s, pattern string) bool {
	sr, pr := []rune(s), []rune(pattern)
	// Classic two-pointer wildcard match with backtracking on %.
	si, pi, star, mark := 0, 0, -1, 0
	for si < len(sr) {
		switch {
		case pi < len(pr) && pr[pi] == '%':
			star, mark = pi, si
			pi++
		case pi < len(pr) && likeRune(pr, pi, sr[si]):
			if pr[pi] == '\\' {
				pi++
			}
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(pr) && pr[pi] == '%' {
		pi++
	}
	return pi == len(pr)
}

func likeRune(pr []rune, pi int, c rune) bool {
	switch pr[pi] {
	case '_':
		return true
	case '\\':
		return pi+1 < len(pr) && pr[pi+1] == c
	}
	return pr[pi] == c
}

func (env *evalEnv) evalCase(n *bound) (types.Value, error) {
	var operand types.Value
	var err error
	if n.operand != nil {
		if operand, err = env.eval(n.operand); err != nil {
			return types.Null, err
		}
	}
	for _, w := range n.whens {
		var hit bool
		if n.operand != nil {
			eq, err := env.evalComparison("=", n.operand, operand, w.cond)
			if err != nil {
				return types.Null, err
			}
			hit = !eq.IsNull() && eq.B
		} else {
			if hit, err = env.evalBool(w.cond); err != nil {
				return types.Null, err
			}
		}
		if hit {
			return env.eval(w.result)
		}
	}
	if n.els != nil {
		return env.eval(n.els)
	}
	return types.Null, nil
}

// evalFunc runs scalar functions. NULL in, NULL out, except coalesce /
// concat / nullif / greatest / least and the zero-argument session facts.
func (env *evalEnv) evalFunc(n *bound) (types.Value, error) {
	switch n.name {
	case "now", "clock_timestamp", "statement_timestamp":
		return types.Timestamp(env.db.now().UnixMicro()), nil
	case "version":
		return types.Text(VersionString), nil
	case "current_database":
		return types.Text(env.db.dbName), nil
	case "current_schema":
		return types.Text("public"), nil
	case "pg_backend_pid":
		return types.Int(int64(env.session.backendPID)), nil
	case "pg_is_in_recovery":
		return types.Bool(env.db.isReplica()), nil
	case "privdb_policy_version":
		return types.Int(int64(env.policy.Version)), nil
	case "privdb_data_seq":
		return types.Int(int64(env.seq)), nil
	case "pg_promote":
		return env.db.sqlPromote(env)
	case "privdb_replica_catchup":
		return env.db.sqlReplicaCatchup(env, n)
	case "coalesce":
		for _, a := range n.args {
			v, err := env.eval(a)
			if err != nil {
				return types.Null, err
			}
			if !v.IsNull() {
				return v, nil
			}
		}
		return types.Null, nil
	case "concat":
		var b strings.Builder
		for _, a := range n.args {
			v, err := env.eval(a)
			if err != nil {
				return types.Null, err
			}
			if !v.IsNull() {
				b.WriteString(v.Text())
			}
		}
		return types.Text(b.String()), nil
	case "nullif":
		a, err := env.eval(n.args[0])
		if err != nil || a.IsNull() {
			return types.Null, err
		}
		eq, err := env.evalComparison("=", n.args[0], a, n.args[1])
		if err != nil {
			return types.Null, err
		}
		if !eq.IsNull() && eq.B {
			return types.Null, nil
		}
		return a, nil
	case "greatest", "least":
		var best types.Value
		var bestNode *bound
		for _, a := range n.args {
			v, err := env.eval(a)
			if err != nil {
				return types.Null, err
			}
			if v.IsNull() {
				continue
			}
			if bestNode == nil {
				best, bestNode = v, a
				continue
			}
			x, y, err := coercePair(best, bestNode, v, a)
			if err != nil {
				return types.Null, err
			}
			c, err := types.Compare(x, y)
			if err != nil {
				return types.Null, err
			}
			if (n.name == "greatest" && c < 0) || (n.name == "least" && c > 0) {
				best, bestNode = v, a
			}
		}
		return best, nil
	case "date_trunc", "extract", "date_part":
		if fv, err := env.eval(n.args[0]); err != nil || fv.IsNull() {
			return types.Null, err
		}
		field, err := env.textArg(n, 0)
		if err != nil {
			return types.Null, err
		}
		field = strings.ToLower(field)
		v, err := env.eval(n.args[1])
		if err != nil || v.IsNull() {
			return types.Null, err
		}
		if v.Kind == types.KindText && n.args[1].untyped {
			if v, err = types.ParseTimestamp(v.S); err != nil {
				return types.Null, err
			}
		}
		if v.Kind != types.KindTimestamp {
			return types.Null, pgerr.New(pgerr.DatatypeMismatch, "%s requires timestamptz", n.name)
		}
		t := time.UnixMicro(v.I).UTC()
		if n.name == "date_trunc" {
			switch field {
			case "year":
				t = time.Date(t.Year(), 1, 1, 0, 0, 0, 0, time.UTC)
			case "month":
				t = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
			case "day":
				t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
			case "hour":
				t = t.Truncate(time.Hour)
			case "minute":
				t = t.Truncate(time.Minute)
			case "second":
				t = t.Truncate(time.Second)
			case "week":
				t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
				t = t.AddDate(0, 0, -int((t.Weekday()+6)%7)) // Monday
			case "quarter":
				t = time.Date(t.Year(), time.Month((int(t.Month())-1)/3*3+1), 1, 0, 0, 0, 0, time.UTC)
			default:
				return types.Null, pgerr.New(pgerr.InvalidParameterValue, "unit %q not recognized", field)
			}
			return types.Timestamp(t.UnixMicro()), nil
		}
		switch field {
		case "year":
			return types.Float(float64(t.Year())), nil
		case "month":
			return types.Float(float64(t.Month())), nil
		case "day":
			return types.Float(float64(t.Day())), nil
		case "hour":
			return types.Float(float64(t.Hour())), nil
		case "minute":
			return types.Float(float64(t.Minute())), nil
		case "second":
			return types.Float(float64(t.Second()) + float64(t.Nanosecond())/1e9), nil
		case "epoch":
			return types.Float(float64(v.I) / 1e6), nil
		case "dow":
			return types.Float(float64(t.Weekday())), nil
		case "isodow":
			return types.Float(float64((int(t.Weekday())+6)%7 + 1)), nil
		case "doy":
			return types.Float(float64(t.YearDay())), nil
		case "quarter":
			return types.Float(float64((int(t.Month())-1)/3 + 1)), nil
		}
		return types.Null, pgerr.New(pgerr.InvalidParameterValue, "unit %q not recognized", field)
	case "to_regclass":
		v, err := env.eval(n.args[0])
		if err != nil || v.IsNull() {
			return types.Null, err
		}
		out, err := env.regclassCast(v)
		if err != nil {
			return types.Null, nil // to_regclass returns NULL, never errors
		}
		return out, nil
	case "format_type":
		v, err := env.eval(n.args[0])
		if err != nil || v.IsNull() {
			return types.Null, err
		}
		names := map[int64]string{16: "boolean", 20: "bigint", 21: "smallint", 23: "integer",
			25: "text", 700: "real", 701: "double precision", 705: "unknown",
			1042: "character", 1043: "character varying", 26: "oid", 19: "name", 18: `"char"`, 1184: "timestamp with time zone", 1114: "timestamp without time zone"}
		if name, ok := names[v.I]; ok {
			return types.Text(name), nil
		}
		return types.Null, nil
	case "nextval", "currval", "setval":
		return env.sequenceFunc(n)
	case "current_setting":
		name, err := env.textArg(n, 0)
		if err != nil {
			return types.Null, err
		}
		missingOK := false
		if len(n.args) == 2 {
			v, err := env.eval(n.args[1])
			if err != nil {
				return types.Null, err
			}
			missingOK = v.Kind == types.KindBool && v.B
		}
		val, ok := env.session.gucGet(strings.ToLower(name))
		if !ok {
			if missingOK {
				return types.Null, nil
			}
			return types.Null, pgerr.New(pgerr.UndefinedObject,
				"unrecognized configuration parameter")
		}
		return types.Text(val), nil
	case "set_config":
		name, err := env.textArg(n, 0)
		if err != nil {
			return types.Null, err
		}
		val, err := env.textArg(n, 1)
		if err != nil {
			return types.Null, err
		}
		isLocal, err := env.eval(n.args[2])
		if err != nil {
			return types.Null, err
		}
		if err := env.session.gucSet(strings.ToLower(name), val, isLocal.Kind == types.KindBool && isLocal.B); err != nil {
			return types.Null, err
		}
		out, _ := env.session.gucGet(strings.ToLower(name))
		return types.Text(out), nil
	}
	// Strict functions from here.
	args := make([]types.Value, len(n.args))
	for i, a := range n.args {
		v, err := env.eval(a)
		if err != nil || v.IsNull() {
			return types.Null, err
		}
		args[i] = v
	}
	return strictFunc(n, args)
}

func (env *evalEnv) textArg(n *bound, i int) (string, error) {
	v, err := env.eval(n.args[i])
	if err != nil {
		return "", err
	}
	if v.Kind != types.KindText {
		return "", pgerr.New(pgerr.DatatypeMismatch, "function %s requires text", n.name)
	}
	return v.S, nil
}

func strictFunc(n *bound, args []types.Value) (types.Value, error) {
	text := func(i int) (string, error) {
		if args[i].Kind != types.KindText {
			if n.args[i].untyped {
				return args[i].Text(), nil
			}
			return "", pgerr.New(pgerr.UndefinedFunction,
				"function %s(%s) does not exist", n.name, args[i].Type())
		}
		return args[i].S, nil
	}
	integer := func(i int) (int64, error) {
		v, err := numericOperand(args[i], n.args[i], types.TypeInt)
		if err != nil {
			return 0, err
		}
		if v.Kind == types.KindFloat {
			c, err := types.Coerce(v, types.TypeInt)
			return c.I, err
		}
		return v.I, nil
	}
	switch n.name {
	case "lower", "upper", "trim", "length", "char_length", "octet_length":
		s, err := text(0)
		if err != nil {
			return types.Null, err
		}
		switch n.name {
		case "lower":
			return types.Text(strings.ToLower(s)), nil
		case "upper":
			return types.Text(strings.ToUpper(s)), nil
		case "trim":
			return types.Text(strings.Trim(s, " ")), nil
		case "octet_length":
			return types.Int(int64(len(s))), nil
		default:
			return types.Int(int64(utf8.RuneCountInString(s))), nil
		}
	case "btrim", "ltrim", "rtrim":
		s, err := text(0)
		if err != nil {
			return types.Null, err
		}
		cutset := " "
		if len(args) == 2 {
			if cutset, err = text(1); err != nil {
				return types.Null, err
			}
		}
		switch n.name {
		case "ltrim":
			return types.Text(strings.TrimLeft(s, cutset)), nil
		case "rtrim":
			return types.Text(strings.TrimRight(s, cutset)), nil
		}
		return types.Text(strings.Trim(s, cutset)), nil
	case "replace":
		s, err := text(0)
		if err != nil {
			return types.Null, err
		}
		from, err := text(1)
		if err != nil {
			return types.Null, err
		}
		to, err := text(2)
		if err != nil {
			return types.Null, err
		}
		if from == "" {
			return types.Text(s), nil
		}
		return types.Text(strings.ReplaceAll(s, from, to)), nil
	case "substr", "substring":
		s, err := text(0)
		if err != nil {
			return types.Null, err
		}
		start, err := integer(1)
		if err != nil {
			return types.Null, err
		}
		runes := []rune(s)
		// PostgreSQL substr is 1-based and clips rather than erroring.
		lo := max(int64(0), start-1)
		hi := int64(len(runes))
		if len(args) == 3 {
			count, err := integer(2)
			if err != nil {
				return types.Null, err
			}
			if count < 0 {
				return types.Null, pgerr.New("22011", "negative substring length not allowed")
			}
			if count < hi-(start-1) {
				hi = start - 1 + count
			}
		}
		if lo > hi || lo > int64(len(runes)) {
			return types.Text(""), nil
		}
		return types.Text(string(runes[lo:hi])), nil
	case "left", "right":
		s, err := text(0)
		if err != nil {
			return types.Null, err
		}
		count, err := integer(1)
		if err != nil {
			return types.Null, err
		}
		runes := []rune(s)
		if n.name == "left" {
			if count < 0 {
				count = max(0, int64(len(runes))+count)
			}
			return types.Text(string(runes[:min(count, int64(len(runes)))])), nil
		}
		if count < 0 {
			skip := int64(len(runes))
			if count > -skip {
				skip = -count
			}
			return types.Text(string(runes[skip:])), nil
		}
		return types.Text(string(runes[max(0, int64(len(runes))-count):])), nil
	case "starts_with":
		s, err := text(0)
		if err != nil {
			return types.Null, err
		}
		prefix, err := text(1)
		if err != nil {
			return types.Null, err
		}
		return types.Bool(strings.HasPrefix(s, prefix)), nil
	case "abs":
		v, err := numericOperand(args[0], n.args[0], types.TypeUnknown)
		if err != nil {
			return types.Null, err
		}
		if v.Kind == types.KindInt {
			if v.I == math.MinInt64 {
				return types.Null, pgerr.New(pgerr.NumericOutOfRange, "bigint out of range")
			}
			if v.I < 0 {
				v.I = -v.I
			}
			return v, nil
		}
		return types.Float(math.Abs(v.F)), nil
	case "ceil", "ceiling", "floor", "sqrt", "round", "power":
		v, err := numericOperand(args[0], n.args[0], types.TypeFloat)
		if err != nil {
			return types.Null, err
		}
		f := v.AsFloat()
		switch n.name {
		case "ceil", "ceiling":
			return types.CheckFinite(math.Ceil(f))
		case "floor":
			return types.CheckFinite(math.Floor(f))
		case "sqrt":
			if f < 0 {
				return types.Null, pgerr.New("2201F", "cannot take square root of a negative number")
			}
			return types.CheckFinite(math.Sqrt(f))
		case "round":
			if len(args) == 2 {
				places, err := integer(1)
				if err != nil {
					return types.Null, err
				}
				scale := math.Pow(10, float64(places))
				return types.CheckFinite(math.RoundToEven(f*scale) / scale)
			}
			return types.CheckFinite(math.RoundToEven(f))
		case "power":
			e, err := numericOperand(args[1], n.args[1], types.TypeFloat)
			if err != nil {
				return types.Null, err
			}
			return types.CheckFinite(math.Pow(f, e.AsFloat()))
		}
	case "mod":
		return arithmetic("%", args[0], n.args[0], args[1], n.args[1])
	}
	return types.Null, pgerr.New(pgerr.InternalError, "unimplemented function %s", n.name)
}

// regtypeCast resolves a type name to its OID (pgx LoadType shape:
// select $1::text::regtype::oid).
func regtypeCast(v types.Value) (types.Value, error) {
	if v.IsNull() {
		return v, nil
	}
	if v.Kind == types.KindInt {
		return v, nil
	}
	oids := map[string]int64{
		"bool": 16, "boolean": 16, "int8": 20, "bigint": 20, "int2": 21,
		"smallint": 21, "int4": 23, "int": 23, "integer": 23, "text": 25,
		"float4": 700, "real": 700, "float8": 701, "double precision": 701,
		"unknown": 705, "bpchar": 1042, "varchar": 1043, "oid": 26, "regtype": 2206,
	}
	name := strings.ToLower(strings.TrimSpace(v.Text()))
	name = strings.TrimPrefix(name, "pg_catalog.")
	if oid, ok := oids[name]; ok {
		return types.Int(oid), nil
	}
	return types.Null, pgerr.New(pgerr.UndefinedObject, "type %q does not exist", name)
}

func (env *evalEnv) regclassCast(v types.Value) (types.Value, error) {
	if v.IsNull() || v.Kind == types.KindInt {
		return v, nil
	}
	name := strings.ToLower(strings.Trim(strings.TrimSpace(v.Text()), `"`))
	name = strings.TrimPrefix(name, "public.")
	if env.catalog != nil {
		if t := env.catalog.Tables[name]; t != nil {
			return types.Int(tableOID(t.ID)), nil
		}
	}
	return types.Null, pgerr.New(pgerr.UndefinedTable, "relation %q does not exist", name)
}

// subqueryRows executes an uncorrelated subquery once per statement,
// through runSelect — the same scan choke point, policy, and snapshot as
// the outer query. There is no second row source for subqueries to leak
// through.
func (env *evalEnv) subqueryRows(n *bound) ([][]types.Value, error) {
	sc := env.sc
	if sc == nil {
		return nil, pgerr.New(pgerr.InternalError, "subquery without statement context")
	}
	if sc.subCache == nil {
		sc.subCache = map[*bound][][]types.Value{}
	}
	if !n.sub.correlated {
		if rows, ok := sc.subCache[n]; ok {
			return rows, nil
		}
	}
	prev := sc.outerRow
	sc.outerRow = append(append([]rowData(nil), env.rows...), env.outer...)
	res, _, err := runSelect(sc, n.sub)
	sc.outerRow = prev
	if err != nil {
		return nil, err
	}
	if !n.sub.correlated {
		sc.subCache[n] = res.Rows
	}
	return res.Rows, nil
}

func timestampArithmetic(op string, l types.Value, ln *bound, r types.Value, rn *bound) (types.Value, error) {
	// Untyped literals coerce to the other side's temporal type.
	if ln != nil && ln.untyped && l.Kind == types.KindText {
		if r.Kind == types.KindTimestamp {
			l, _ = types.ParseTimestamp(l.S)
		} else if r.Kind == types.KindInterval {
			l, _ = types.ParseInterval(l.S)
		}
	}
	if rn != nil && rn.untyped && r.Kind == types.KindText {
		if l.Kind == types.KindTimestamp {
			if v, err := types.ParseInterval(r.S); err == nil {
				r = v
			}
		} else if l.Kind == types.KindInterval {
			r, _ = types.ParseInterval(r.S)
		}
	}
	sign := int64(1)
	if op == "-" {
		sign = -1
	} else if op != "+" {
		return types.Null, pgerr.New(pgerr.UndefinedFunction, "operator does not exist: %s %s %s", l.Type(), op, r.Type())
	}
	switch {
	case l.Kind == types.KindTimestamp && r.Kind == types.KindInterval:
		return types.Timestamp(types.AddInterval(l.I, r, sign)), nil
	case l.Kind == types.KindInterval && r.Kind == types.KindTimestamp && op == "+":
		return types.Timestamp(types.AddInterval(r.I, l, 1)), nil
	case l.Kind == types.KindTimestamp && r.Kind == types.KindTimestamp && op == "-":
		return types.Value{Kind: types.KindInterval, I: l.I - r.I}, nil
	case l.Kind == types.KindInterval && r.Kind == types.KindInterval:
		return types.Value{Kind: types.KindInterval,
			Months: l.Months + int32(sign)*r.Months, I: l.I + sign*r.I}, nil
	}
	return types.Null, pgerr.New(pgerr.UndefinedFunction, "operator does not exist: %s %s %s", l.Type(), op, r.Type())
}
