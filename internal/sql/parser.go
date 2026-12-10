package sql

import (
	"strings"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

type parser struct {
	toks  []token
	pos   int
	depth int
}

// maxDepth bounds expression recursion: 300k nested parens must be a
// syntax error, not a goroutine stack overflow (PostgreSQL: max_stack_depth).
const maxDepth = 500

// ParseAll parses a whole query string into statements. The whole string is
// parsed before anything executes — `INSERT ...; SELEC` must not insert —
// so callers must not execute a prefix of the result on error (there is no
// result on error).
func ParseAll(src string) ([]Statement, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	var out []Statement
	for {
		for p.acceptOp(";") {
		}
		if p.peek().kind == tokEOF {
			return out, nil
		}
		stmt, err := p.statement()
		if err != nil {
			return nil, err
		}
		out = append(out, stmt)
		if p.peek().kind != tokEOF && !p.isOp(";") {
			return nil, p.syntaxErr("unexpected %s after statement", p.peek().describe())
		}
	}
}

// ParseOne parses exactly one statement (extended protocol Parse, SQL
// PREPARE bodies are handled inside the grammar). Empty input yields
// (nil, nil): an empty prepared statement is legal in PostgreSQL.
func ParseOne(src string) (Statement, error) {
	stmts, err := ParseAll(src)
	if err != nil {
		return nil, err
	}
	switch len(stmts) {
	case 0:
		return nil, nil
	case 1:
		return stmts[0], nil
	}
	return nil, pgerr.New(pgerr.SyntaxError,
		"cannot insert multiple commands into a prepared statement")
}

// ParseExprText parses a standalone expression (stored policy/default
// expressions read back from disk).
func ParseExprText(src string) (Expr, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks}
	e, err := p.expr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, p.syntaxErr("unexpected %s in stored expression", p.peek().describe())
	}
	return e, nil
}

func (p *parser) peek() token { return p.toks[p.pos] }
func (p *parser) next() token { t := p.toks[p.pos]; p.pos++; return t }

func (p *parser) syntaxErr(format string, args ...any) error {
	return pgerr.New(pgerr.SyntaxError, format, args...).WithPos(p.peek().pos)
}

func (p *parser) unsupported(what string) error {
	return pgerr.Unsupported(what).WithPos(p.peek().pos)
}

func (p *parser) isOp(op string) bool {
	t := p.peek()
	return t.kind == tokOp && t.text == op
}

func (p *parser) acceptOp(op string) bool {
	if p.isOp(op) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) expectOp(op string) error {
	if !p.acceptOp(op) {
		return p.syntaxErr("expected %q, found %s", op, p.peek().describe())
	}
	return nil
}

// isKw matches an unquoted identifier. Keywords are contextual: the same
// word is a keyword here and a column name there, which is how normal
// schemas (columns named type, value, status) keep working.
func (p *parser) isKw(kw string) bool {
	t := p.peek()
	return t.kind == tokIdent && !t.quoted && t.text == kw
}

func (p *parser) acceptKw(kw string) bool {
	if p.isKw(kw) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) expectKw(kw string) error {
	if !p.acceptKw(kw) {
		return p.syntaxErr("expected %s, found %s", strings.ToUpper(kw), p.peek().describe())
	}
	return nil
}

// acceptKws consumes a multi-word keyword only if all of it is present.
func (p *parser) acceptKws(kws ...string) bool {
	save := p.pos
	for _, kw := range kws {
		if !p.acceptKw(kw) {
			p.pos = save
			return false
		}
	}
	return true
}

// reserved words cannot be bare identifiers. Deliberately short: everything
// not here (role, policy, text, value, level, date, ...) is a legal name.
var reserved = map[string]bool{
	"select": true, "from": true, "where": true, "group": true, "having": true,
	"order": true, "limit": true, "offset": true, "join": true, "on": true,
	"and": true, "or": true, "not": true, "null": true, "true": true,
	"false": true, "case": true, "when": true, "then": true, "else": true,
	"end": true, "union": true, "intersect": true, "except": true,
	"distinct": true, "all": true, "returning": true, "values": true,
	"into": true, "set": true, "using": true, "as": true, "user": true,
	"current_user": true, "session_user": true, "current_role": true,
}

// name parses an identifier usable as a table/column/role name.
func (p *parser) name() (string, error) {
	t := p.peek()
	if t.kind != tokIdent || (!t.quoted && reserved[t.text]) {
		return "", p.syntaxErr("expected identifier, found %s", t.describe())
	}
	p.pos++
	return t.text, nil
}

// qualifiedName parses [schema.]name. public is stripped; pg_catalog is
// kept qualified so the engine can serve its small virtual set; any other
// schema is an honest 3F000.
func (p *parser) qualifiedName() (string, error) {
	first, err := p.name()
	if err != nil {
		return "", err
	}
	if !p.acceptOp(".") {
		return first, nil
	}
	second, err := p.name()
	if err != nil {
		return "", err
	}
	switch first {
	case "public":
		return second, nil
	case "pg_catalog", "information_schema":
		return first + "." + second, nil
	}
	return "", pgerr.New("3F000", "schema %q does not exist", first)
}

// optionalAlias parses [AS] alias, where a bare alias must not be a word
// that starts the next clause.
func (p *parser) optionalAlias() string {
	if p.acceptKw("as") {
		n, err := p.name()
		if err == nil {
			return n
		}
		return ""
	}
	t := p.peek()
	if t.kind == tokIdent && (t.quoted || !reserved[t.text] && !clauseWords[t.text]) {
		p.pos++
		return t.text
	}
	return ""
}

var clauseWords = map[string]bool{
	"where": true, "group": true, "having": true, "order": true, "limit": true,
	"offset": true, "join": true, "inner": true, "left": true, "right": true,
	"full": true, "cross": true, "on": true, "union": true, "returning": true,
	"values": true, "set": true, "for": true, "window": true, "fetch": true,
	"default": true, "select": true, "asc": true, "desc": true, "nulls": true,
}

// ---- expressions, PostgreSQL precedence ----

func (p *parser) expr() (Expr, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return nil, p.syntaxErr("expression too deeply nested")
	}
	return p.orExpr()
}

func (p *parser) orExpr() (Expr, error) {
	l, err := p.andExpr()
	if err != nil {
		return nil, err
	}
	for p.acceptKw("or") {
		r, err := p.andExpr()
		if err != nil {
			return nil, err
		}
		l = &Binary{Op: "or", L: l, R: r}
	}
	return l, nil
}

func (p *parser) andExpr() (Expr, error) {
	l, err := p.notExpr()
	if err != nil {
		return nil, err
	}
	for p.acceptKw("and") {
		r, err := p.notExpr()
		if err != nil {
			return nil, err
		}
		l = &Binary{Op: "and", L: l, R: r}
	}
	return l, nil
}

func (p *parser) notExpr() (Expr, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return nil, p.syntaxErr("expression too deeply nested")
	}
	if p.acceptKw("not") {
		x, err := p.notExpr()
		if err != nil {
			return nil, err
		}
		return &Unary{Op: "not", X: x}, nil
	}
	return p.isExpr()
}

// isExpr: comparison [IS [NOT] NULL|TRUE|FALSE|UNKNOWN]
func (p *parser) isExpr() (Expr, error) {
	x, err := p.comparison()
	if err != nil {
		return nil, err
	}
	if !p.acceptKw("is") {
		return x, nil
	}
	not := p.acceptKw("not")
	switch {
	case p.acceptKw("null"), p.acceptKw("unknown"):
		return &IsNull{X: x, Not: not}, nil
	case p.acceptKw("true"):
		return &IsBool{X: x, Val: true, Not: not}, nil
	case p.acceptKw("false"):
		return &IsBool{X: x, Val: false, Not: not}, nil
	case p.isKw("distinct"):
		return nil, p.unsupported("IS DISTINCT FROM")
	}
	return nil, p.syntaxErr("expected NULL, TRUE, or FALSE after IS")
}

// comparison: concat [(=|<>|<|<=|>|>=) concat | [NOT] BETWEEN/IN/LIKE/ILIKE]
func (p *parser) comparison() (Expr, error) {
	l, err := p.concat()
	if err != nil {
		return nil, err
	}
	// x NOT IN / NOT BETWEEN / NOT LIKE: NOT here belongs to the operator.
	not := false
	if p.isKw("not") {
		save := p.pos
		p.pos++
		if p.isKw("in") || p.isKw("between") || p.isKw("like") || p.isKw("ilike") {
			not = true
		} else {
			p.pos = save
		}
	}
	switch {
	case p.acceptKw("between"):
		lo, err := p.concat()
		if err != nil {
			return nil, err
		}
		if err := p.expectKw("and"); err != nil {
			return nil, err
		}
		hi, err := p.concat()
		if err != nil {
			return nil, err
		}
		return &Between{X: l, Lo: lo, Hi: hi, Not: not}, nil
	case p.acceptKw("in"):
		if err := p.expectOp("("); err != nil {
			return nil, err
		}
		if p.isKw("select") {
			sel, err := p.selectStmt()
			if err != nil {
				return nil, err
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			return &In{X: l, Sub: sel, Not: not}, nil
		}
		var list []Expr
		for {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			list = append(list, e)
			if !p.acceptOp(",") {
				break
			}
		}
		if err := p.expectOp(")"); err != nil {
			return nil, err
		}
		return &In{X: l, List: list, Not: not}, nil
	case p.isKw("like") || p.isKw("ilike"):
		ilike := p.isKw("ilike")
		p.pos++
		pat, err := p.concat()
		if err != nil {
			return nil, err
		}
		if p.isKw("escape") {
			return nil, p.unsupported("LIKE ESCAPE")
		}
		return &Like{X: l, Pattern: pat, Not: not, ILike: ilike}, nil
	}
	if not {
		return nil, p.syntaxErr("expected IN, BETWEEN, or LIKE after NOT")
	}
	for _, op := range []string{"=", "<>", "<=", ">=", "<", ">"} {
		if p.acceptOp(op) {
			r, err := p.concat()
			if err != nil {
				return nil, err
			}
			return &Binary{Op: op, L: l, R: r}, nil
		}
	}
	return l, nil
}

func (p *parser) concat() (Expr, error) {
	l, err := p.additive()
	if err != nil {
		return nil, err
	}
	for p.acceptOp("||") {
		r, err := p.additive()
		if err != nil {
			return nil, err
		}
		l = &Binary{Op: "||", L: l, R: r}
	}
	return l, nil
}

func (p *parser) additive() (Expr, error) {
	l, err := p.multiplicative()
	if err != nil {
		return nil, err
	}
	for p.isOp("+") || p.isOp("-") {
		op := p.next().text
		r, err := p.multiplicative()
		if err != nil {
			return nil, err
		}
		l = &Binary{Op: op, L: l, R: r}
	}
	return l, nil
}

func (p *parser) multiplicative() (Expr, error) {
	l, err := p.unary()
	if err != nil {
		return nil, err
	}
	for p.isOp("*") || p.isOp("/") || p.isOp("%") {
		op := p.next().text
		r, err := p.unary()
		if err != nil {
			return nil, err
		}
		l = &Binary{Op: op, L: l, R: r}
	}
	return l, nil
}

func (p *parser) unary() (Expr, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > maxDepth {
		return nil, p.syntaxErr("expression too deeply nested")
	}
	if p.isOp("-") || p.isOp("+") {
		op := p.next().text
		// -9223372036854775808: the one literal only valid negated.
		if op == "-" && p.peek().kind == tokInt && p.peek().minInt {
			p.pos++
			return p.postfix(&Literal{Val: types.Int(-9223372036854775808)})
		}
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		if op == "+" {
			return x, nil
		}
		return &Unary{Op: "-", X: x}, nil
	}
	x, err := p.primary()
	if err != nil {
		return nil, err
	}
	return p.postfix(x)
}

// postfix: ::type casts, tightest binding.
func (p *parser) postfix(x Expr) (Expr, error) {
	for p.acceptOp("::") {
		typ, n, err := p.typeName()
		if err != nil {
			return nil, err
		}
		x = &Cast{X: x, Type: typ, Len: n}
	}
	return x, nil
}

// typeName parses a SQL type, returning varchar length when given.
// Serial/timestamp/uuid/json/etc. are 0A000 with the name, not a silent
// mapping onto something else.
func (p *parser) typeName() (types.Type, int, error) {
	t := p.peek()
	if t.kind != tokIdent {
		return 0, 0, p.syntaxErr("expected type name, found %s", t.describe())
	}
	// Multi-word names first.
	for _, mw := range []string{"double precision", "character varying", "timestamp with time zone", "timestamp without time zone"} {
		words := strings.Fields(mw)
		if p.acceptKws(words...) {
			typ, _ := types.ParseTypeName(mw)
			n, err := p.typeLength(typ)
			return typ, n, err
		}
	}
	p.pos++
	word := t.text
	if p.acceptOp(".") { // pg_catalog.text and friends
		n, err := p.name()
		if err != nil {
			return 0, 0, err
		}
		word = n
	}
	if p.isOp("[") || (word == "text" && p.isKw("array")) {
		return 0, 0, p.unsupported("array types")
	}
	if word == "regtype" {
		return types.TypeInt, -1, nil // Len -1 marks regtype cast
	}
	if word == "regclass" {
		return types.TypeInt, -2, nil // Len -2 marks regclass cast
	}
	typ, ok := types.ParseTypeName(word)
	if !ok {
		switch word {
		case "serial", "bigserial", "smallserial":
			return types.TypeInt, -3, nil // Len -3 marks serial
		case "date", "time", "uuid",
			"json", "jsonb", "bytea", "inet", "money":
			return 0, 0, p.unsupported("type " + word)
		}
		return 0, 0, pgerr.New(pgerr.UndefinedObject, "type %q does not exist", word)
	}
	// timestamp-with-time-zone style suffixes cannot appear: base rejected.
	n, err := p.typeLength(typ)
	if err != nil {
		return 0, 0, err
	}
	if word == "char" || word == "character" {
		if n == 0 {
			n = 1 // char defaults to char(1); stored as text with length check
		}
	}
	return typ, n, nil
}

func (p *parser) typeLength(typ types.Type) (int, error) {
	if !p.acceptOp("(") {
		return 0, nil
	}
	t := p.peek()
	if t.kind != tokInt || t.i < 1 || t.i > 1<<30 {
		return 0, p.syntaxErr("expected positive type length")
	}
	p.pos++
	n := int(t.i)
	if p.acceptOp(",") { // numeric(10,2): precision/scale accepted, type is double
		if p.peek().kind == tokInt {
			p.pos++
		}
	}
	if err := p.expectOp(")"); err != nil {
		return 0, err
	}
	if typ != types.TypeText {
		return 0, nil // int(11)-style noise: width is not modeled, stated in docs
	}
	return n, nil
}

func (p *parser) primary() (Expr, error) {
	t := p.peek()
	switch t.kind {
	case tokInt:
		p.pos++
		if t.minInt {
			return nil, pgerr.New(pgerr.NumericOutOfRange, "bigint literal out of range").WithPos(t.pos)
		}
		return &Literal{Val: types.Int(t.i)}, nil
	case tokFloat:
		p.pos++
		return &Literal{Val: types.Float(t.f)}, nil
	case tokString:
		p.pos++
		if strings.ContainsRune(t.text, 0) {
			return nil, pgerr.New("22021", "invalid byte sequence: NUL in text").WithPos(t.pos)
		}
		return &Literal{Val: types.Text(t.text), Untyped: true}, nil
	case tokParam:
		p.pos++
		return &Param{N: int(t.i)}, nil
	case tokOp:
		if p.acceptOp("(") {
			if p.isKw("select") {
				sel, err := p.selectStmt()
				if err != nil {
					return nil, err
				}
				if err := p.expectOp(")"); err != nil {
					return nil, err
				}
				return &Subquery{Select: sel}, nil
			}
			if p.isKw("values") {
				return nil, p.unsupported("VALUES subqueries")
			}
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			if p.isOp(",") {
				return nil, p.unsupported("row expressions")
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			return e, nil
		}
	case tokIdent:
		return p.identPrimary()
	}
	return nil, p.syntaxErr("unexpected %s", t.describe())
}

func (p *parser) identPrimary() (Expr, error) {
	t := p.peek()
	if !t.quoted {
		switch t.text {
		case "null":
			p.pos++
			return &Literal{Val: types.Null, Untyped: true}, nil
		case "true":
			p.pos++
			return &Literal{Val: types.Bool(true)}, nil
		case "false":
			p.pos++
			return &Literal{Val: types.Bool(false)}, nil
		case "current_timestamp":
			p.pos++
			return &FuncCall{Name: "now"}, nil
		case "current_user", "session_user", "current_role", "user",
			"current_catalog", "current_schema":
			p.pos++
			if p.isOp("(") && t.text != "current_schema" {
				return nil, p.syntaxErr("%s does not take parentheses", t.text)
			}
			if t.text == "current_schema" && p.acceptOp("(") {
				if err := p.expectOp(")"); err != nil {
					return nil, err
				}
			}
			return &Special{Name: t.text}, nil
		case "case":
			return p.caseExpr()
		case "cast":
			p.pos++
			if err := p.expectOp("("); err != nil {
				return nil, err
			}
			x, err := p.expr()
			if err != nil {
				return nil, err
			}
			if err := p.expectKw("as"); err != nil {
				return nil, err
			}
			typ, n, err := p.typeName()
			if err != nil {
				return nil, err
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			return &Cast{X: x, Type: typ, Len: n}, nil
		case "extract":
			p.pos++
			if err := p.expectOp("("); err != nil {
				return nil, err
			}
			field, err := p.name()
			if err != nil {
				return nil, err
			}
			if err := p.expectKw("from"); err != nil {
				return nil, err
			}
			x, err := p.expr()
			if err != nil {
				return nil, err
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			return &FuncCall{Name: "extract", Args: []Expr{&Literal{Val: types.Text(field), Untyped: true}, x}}, nil
		case "exists":
			p.pos++
			if err := p.expectOp("("); err != nil {
				return nil, err
			}
			sel, err := p.selectStmt()
			if err != nil {
				return nil, err
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			return &Subquery{Select: sel, Exists: true}, nil
		case "default":
			p.pos++
			return &Default{}, nil
		}
	}
	// Typed literal: bigint '1', text 'x'. Unsupported types error in typeName.
	if !t.quoted && p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == tokString {
		if _, ok := types.ParseTypeName(t.text); ok {
			typ, _, err := p.typeName()
			if err != nil {
				return nil, err
			}
			lit, err := p.primary()
			if err != nil {
				return nil, err
			}
			return &Cast{X: lit, Type: typ}, nil
		}
		switch t.text {
		case "date", "time", "uuid", "json", "jsonb", "bytea":
			return nil, p.unsupported("type " + t.text)
		}
	}
	return p.columnOrCall()
}

func (p *parser) caseExpr() (Expr, error) {
	p.pos++ // CASE
	c := &Case{}
	if !p.isKw("when") {
		operand, err := p.expr()
		if err != nil {
			return nil, err
		}
		c.Operand = operand
	}
	for p.acceptKw("when") {
		cond, err := p.expr()
		if err != nil {
			return nil, err
		}
		if err := p.expectKw("then"); err != nil {
			return nil, err
		}
		res, err := p.expr()
		if err != nil {
			return nil, err
		}
		c.Whens = append(c.Whens, When{Cond: cond, Result: res})
	}
	if len(c.Whens) == 0 {
		return nil, p.syntaxErr("CASE requires at least one WHEN")
	}
	if p.acceptKw("else") {
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		c.Else = e
	}
	if err := p.expectKw("end"); err != nil {
		return nil, err
	}
	return c, nil
}

// columnOrCall: name | qual.name | name(args) | pg_catalog.name(args)
func (p *parser) columnOrCall() (Expr, error) {
	first, err := p.name()
	if err != nil {
		return nil, err
	}
	qualifier := ""
	name := first
	if p.acceptOp(".") {
		if p.acceptOp("*") {
			return nil, p.syntaxErr("%s.* is only valid in a select list", first)
		}
		second, err := p.name()
		if err != nil {
			return nil, err
		}
		qualifier, name = first, second
	}
	if p.isOp("(") {
		if qualifier != "" && qualifier != "pg_catalog" {
			return nil, pgerr.New("3F000", "schema %q does not exist", qualifier)
		}
		return p.funcCall(name)
	}
	return &ColumnRef{Qualifier: qualifier, Name: name}, nil
}

func (p *parser) funcCall(name string) (Expr, error) {
	p.pos++ // (
	fc := &FuncCall{Name: name}
	if p.acceptOp("*") {
		fc.Star = true
	} else if !p.isOp(")") {
		fc.Distinct = p.acceptKw("distinct")
		p.acceptKw("all")
		for {
			// Named notation f(x := 1) is not modeled.
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			if p.isOp(":=") {
				return nil, p.unsupported("named function arguments")
			}
			fc.Args = append(fc.Args, e)
			if !p.acceptOp(",") {
				break
			}
		}
	}
	if err := p.expectOp(")"); err != nil {
		return nil, err
	}
	if p.isKw("over") || p.isKw("filter") {
		return nil, p.unsupported("window functions / FILTER")
	}
	return fc, nil
}

// exprList parses expr, expr, ... (at least one).
func (p *parser) exprList() ([]Expr, error) {
	var out []Expr
	for {
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		if !p.acceptOp(",") {
			return out, nil
		}
	}
}

// nameList parses (a, b, c) including parentheses.
func (p *parser) nameList() ([]string, error) {
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	var out []string
	for {
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		out = append(out, n)
		if !p.acceptOp(",") {
			break
		}
	}
	if err := p.expectOp(")"); err != nil {
		return nil, err
	}
	return out, nil
}

func itoa(i int64) string {
	return types.Int(i).Text()
}

func ftoa(f float64) string {
	return types.Float(f).Text()
}
