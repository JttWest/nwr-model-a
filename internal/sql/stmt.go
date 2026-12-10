package sql

import "github.com/JttWest/nwr-model-a/internal/pgerr"

// statement dispatches on the first keyword. Anything outside the subset
// is 0A000 naming the command — a client learns exactly what is missing.
func (p *parser) statement() (Statement, error) {
	t := p.peek()
	if t.kind != tokIdent || t.quoted {
		return nil, p.syntaxErr("expected statement, found %s", t.describe())
	}
	switch t.text {
	case "select":
		s, err := p.selectStmt()
		if err != nil {
			return nil, err
		}
		if p.isKw("intersect") || p.isKw("except") {
			return nil, p.unsupported("INTERSECT/EXCEPT")
		}
		for p.acceptKw("union") {
			all := p.acceptKw("all")
			p.acceptKw("distinct")
			next, err := p.selectStmt()
			if err != nil {
				return nil, err
			}
			// Left-deep chain at the tail.
			tail := s
			for tail.Union != nil {
				tail = tail.Union
			}
			tail.Union, tail.UnionAll = next, all
		}
		return s, nil
	case "insert":
		return p.insertStmt()
	case "update":
		return p.updateStmt()
	case "delete":
		return p.deleteStmt()
	case "create":
		return p.createStmt()
	case "drop":
		return p.dropStmt()
	case "alter":
		return p.alterStmt()
	case "grant":
		return p.grantStmt(false)
	case "revoke":
		return p.grantStmt(true)
	case "begin", "start":
		return p.beginStmt()
	case "commit", "end":
		p.pos++
		p.acceptKw("work")
		p.acceptKw("transaction")
		if p.isKw("and") {
			return nil, p.unsupported("COMMIT AND CHAIN")
		}
		return &Commit{}, nil
	case "rollback", "abort":
		p.pos++
		if p.acceptKw("to") {
			p.acceptKw("savepoint")
			n, err := p.name()
			if err != nil {
				return nil, err
			}
			return &RollbackTo{Name: n}, nil
		}
		p.acceptKw("work")
		p.acceptKw("transaction")
		return &Rollback{}, nil
	case "copy":
		return p.copyStmt()
	case "explain":
		return p.explainStmt()
	case "show":
		p.pos++
		if p.acceptKw("all") {
			return &Show{Name: "all"}, nil
		}
		if p.acceptKws("transaction", "isolation", "level") {
			return &Show{Name: "transaction_isolation"}, nil
		}
		if p.acceptKws("time", "zone") {
			return &Show{Name: "timezone"}, nil
		}
		if p.acceptKw("names") {
			return &Show{Name: "client_encoding"}, nil
		}
		n, err := p.gucName()
		if err != nil {
			return nil, err
		}
		return &Show{Name: n}, nil
	case "set":
		return p.setStmt()
	case "reset":
		p.pos++
		if p.acceptKw("all") {
			return &Reset{Name: "all"}, nil
		}
		n, err := p.gucName()
		if err != nil {
			return nil, err
		}
		return &Reset{Name: n}, nil
	case "vacuum", "analyze", "analyse":
		kind := t.text
		if kind == "analyse" {
			kind = "analyze"
		}
		p.pos++
		if p.isOp("(") {
			return nil, p.unsupported(kind + " options")
		}
		if p.isKw("full") {
			return nil, pgerr.Unsupported("VACUUM FULL")
		}
		p.acceptKw("verbose")
		if kind == "vacuum" && (p.acceptKw("analyze") || p.acceptKw("analyse")) {
			kind = "vacuum analyze"
		}
		p.acceptKw("verbose")
		s := &Simple{Kind: kind}
		if p.peek().kind == tokIdent {
			n, err := p.qualifiedName()
			if err != nil {
				return nil, err
			}
			s.Table = n
		}
		return s, nil
	case "checkpoint":
		p.pos++
		return &Simple{Kind: "checkpoint"}, nil
	case "discard":
		p.pos++
		for _, m := range []string{"all", "plans", "temp", "sequences", "temporary"} {
			if p.acceptKw(m) {
				return &Simple{Kind: "discard", Table: m}, nil
			}
		}
		return nil, p.syntaxErr("expected ALL, PLANS, TEMP, or SEQUENCES after DISCARD")
	case "unlisten":
		p.pos++
		if !p.acceptOp("*") {
			if _, err := p.name(); err != nil {
				return nil, err
			}
		}
		return &Simple{Kind: "unlisten"}, nil
	case "prepare":
		return p.prepareStmt()
	case "execute":
		p.pos++
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		e := &Execute{Name: n}
		if p.acceptOp("(") {
			args, err := p.exprList()
			if err != nil {
				return nil, err
			}
			e.Args = args
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
		}
		return e, nil
	case "deallocate":
		p.pos++
		p.acceptKw("prepare")
		if p.acceptKw("all") {
			return &Deallocate{All: true}, nil
		}
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		return &Deallocate{Name: n}, nil
	case "with":
		return p.withStmt()
	case "values":
		return nil, p.unsupported("standalone VALUES")
	case "table":
		// TABLE t is SELECT * FROM t.
		p.pos++
		n, err := p.qualifiedName()
		if err != nil {
			return nil, err
		}
		return &Select{Targets: []Target{{Star: true}}, From: &TableRef{Name: n}}, nil
	case "truncate":
		return nil, p.unsupported("TRUNCATE (row policies do not apply to it in PostgreSQL; use DELETE)")
	case "savepoint":
		p.pos++
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		return &Savepoint{Name: n}, nil
	case "release":
		p.pos++
		p.acceptKw("savepoint")
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		return &Release{Name: n}, nil
	case "listen", "notify":
		return nil, p.unsupported("LISTEN/NOTIFY")
	case "declare", "fetch", "move", "close":
		return nil, p.unsupported("SQL cursors (use portal row limits)")
	case "lock":
		return nil, p.unsupported("LOCK TABLE")
	case "comment":
		return nil, p.unsupported("COMMENT ON")
	case "merge":
		return nil, p.unsupported("MERGE")
	case "call", "do":
		return nil, p.unsupported("procedures / DO blocks")
	}
	return nil, pgerr.New(pgerr.SyntaxError, "syntax error at or near %q", t.text).WithPos(t.pos)
}

// gucName parses a configuration parameter name, possibly dotted (myapp.x).
func (p *parser) gucName() (string, error) {
	t := p.peek()
	if t.kind != tokIdent {
		return "", p.syntaxErr("expected configuration parameter name")
	}
	p.pos++
	name := t.text
	if p.acceptOp(".") {
		t2 := p.peek()
		if t2.kind != tokIdent {
			return "", p.syntaxErr("expected configuration parameter name after '.'")
		}
		p.pos++
		name += "." + t2.text
	}
	return name, nil
}

// targets parses a select/returning list.
func (p *parser) targets() ([]Target, error) {
	var out []Target
	for {
		if p.acceptOp("*") {
			out = append(out, Target{Star: true})
		} else if p.peek().kind == tokIdent && p.pos+2 < len(p.toks) &&
			p.toks[p.pos+1].kind == tokOp && p.toks[p.pos+1].text == "." &&
			p.toks[p.pos+2].kind == tokOp && p.toks[p.pos+2].text == "*" {
			out = append(out, Target{Star: true, StarQualifier: p.peek().text})
			p.pos += 3
		} else {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			out = append(out, Target{Expr: e, Alias: p.optionalAlias()})
		}
		if !p.acceptOp(",") {
			return out, nil
		}
	}
}

func (p *parser) tableRef() (TableRef, error) {
	if p.isOp("(") {
		return TableRef{}, p.unsupported("subqueries / parenthesized joins in FROM")
	}
	p.acceptKw("only")
	n, err := p.qualifiedName()
	if err != nil {
		return TableRef{}, err
	}
	if p.isOp("(") {
		return TableRef{}, p.unsupported("functions in FROM")
	}
	return TableRef{Name: n, Alias: p.optionalAlias()}, nil
}

func (p *parser) selectStmt() (*Select, error) {
	p.pos++ // SELECT
	s := &Select{}
	if p.acceptKw("distinct") {
		s.Distinct = true
		if p.isKw("on") {
			return nil, p.unsupported("DISTINCT ON")
		}
	}
	if p.acceptKw("all") && s.Distinct {
		return nil, p.syntaxErr("DISTINCT and ALL cannot be combined")
	}
	targets, err := p.targets()
	if err != nil {
		return nil, err
	}
	s.Targets = targets
	if p.acceptKw("from") {
		first, err := p.tableRef()
		if err != nil {
			return nil, err
		}
		s.From = &first
		for {
			switch {
			case p.acceptOp(","):
				t, err := p.tableRef()
				if err != nil {
					return nil, err
				}
				s.Joins = append(s.Joins, Join{Table: t})
			case p.isKw("join") || p.isKw("inner") || p.isKw("left") || p.isKw("cross"):
				j, err := p.joinClause()
				if err != nil {
					return nil, err
				}
				s.Joins = append(s.Joins, j)
			case p.isKw("right") || p.isKw("full") || p.isKw("natural"):
				return nil, p.unsupported("RIGHT/FULL/NATURAL joins")
			default:
				goto clauses
			}
		}
	clauses:
	}
	if p.acceptKw("where") {
		w, err := p.expr()
		if err != nil {
			return nil, err
		}
		s.Where = w
	}
	if p.acceptKws("group", "by") {
		g, err := p.exprList()
		if err != nil {
			return nil, err
		}
		s.GroupBy = g
	}
	if p.acceptKw("having") {
		h, err := p.expr()
		if err != nil {
			return nil, err
		}
		s.Having = h
	}
	if p.isKw("window") {
		return nil, p.unsupported("window functions")
	}
	if p.acceptKws("order", "by") {
		for {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			item := OrderItem{Expr: e}
			if p.acceptKw("desc") {
				item.Desc = true
			} else {
				p.acceptKw("asc")
			}
			if p.acceptKw("nulls") {
				switch {
				case p.acceptKw("first"):
					item.NullsFirst = newBool(true)
				case p.acceptKw("last"):
					item.NullsFirst = newBool(false)
				default:
					return nil, p.syntaxErr("expected FIRST or LAST after NULLS")
				}
			}
			s.OrderBy = append(s.OrderBy, item)
			if !p.acceptOp(",") {
				break
			}
		}
	}
	// LIMIT/OFFSET in either order.
	for range 2 {
		if p.acceptKw("limit") {
			if p.acceptKw("all") {
				s.LimitAll = true
			} else {
				e, err := p.expr()
				if err != nil {
					return nil, err
				}
				s.Limit = e
			}
		} else if p.acceptKw("offset") {
			e, err := p.expr()
			if err != nil {
				return nil, err
			}
			s.Offset = e
			p.acceptKw("row")
			p.acceptKw("rows")
		} else {
			break
		}
	}
	if p.isKw("for") {
		return nil, p.unsupported("SELECT ... FOR UPDATE/SHARE (no row locks; conflicts abort with 40001)")
	}
	if p.isKw("fetch") {
		return nil, p.unsupported("FETCH FIRST (use LIMIT)")
	}
	if p.isKw("into") {
		return nil, p.unsupported("SELECT INTO")
	}
	return s, nil
}

func newBool(b bool) *bool { return &b }

func (p *parser) joinClause() (Join, error) {
	j := Join{}
	switch {
	case p.acceptKw("inner"):
	case p.acceptKw("left"):
		j.Left = true
		p.acceptKw("outer")
	case p.acceptKw("cross"):
		if err := p.expectKw("join"); err != nil {
			return j, err
		}
		t, err := p.tableRef()
		j.Table = t
		return j, err
	}
	if err := p.expectKw("join"); err != nil {
		return j, err
	}
	t, err := p.tableRef()
	if err != nil {
		return j, err
	}
	j.Table = t
	if p.isKw("using") {
		return j, p.unsupported("JOIN USING (use ON)")
	}
	if err := p.expectKw("on"); err != nil {
		return j, err
	}
	on, err := p.expr()
	j.On = on
	return j, err
}

func (p *parser) returning() ([]Target, error) {
	if !p.acceptKw("returning") {
		return nil, nil
	}
	return p.targets()
}

func (p *parser) insertStmt() (Statement, error) {
	p.pos++ // INSERT
	if err := p.expectKw("into"); err != nil {
		return nil, err
	}
	n, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	if p.acceptKw("as") { // INSERT INTO t AS x: alias has no use without ON CONFLICT
		if _, err := p.name(); err != nil {
			return nil, err
		}
	}
	ins := &Insert{Table: n}
	if p.isOp("(") {
		cols, err := p.nameList()
		if err != nil {
			return nil, err
		}
		ins.Columns = cols
	}
	switch {
	case p.acceptKws("default", "values"):
		ins.DefaultValues = true
	case p.acceptKw("values"):
		for {
			if err := p.expectOp("("); err != nil {
				return nil, err
			}
			row, err := p.exprList()
			if err != nil {
				return nil, err
			}
			if err := p.expectOp(")"); err != nil {
				return nil, err
			}
			ins.Rows = append(ins.Rows, row)
			if !p.acceptOp(",") {
				break
			}
		}
	case p.isKw("select"):
		s, err := p.selectStmt()
		if err != nil {
			return nil, err
		}
		ins.Select = s
	default:
		return nil, p.syntaxErr("expected VALUES, SELECT, or DEFAULT VALUES in INSERT")
	}
	if p.acceptKws("on", "conflict") {
		oc := &OnConflict{}
		if p.isOp("(") {
			cols, err := p.nameList()
			if err != nil {
				return nil, err
			}
			if len(cols) != 1 {
				return nil, p.unsupported("composite ON CONFLICT targets")
			}
			oc.Target = cols[0]
		}
		if err := p.expectKw("do"); err != nil {
			return nil, err
		}
		if p.acceptKw("nothing") {
			oc.DoNothing = true
		} else if p.acceptKw("update") {
			if err := p.expectKw("set"); err != nil {
				return nil, err
			}
			for {
				col, err := p.name()
				if err != nil {
					return nil, err
				}
				if err := p.expectOp("="); err != nil {
					return nil, err
				}
				e, err := p.expr()
				if err != nil {
					return nil, err
				}
				oc.Set = append(oc.Set, Assignment{Column: col, Expr: e})
				if !p.acceptOp(",") {
					break
				}
			}
		} else {
			return nil, p.syntaxErr("expected NOTHING or UPDATE after DO")
		}
		ins.OnConflict = oc
	}
	ret, err := p.returning()
	ins.Returning = ret
	return ins, err
}

func (p *parser) updateStmt() (Statement, error) {
	p.pos++ // UPDATE
	p.acceptKw("only")
	n, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	u := &Update{Table: n, Alias: p.optionalAlias()}
	if err := p.expectKw("set"); err != nil {
		return nil, err
	}
	for {
		col, err := p.name()
		if err != nil {
			return nil, err
		}
		if err := p.expectOp("="); err != nil {
			return nil, err
		}
		e, err := p.expr()
		if err != nil {
			return nil, err
		}
		u.Set = append(u.Set, Assignment{Column: col, Expr: e})
		if !p.acceptOp(",") {
			break
		}
	}
	if p.isKw("from") {
		return nil, p.unsupported("UPDATE ... FROM")
	}
	if p.acceptKw("where") {
		w, err := p.expr()
		if err != nil {
			return nil, err
		}
		u.Where = w
	}
	ret, err := p.returning()
	u.Returning = ret
	return u, err
}

func (p *parser) deleteStmt() (Statement, error) {
	p.pos++ // DELETE
	p.acceptKw("from")
	p.acceptKw("only")
	n, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	d := &Delete{Table: n, Alias: p.optionalAlias()}
	if p.isKw("using") {
		return nil, p.unsupported("DELETE ... USING")
	}
	if p.acceptKw("where") {
		w, err := p.expr()
		if err != nil {
			return nil, err
		}
		d.Where = w
	}
	ret, err := p.returning()
	d.Returning = ret
	return d, err
}

func (p *parser) explainStmt() (Statement, error) {
	p.pos++ // EXPLAIN
	if p.isOp("(") || p.isKw("analyze") || p.isKw("verbose") {
		return nil, p.unsupported("EXPLAIN options / ANALYZE (plan shape only: estimates would leak hidden cardinality)")
	}
	inner, err := p.statement()
	if err != nil {
		return nil, err
	}
	switch inner.(type) {
	case *Select, *Insert, *Update, *Delete:
		return &Explain{Inner: inner}, nil
	}
	return nil, p.unsupported("EXPLAIN of non-DML statements")
}

func (p *parser) prepareStmt() (Statement, error) {
	p.pos++ // PREPARE
	n, err := p.name()
	if err != nil {
		return nil, err
	}
	prep := &Prepare{Name: n}
	if p.acceptOp("(") {
		for {
			typ, _, err := p.typeName()
			if err != nil {
				return nil, err
			}
			prep.ParamTypes = append(prep.ParamTypes, typ)
			if !p.acceptOp(",") {
				break
			}
		}
		if err := p.expectOp(")"); err != nil {
			return nil, err
		}
	}
	if err := p.expectKw("as"); err != nil {
		return nil, err
	}
	inner, err := p.statement()
	if err != nil {
		return nil, err
	}
	prep.Inner = inner
	return prep, nil
}

// txnModes parses ISOLATION LEVEL ... / READ ONLY|WRITE / [NOT] DEFERRABLE
// in any order, comma-separated or not.
func (p *parser) txnModes() (isolation string, readOnly *bool, err error) {
	for {
		p.acceptOp(",")
		switch {
		case p.acceptKws("isolation", "level"):
			switch {
			case p.acceptKws("read", "uncommitted"):
				isolation = "read committed" // PostgreSQL: RU is RC
			case p.acceptKws("read", "committed"):
				isolation = "read committed"
			case p.acceptKws("repeatable", "read"):
				isolation = "repeatable read"
			case p.acceptKw("serializable"):
				isolation = "serializable"
			default:
				return "", nil, p.syntaxErr("unknown isolation level")
			}
		case p.acceptKws("read", "only"):
			readOnly = newBool(true)
		case p.acceptKws("read", "write"):
			readOnly = newBool(false)
		case p.acceptKw("deferrable"), p.acceptKws("not", "deferrable"):
			// Only meaningful for serializable read-only in PostgreSQL;
			// accepted, no effect, stated in docs.
		default:
			return isolation, readOnly, nil
		}
	}
}

func (p *parser) beginStmt() (Statement, error) {
	if p.acceptKw("start") {
		if err := p.expectKw("transaction"); err != nil {
			return nil, err
		}
	} else {
		p.pos++ // BEGIN
		p.acceptKw("work")
		p.acceptKw("transaction")
	}
	iso, ro, err := p.txnModes()
	if err != nil {
		return nil, err
	}
	return &Begin{Isolation: iso, ReadOnly: ro}, nil
}

func (p *parser) setStmt() (Statement, error) {
	p.pos++ // SET
	// SET TRANSACTION <modes> / SET SESSION CHARACTERISTICS AS TRANSACTION <modes>
	if p.isKw("transaction") {
		p.pos++
		iso, ro, err := p.txnModes()
		if err != nil {
			return nil, err
		}
		return &Set{Name: "transaction", Value: encodeTxnModes(iso, ro), Transaction: true}, nil
	}
	if p.acceptKws("session", "characteristics", "as", "transaction") {
		iso, ro, err := p.txnModes()
		if err != nil {
			return nil, err
		}
		return &Set{Name: "session characteristics", Value: encodeTxnModes(iso, ro)}, nil
	}
	s := &Set{}
	if p.acceptKw("local") {
		s.Local = true
	} else {
		p.acceptKw("session")
	}
	if p.acceptKws("time", "zone") {
		s.Name = "timezone"
		v, err := p.gucValue()
		s.Value = v
		return s, err
	}
	if p.acceptKw("names") {
		s.Name = "client_encoding"
		v, err := p.gucValue()
		s.Value = v
		return s, err
	}
	if p.isKw("role") || p.isKw("session_authorization") {
		return nil, p.unsupported("SET ROLE / SESSION AUTHORIZATION (principal is fixed at login)")
	}
	n, err := p.gucName()
	if err != nil {
		return nil, err
	}
	s.Name = n
	if !p.acceptOp("=") && !p.acceptKw("to") {
		return nil, p.syntaxErr("expected = or TO in SET")
	}
	if p.acceptKw("default") {
		return &Reset{Name: n}, nil
	}
	v, err := p.gucValue()
	if err != nil {
		return nil, err
	}
	s.Value = v
	// search_path = a, b, c
	for p.acceptOp(",") {
		more, err := p.gucValue()
		if err != nil {
			return nil, err
		}
		s.Value += ", " + more
	}
	return s, nil
}

func encodeTxnModes(iso string, ro *bool) string {
	v := iso
	if ro != nil {
		if v != "" {
			v += ";"
		}
		if *ro {
			v += "read only"
		} else {
			v += "read write"
		}
	}
	return v
}

// gucValue: string, number (possibly signed), bare word, ON/OFF.
func (p *parser) gucValue() (string, error) {
	t := p.peek()
	switch t.kind {
	case tokString, tokIdent:
		p.pos++
		return t.text, nil
	case tokInt:
		p.pos++
		return itoa(t.i), nil
	case tokFloat:
		p.pos++
		return ftoa(t.f), nil
	case tokOp:
		if t.text == "-" || t.text == "+" {
			p.pos++
			v, err := p.gucValue()
			if err != nil {
				return "", err
			}
			return t.text + v, nil
		}
	}
	return "", p.syntaxErr("expected configuration value, found %s", t.describe())
}

func (p *parser) copyStmt() (Statement, error) {
	p.pos++ // COPY
	if p.isOp("(") {
		return nil, p.unsupported("COPY (query)")
	}
	n, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	c := &Copy{Table: n}
	if p.isOp("(") {
		cols, err := p.nameList()
		if err != nil {
			return nil, err
		}
		c.Columns = cols
	}
	switch {
	case p.acceptKw("to"):
		c.To = true
		if !p.acceptKw("stdout") {
			return nil, pgerr.New(pgerr.InsufficientPrivilege,
				"server-side COPY file paths are not permitted; use STDOUT")
		}
	case p.acceptKw("from"):
		if !p.acceptKw("stdin") {
			return nil, pgerr.New(pgerr.InsufficientPrivilege,
				"server-side COPY file paths are not permitted; use STDIN")
		}
	default:
		return nil, p.syntaxErr("expected TO STDOUT or FROM STDIN in COPY")
	}
	// Options: [WITH] (FORMAT text, DELIMITER ',', NULL '...') or legacy
	// WITH DELIMITER ',' NULL '...' — text only, the export path the
	// privacy contract names.
	p.acceptKw("with")
	parens := p.acceptOp("(")
	for {
		switch {
		case p.acceptKw("format"):
			if p.acceptKw("binary") {
				c.Binary = true
			} else if !p.acceptKw("text") {
				return nil, p.unsupported("COPY formats other than text/binary")
			}
		case p.acceptKw("binary"):
			c.Binary = true
		case p.acceptKw("delimiter"):
			p.acceptOp("=")
			t := p.peek()
			if t.kind != tokString || len(t.text) != 1 || t.text == "\\" || t.text == "\n" {
				return nil, p.syntaxErr("COPY delimiter must be a single character other than backslash or newline")
			}
			p.pos++
			c.Delimiter = t.text[0]
		case p.acceptKw("null"):
			p.acceptOp("=")
			t := p.peek()
			if t.kind != tokString {
				return nil, p.syntaxErr("COPY NULL requires a string")
			}
			p.pos++
			c.NullText, c.NullSet = t.text, true
		case p.isKw("csv") || p.isKw("header") || p.isKw("quote") || p.isKw("escape"):
			return nil, p.unsupported("COPY formats other than text")
		default:
			goto done
		}
		if !p.acceptOp(",") && parens {
			break
		}
	}
done:
	if parens {
		if err := p.expectOp(")"); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// withStmt parses WITH name AS (SELECT ...) [, ...] SELECT ... —
// non-recursive, SELECT only; data-modifying CTEs are 0A000.
func (p *parser) withStmt() (Statement, error) {
	p.pos++ // WITH
	if p.isKw("recursive") {
		return nil, p.unsupported("WITH RECURSIVE")
	}
	var ctes []CTE
	for {
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		if p.isOp("(") {
			// Column name list: accepted names are validated by count in planner via fields; parse and keep simple by rejecting rename lists.
			return nil, p.unsupported("CTE column name lists")
		}
		if err := p.expectKw("as"); err != nil {
			return nil, err
		}
		p.acceptKw("materialized")
		if p.acceptKws("not", "materialized") {
			// accepted; we always materialize
		}
		if err := p.expectOp("("); err != nil {
			return nil, err
		}
		if !p.isKw("select") {
			return nil, p.unsupported("data-modifying CTEs")
		}
		sel, err := p.selectStmt()
		if err != nil {
			return nil, err
		}
		// UNION inside a CTE
		for p.acceptKw("union") {
			all := p.acceptKw("all")
			next, err := p.selectStmt()
			if err != nil {
				return nil, err
			}
			tail := sel
			for tail.Union != nil {
				tail = tail.Union
			}
			tail.Union, tail.UnionAll = next, all
		}
		if err := p.expectOp(")"); err != nil {
			return nil, err
		}
		ctes = append(ctes, CTE{Name: n, Select: sel})
		if !p.acceptOp(",") {
			break
		}
	}
	if !p.isKw("select") {
		return nil, p.unsupported("WITH before non-SELECT")
	}
	sel, err := p.selectStmt()
	if err != nil {
		return nil, err
	}
	for p.acceptKw("union") {
		all := p.acceptKw("all")
		next, err := p.selectStmt()
		if err != nil {
			return nil, err
		}
		tail := sel
		for tail.Union != nil {
			tail = tail.Union
		}
		tail.Union, tail.UnionAll = next, all
	}
	sel.CTEs = ctes
	return sel, nil
}
