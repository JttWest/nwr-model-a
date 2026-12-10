package sql

import (
	"strings"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

func (p *parser) createStmt() (Statement, error) {
	p.pos++ // CREATE
	if p.acceptKws("or", "replace") {
		return nil, p.unsupported("CREATE OR REPLACE")
	}
	unique := p.acceptKw("unique")
	switch {
	case p.isKw("table"):
		if unique {
			return nil, p.syntaxErr("UNIQUE applies to indexes, not tables")
		}
		return p.createTable()
	case p.isKw("index"):
		return p.createIndex(unique)
	case p.isKw("sequence"):
		p.pos++
		cs := &CreateSequence{IfNotExists: p.acceptKws("if", "not", "exists"), Start: 1, Increment: 1}
		n, err := p.qualifiedName()
		if err != nil {
			return nil, err
		}
		cs.Name = n
		for {
			switch {
			case p.acceptKw("start"):
				p.acceptKw("with")
				if p.peek().kind == tokInt {
					cs.Start = p.next().i
				}
			case p.acceptKw("increment"):
				p.acceptKw("by")
				if p.peek().kind == tokInt {
					cs.Increment = p.next().i
				}
			case p.acceptKw("as"):
				if _, _, err := p.typeName(); err != nil {
					return nil, err
				}
			default:
				return cs, nil
			}
		}
	case p.isKw("policy"):
		return p.createPolicy()
	case p.isKw("user"):
		p.pos++
		return p.createRole(true)
	case p.isKw("role"):
		p.pos++
		return p.createRole(false)
	case p.isKw("schema"):
		p.pos++
		if p.acceptKws("if", "not", "exists") {
			if n, err := p.name(); err == nil && n == "public" {
				return &Simple{Kind: "create schema public"}, nil
			}
		}
		return nil, p.unsupported("schemas other than public")
	}
	t := p.peek()
	if t.kind == tokIdent {
		return nil, p.unsupported("CREATE " + t.text)
	}
	return nil, p.syntaxErr("expected TABLE, INDEX, POLICY, USER, or ROLE after CREATE")
}

func (p *parser) createTable() (Statement, error) {
	p.pos++ // TABLE
	ct := &CreateTable{IfNotExists: p.acceptKws("if", "not", "exists")}
	n, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	ct.Name = n
	if p.isKw("as") {
		return nil, p.unsupported("CREATE TABLE AS")
	}
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	for {
		switch {
		case p.acceptKws("primary", "key"):
			cols, err := p.nameList()
			if err != nil {
				return nil, err
			}
			ct.PrimaryKey = cols
		case p.acceptKw("unique"):
			cols, err := p.nameList()
			if err != nil {
				return nil, err
			}
			ct.Uniques = append(ct.Uniques, cols)
		case p.isKw("constraint"):
			p.pos++
			if _, err := p.name(); err != nil { // constraint name accepted, not stored
				return nil, err
			}
			continue // re-dispatch on PRIMARY/UNIQUE/CHECK/FOREIGN
		case p.acceptKw("check"):
			e, err := p.parenExpr()
			if err != nil {
				return nil, err
			}
			ct.Checks = append(ct.Checks, e)
		case p.acceptKws("foreign", "key"):
			cols, err := p.nameList()
			if err != nil {
				return nil, err
			}
			if len(cols) != 1 {
				return nil, p.unsupported("composite foreign keys")
			}
			fk, err := p.referencesClause(cols[0])
			if err != nil {
				return nil, err
			}
			ct.ForeignKeys = append(ct.ForeignKeys, fk)
		case p.isKw("exclude") || p.isKw("like"):
			return nil, p.unsupported("EXCLUDE / LIKE in CREATE TABLE")
		default:
			col, err := p.columnDef()
			if err != nil {
				return nil, err
			}
			ct.Columns = append(ct.Columns, col)
		}
		if !p.acceptOp(",") {
			break
		}
	}
	if err := p.expectOp(")"); err != nil {
		return nil, err
	}
	if p.isKw("inherits") || p.isKw("partition") || p.isKw("tablespace") || p.isKw("with") {
		return nil, p.unsupported("CREATE TABLE options (INHERITS/PARTITION/WITH)")
	}
	if len(ct.Columns) == 0 {
		return nil, pgerr.New(pgerr.InvalidTableDefinition, "tables must have at least one column")
	}
	return ct, nil
}

func (p *parser) columnDef() (ColumnDef, error) {
	n, err := p.name()
	if err != nil {
		return ColumnDef{}, err
	}
	typ, vlen, err := p.typeName()
	if err != nil {
		return ColumnDef{}, err
	}
	col := ColumnDef{Name: n, Type: typ, VarcharLen: vlen}
	if vlen == -3 {
		col.Serial, col.VarcharLen, col.NotNull = true, 0, true
	}
	for {
		switch {
		case p.acceptKws("not", "null"):
			col.NotNull = true
		case p.acceptKw("null"):
			col.NotNull = false
		case p.acceptKws("primary", "key"):
			col.PrimaryKey = true
			col.NotNull = true
		case p.acceptKw("unique"):
			col.Unique = true
			p.acceptKws("nulls", "distinct")
			if p.isKw("nulls") {
				return col, p.unsupported("UNIQUE NULLS NOT DISTINCT")
			}
		case p.acceptKw("default"):
			// DEFAULT takes a b_expr in PostgreSQL; a full expression here
			// would swallow a following constraint keyword, so parse at
			// comparison level and let parentheses do the rest.
			e, err := p.comparison()
			if err != nil {
				return col, err
			}
			col.Default = e
		case p.isKw("constraint"):
			p.pos++
			if _, err := p.name(); err != nil {
				return col, err
			}
		case p.acceptKw("check"):
			e, err := p.parenExpr()
			if err != nil {
				return col, err
			}
			col.Checks = append(col.Checks, e)
		case p.isKw("references"):
			fk, err := p.referencesClause(col.Name)
			if err != nil {
				return col, err
			}
			col.RefTable, col.RefColumn = fk.RefTable, fk.RefColumn
		case p.isKw("generated") || p.isKw("identity"):
			return col, p.unsupported("generated/identity columns")
		case p.isKw("collate"):
			return col, p.unsupported("collations (text order is C/bytewise)")
		default:
			return col, nil
		}
	}
}

func (p *parser) createIndex(unique bool) (Statement, error) {
	p.pos++ // INDEX
	if p.isKw("concurrently") {
		return nil, p.unsupported("CREATE INDEX CONCURRENTLY")
	}
	ci := &CreateIndex{Unique: unique, IfNotExists: p.acceptKws("if", "not", "exists")}
	if !p.isKw("on") {
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		ci.Name = n
	}
	if err := p.expectKw("on"); err != nil {
		return nil, err
	}
	p.acceptKw("only")
	t, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	ci.Table = t
	if p.acceptKw("using") {
		if !p.acceptKw("btree") {
			return nil, p.unsupported("index methods other than btree")
		}
	}
	cols, err := p.nameList()
	if err != nil {
		return nil, p.unsupported("expression indexes")
	}
	if len(cols) != 1 {
		return nil, p.unsupported("multi-column indexes (unique constraints may be composite)")
	}
	ci.Column = cols[0]
	if p.isKw("where") || p.isKw("include") || p.isKw("with") {
		return nil, p.unsupported("partial/covering indexes")
	}
	return ci, nil
}

func (p *parser) createPolicy() (Statement, error) {
	p.pos++ // POLICY
	n, err := p.name()
	if err != nil {
		return nil, err
	}
	if err := p.expectKw("on"); err != nil {
		return nil, err
	}
	t, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	pol := &CreatePolicy{Name: n, Table: t, Command: "ALL"}
	for {
		switch {
		case p.acceptKw("as"):
			if p.acceptKw("restrictive") {
				return nil, p.unsupported("restrictive policies")
			}
			if err := p.expectKw("permissive"); err != nil {
				return nil, err
			}
		case p.acceptKw("for"):
			switch {
			case p.acceptKw("all"):
				pol.Command = "ALL"
			case p.acceptKw("select"):
				pol.Command = "SELECT"
			case p.acceptKw("insert"):
				pol.Command = "INSERT"
			case p.acceptKw("update"):
				pol.Command = "UPDATE"
			case p.acceptKw("delete"):
				pol.Command = "DELETE"
			default:
				return nil, p.syntaxErr("expected command after FOR")
			}
		case p.acceptKw("to"):
			roles, err := p.roleList()
			if err != nil {
				return nil, err
			}
			pol.Roles = roles
		case p.acceptKw("using"):
			e, err := p.parenExpr()
			if err != nil {
				return nil, err
			}
			pol.Using = e
		case p.acceptKws("with", "check"):
			e, err := p.parenExpr()
			if err != nil {
				return nil, err
			}
			pol.WithCheck = e
		default:
			return pol, nil
		}
	}
}

func (p *parser) parenExpr() (Expr, error) {
	if err := p.expectOp("("); err != nil {
		return nil, err
	}
	e, err := p.expr()
	if err != nil {
		return nil, err
	}
	return e, p.expectOp(")")
}

// roleList parses role, role, ... where PUBLIC is kept as "public".
func (p *parser) roleList() ([]string, error) {
	var out []string
	for {
		if p.acceptKw("public") {
			out = append(out, "public")
		} else {
			n, err := p.name()
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		}
		if !p.acceptOp(",") {
			return out, nil
		}
	}
}

func (p *parser) dropStmt() (Statement, error) {
	p.pos++ // DROP
	switch {
	case p.acceptKw("table"):
		d := &DropTable{IfExists: p.acceptKws("if", "exists")}
		for {
			n, err := p.qualifiedName()
			if err != nil {
				return nil, err
			}
			d.Names = append(d.Names, n)
			if !p.acceptOp(",") {
				break
			}
		}
		p.acceptKw("cascade")
		p.acceptKw("restrict")
		return d, nil
	case p.acceptKw("index"):
		if p.isKw("concurrently") {
			return nil, p.unsupported("DROP INDEX CONCURRENTLY")
		}
		d := &DropIndex{IfExists: p.acceptKws("if", "exists")}
		for {
			n, err := p.qualifiedName()
			if err != nil {
				return nil, err
			}
			d.Names = append(d.Names, n)
			if !p.acceptOp(",") {
				break
			}
		}
		p.acceptKw("cascade")
		p.acceptKw("restrict")
		return d, nil
	case p.acceptKw("policy"):
		d := &DropPolicy{IfExists: p.acceptKws("if", "exists")}
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		d.Name = n
		if err := p.expectKw("on"); err != nil {
			return nil, err
		}
		t, err := p.qualifiedName()
		d.Table = t
		return d, err
	case p.acceptKw("sequence"):
		d := &DropSequence{IfExists: p.acceptKws("if", "exists")}
		for {
			n, err := p.qualifiedName()
			if err != nil {
				return nil, err
			}
			d.Names = append(d.Names, n)
			if !p.acceptOp(",") {
				break
			}
		}
		p.acceptKw("cascade")
		p.acceptKw("restrict")
		return d, nil
	case p.isKw("user") || p.isKw("role"):
		p.pos++
		d := &DropRole{IfExists: p.acceptKws("if", "exists")}
		roles, err := p.roleList()
		if err != nil {
			return nil, err
		}
		d.Names = roles
		return d, nil
	}
	t := p.peek()
	if t.kind == tokIdent {
		return nil, p.unsupported("DROP " + t.text)
	}
	return nil, p.syntaxErr("expected TABLE, INDEX, POLICY, USER, or ROLE after DROP")
}

func (p *parser) alterStmt() (Statement, error) {
	p.pos++ // ALTER
	switch {
	case p.acceptKw("table"):
		return p.alterTable()
	case p.isKw("user") || p.isKw("role"):
		p.pos++
		return p.alterRole()
	case p.isKw("policy"):
		return nil, p.unsupported("ALTER POLICY (drop and recreate: one version, no partial states)")
	case p.isKw("index") || p.isKw("sequence") || p.isKw("database") || p.isKw("system"):
		return nil, p.unsupported("ALTER " + p.peek().text)
	}
	return nil, p.syntaxErr("expected TABLE, USER, or ROLE after ALTER")
}

func (p *parser) alterTable() (Statement, error) {
	p.acceptKws("if", "exists") // accepted; missing table still errors (documented)
	p.acceptKw("only")
	n, err := p.qualifiedName()
	if err != nil {
		return nil, err
	}
	a := &AlterTable{Table: n}
	switch {
	case p.acceptKw("add"):
		p.acceptKw("column")
		a.AddIfNotEx = p.acceptKws("if", "not", "exists")
		if p.isKw("constraint") || p.isKw("primary") || p.isKw("unique") || p.isKw("check") || p.isKw("foreign") {
			return nil, p.unsupported("ADD CONSTRAINT after CREATE TABLE")
		}
		col, err := p.columnDef()
		if err != nil {
			return nil, err
		}
		a.AddColumn = &col
	case p.acceptKw("drop"):
		p.acceptKw("column")
		a.DropIfExists = p.acceptKws("if", "exists")
		c, err := p.name()
		if err != nil {
			return nil, err
		}
		a.DropColumn = c
		p.acceptKw("cascade")
		p.acceptKw("restrict")
	case p.acceptKw("enable"):
		if !p.acceptKws("row", "level", "security") {
			return nil, p.unsupported("ALTER TABLE ENABLE (other than ROW LEVEL SECURITY)")
		}
		a.RLS = "enable"
	case p.acceptKw("disable"):
		if !p.acceptKws("row", "level", "security") {
			return nil, p.unsupported("ALTER TABLE DISABLE (other than ROW LEVEL SECURITY)")
		}
		a.RLS = "disable"
	case p.acceptKw("force"):
		if !p.acceptKws("row", "level", "security") {
			return nil, p.syntaxErr("expected ROW LEVEL SECURITY after FORCE")
		}
		a.RLS = "force"
	case p.acceptKws("no", "force"):
		if !p.acceptKws("row", "level", "security") {
			return nil, p.syntaxErr("expected ROW LEVEL SECURITY after NO FORCE")
		}
		a.RLS = "no force"
	case p.isKw("owner"):
		return nil, p.unsupported("ALTER TABLE OWNER (ownership is immutable: restore must not revive an old owner)")
	case p.isKw("rename"):
		return nil, p.unsupported("ALTER TABLE RENAME")
	case p.isKw("alter"):
		return nil, p.unsupported("ALTER COLUMN (drop and re-add; slots are never reused)")
	default:
		return nil, p.unsupported("this ALTER TABLE action")
	}
	if p.isOp(",") {
		return nil, p.unsupported("multi-action ALTER TABLE")
	}
	return a, nil
}

// roleOptions parses [NO]LOGIN [NO]SUPERUSER PASSWORD 'x'|NULL, in any
// order. Passwords are carried as values only; nothing logs statements.
func (p *parser) roleOptions() (login, super *bool, password *string, passNull bool, err error) {
	for {
		switch {
		case p.acceptKw("login"):
			login = newBool(true)
		case p.acceptKw("nologin"):
			login = newBool(false)
		case p.acceptKw("superuser"):
			super = newBool(true)
		case p.acceptKw("nosuperuser"):
			super = newBool(false)
		case p.acceptKw("password"):
			if p.acceptKw("null") {
				passNull = true
				continue
			}
			t := p.peek()
			if t.kind != tokString {
				return nil, nil, nil, false, p.syntaxErr("PASSWORD requires a string literal")
			}
			p.pos++
			pw := t.text
			password = &pw
		case p.acceptKw("with"):
			// noise word
		case p.isKw("createdb") || p.isKw("createrole") || p.isKw("replication") ||
			p.isKw("bypassrls") || p.isKw("connection") || p.isKw("valid") ||
			p.isKw("inherit") || p.isKw("noinherit") || p.isKw("in") || p.isKw("role"):
			return nil, nil, nil, false, p.unsupported("role option " + p.peek().text)
		default:
			return login, super, password, passNull, nil
		}
	}
}

func (p *parser) createRole(isUser bool) (Statement, error) {
	n, err := p.name()
	if err != nil {
		return nil, err
	}
	login, super, pw, _, err := p.roleOptions()
	if err != nil {
		return nil, err
	}
	r := &CreateRole{Name: n, Login: isUser, Password: pw}
	if login != nil {
		r.Login = *login
	}
	if super != nil {
		r.Super = *super
	}
	return r, nil
}

func (p *parser) alterRole() (Statement, error) {
	n, err := p.name()
	if err != nil {
		return nil, err
	}
	if p.isKw("rename") || p.isKw("set") || p.isKw("reset") {
		return nil, p.unsupported("ALTER ROLE RENAME/SET")
	}
	login, super, pw, passNull, err := p.roleOptions()
	if err != nil {
		return nil, err
	}
	return &AlterRole{Name: n, Password: pw, PassNull: passNull, Login: login, Super: super}, nil
}

func (p *parser) grantStmt(revoke bool) (Statement, error) {
	p.pos++ // GRANT / REVOKE
	g := &Grant{Revoke: revoke}
	// Table privileges start with a privilege word; anything else is role
	// membership: GRANT role, role TO user.
	if p.isPrivilegeWord() {
		for {
			priv, err := p.privilege()
			if err != nil {
				return nil, err
			}
			g.Privileges = append(g.Privileges, priv)
			if !p.acceptOp(",") {
				break
			}
		}
		if err := p.expectKw("on"); err != nil {
			return nil, err
		}
		p.acceptKw("table")
		if p.isKw("all") || p.isKw("schema") || p.isKw("sequence") || p.isKw("database") || p.isKw("function") {
			return nil, p.unsupported("GRANT on non-table objects / ALL TABLES")
		}
		t, err := p.qualifiedName()
		if err != nil {
			return nil, err
		}
		g.Table = t
	} else {
		roles, err := p.roleList()
		if err != nil {
			return nil, err
		}
		g.Roles = roles
	}
	if revoke {
		if err := p.expectKw("from"); err != nil {
			return nil, err
		}
	} else {
		if err := p.expectKw("to"); err != nil {
			return nil, err
		}
	}
	to, err := p.roleList()
	if err != nil {
		return nil, err
	}
	g.To = to
	if p.isKw("with") || p.isKw("cascade") || p.isKw("restrict") || p.isKw("granted") {
		// CASCADE/RESTRICT on REVOKE are no-ops without grant options, but
		// WITH GRANT OPTION must never be silently dropped.
		if p.isKw("with") || p.isKw("granted") {
			return nil, p.unsupported("WITH GRANT OPTION / GRANTED BY")
		}
		p.pos++
	}
	return g, nil
}

func (p *parser) isPrivilegeWord() bool {
	for _, w := range []string{"select", "insert", "update", "delete", "all", "truncate", "references", "trigger", "maintain"} {
		if p.isKw(w) {
			return true
		}
	}
	return false
}

func (p *parser) privilege() (Privilege, error) {
	switch {
	case p.acceptKw("all"):
		p.acceptKw("privileges")
		return Privilege{Name: "ALL"}, nil
	case p.isKw("truncate") || p.isKw("references") || p.isKw("trigger") || p.isKw("maintain"):
		return Privilege{}, p.unsupported("privilege " + p.peek().text)
	}
	t := p.peek()
	var name string
	for _, w := range []string{"select", "insert", "update", "delete"} {
		if p.acceptKw(w) {
			name = w
		}
	}
	if name == "" {
		return Privilege{}, p.syntaxErr("expected privilege, found %s", t.describe())
	}
	priv := Privilege{Name: strings.ToUpper(name)}
	if p.isOp("(") {
		cols, err := p.nameList()
		if err != nil {
			return priv, err
		}
		priv.Columns = cols
	}
	return priv, nil
}

func (p *parser) referencesClause(column string) (ForeignKeyDef, error) {
	if err := p.expectKw("references"); err != nil {
		return ForeignKeyDef{}, err
	}
	t, err := p.qualifiedName()
	if err != nil {
		return ForeignKeyDef{}, err
	}
	fk := ForeignKeyDef{Column: column, RefTable: t}
	if p.isOp("(") {
		cols, err := p.nameList()
		if err != nil {
			return fk, err
		}
		if len(cols) != 1 {
			return fk, p.unsupported("composite foreign keys")
		}
		fk.RefColumn = cols[0]
	}
	// ON DELETE/UPDATE actions: RESTRICT/NO ACTION only, loud otherwise.
	for p.acceptKw("on") {
		p.acceptKw("delete")
		p.acceptKw("update")
		if p.acceptKw("cascade") || p.acceptKws("set", "null") || p.acceptKws("set", "default") {
			return fk, p.unsupported("ON DELETE/UPDATE CASCADE or SET NULL (RESTRICT only)")
		}
		p.acceptKw("restrict")
		p.acceptKws("no", "action")
	}
	return fk, nil
}
