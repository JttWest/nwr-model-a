package sql

import (
	"fmt"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/types"
)

// PrintExpr renders an expression back to SQL that parses to the same
// expression. It exists for one purpose: storing policy and DEFAULT
// expressions on disk as readable text instead of a bespoke AST codec.
// Everything is fully parenthesized — precedence bugs in a deparser are a
// classic way to silently change a security policy on restart.
func PrintExpr(e Expr) string {
	switch e := e.(type) {
	case *Literal:
		return printLiteral(e)
	case *Param:
		return fmt.Sprintf("$%d", e.N)
	case *ColumnRef:
		if e.Qualifier != "" {
			return quoteIdent(e.Qualifier) + "." + quoteIdent(e.Name)
		}
		return quoteIdent(e.Name)
	case *Special:
		return e.Name
	case *Unary:
		if e.Op == "not" {
			return "(NOT " + PrintExpr(e.X) + ")"
		}
		return "(" + e.Op + PrintExpr(e.X) + ")"
	case *Binary:
		op := e.Op
		if op == "and" || op == "or" {
			op = strings.ToUpper(op)
		}
		return "(" + PrintExpr(e.L) + " " + op + " " + PrintExpr(e.R) + ")"
	case *IsNull:
		if e.Not {
			return "(" + PrintExpr(e.X) + " IS NOT NULL)"
		}
		return "(" + PrintExpr(e.X) + " IS NULL)"
	case *IsBool:
		v := "FALSE"
		if e.Val {
			v = "TRUE"
		}
		not := ""
		if e.Not {
			not = "NOT "
		}
		return "(" + PrintExpr(e.X) + " IS " + not + v + ")"
	case *In:
		if e.Sub != nil {
			return "(SELECT ...)"
		}
		parts := make([]string, len(e.List))
		for i, x := range e.List {
			parts[i] = PrintExpr(x)
		}
		not := ""
		if e.Not {
			not = "NOT "
		}
		return "(" + PrintExpr(e.X) + " " + not + "IN (" + strings.Join(parts, ", ") + "))"
	case *Between:
		not := ""
		if e.Not {
			not = "NOT "
		}
		return "(" + PrintExpr(e.X) + " " + not + "BETWEEN " + PrintExpr(e.Lo) + " AND " + PrintExpr(e.Hi) + ")"
	case *Like:
		op := "LIKE"
		if e.ILike {
			op = "ILIKE"
		}
		not := ""
		if e.Not {
			not = "NOT "
		}
		return "(" + PrintExpr(e.X) + " " + not + op + " " + PrintExpr(e.Pattern) + ")"
	case *Cast:
		return "CAST(" + PrintExpr(e.X) + " AS " + e.Type.String() + ")"
	case *FuncCall:
		if e.Star {
			return quoteIdent(e.Name) + "(*)"
		}
		parts := make([]string, len(e.Args))
		for i, a := range e.Args {
			parts[i] = PrintExpr(a)
		}
		distinct := ""
		if e.Distinct {
			distinct = "DISTINCT "
		}
		return quoteIdent(e.Name) + "(" + distinct + strings.Join(parts, ", ") + ")"
	case *Case:
		var b strings.Builder
		b.WriteString("(CASE")
		if e.Operand != nil {
			b.WriteString(" " + PrintExpr(e.Operand))
		}
		for _, w := range e.Whens {
			b.WriteString(" WHEN " + PrintExpr(w.Cond) + " THEN " + PrintExpr(w.Result))
		}
		if e.Else != nil {
			b.WriteString(" ELSE " + PrintExpr(e.Else))
		}
		b.WriteString(" END)")
		return b.String()
	case *Default:
		return "DEFAULT"
	case *Subquery:
		return "(SELECT ...)" // never stored: policies/defaults reject subqueries
	}
	panic(fmt.Sprintf("sql: PrintExpr on unknown node %T", e))
}

func printLiteral(e *Literal) string {
	switch e.Val.Kind {
	case types.KindNull:
		return "NULL"
	case types.KindBool:
		if e.Val.B {
			return "TRUE"
		}
		return "FALSE"
	case types.KindInt:
		return e.Val.Text()
	case types.KindFloat:
		s := e.Val.Text()
		// "1" would reparse as bigint; keep it a double.
		if !strings.ContainsAny(s, ".eE") {
			s += ".0"
		}
		return s
	case types.KindText:
		s := "'" + strings.ReplaceAll(e.Val.S, "'", "''") + "'"
		if e.Untyped {
			return s
		}
		return "CAST(" + s + " AS text)"
	}
	panic("sql: bad literal")
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
