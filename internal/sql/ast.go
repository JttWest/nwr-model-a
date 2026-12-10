package sql

import "github.com/JttWest/nwr-model-a/internal/types"

// Expr is a SQL expression. The set is closed; the engine's evaluator
// switches over it exhaustively and panics on anything else (a parser bug,
// not user input).
type Expr interface{ exprNode() }

// Literal is a constant. Untyped string literals ('1') keep TypeUnknown
// semantics until context resolves them, as in PostgreSQL: '1' + 1 is 2,
// but a text column compared to 1 is a type error.
type Literal struct {
	Val     types.Value
	Untyped bool
}

// Param is $N (1-based).
type Param struct{ N int }

// ColumnRef is [qualifier.]name. Qualifier is a table name or alias.
type ColumnRef struct {
	Qualifier string
	Name      string
}

// Special is a paren-less SQL value: current_user, session_user, user,
// current_catalog, current_schema.
type Special struct{ Name string }

// Unary is NOT x, -x, +x.
type Unary struct {
	Op string // "not", "-", "+"
	X  Expr
}

// Binary covers arithmetic (+ - * / %), concatenation (||), comparison
// (= <> < <= > >=), and logic (and, or).
type Binary struct {
	Op   string
	L, R Expr
}

type IsNull struct {
	X   Expr
	Not bool
}

// IsBool is x IS [NOT] TRUE/FALSE — never NULL, unlike =.
type IsBool struct {
	X   Expr
	Val bool
	Not bool
}

type In struct {
	X    Expr
	List []Expr
	Sub  *Select // IN (SELECT ...), uncorrelated
	Not  bool
}

// Subquery is a scalar (SELECT ...) or EXISTS (SELECT ...), uncorrelated:
// outer column references are an error, never a silent capture.
type Subquery struct {
	Select *Select
	Exists bool
}

type Between struct {
	X, Lo, Hi Expr
	Not       bool
}

type Like struct {
	X, Pattern Expr
	Not        bool
	ILike      bool
}

type Cast struct {
	X    Expr
	Type types.Type
	Len  int // varchar(n) length, 0 = unbounded
}

// FuncCall is name(args), name(*), or count(DISTINCT x). Name is folded.
type FuncCall struct {
	Name     string
	Args     []Expr
	Star     bool
	Distinct bool
}

// Case is CASE [operand] WHEN ... THEN ... [ELSE ...] END.
type Case struct {
	Operand Expr // nil for searched CASE
	Whens   []When
	Else    Expr // nil means ELSE NULL
}

type When struct{ Cond, Result Expr }

// Default is the DEFAULT keyword in an INSERT VALUES row.
type Default struct{}

func (*Literal) exprNode()   {}
func (*Param) exprNode()     {}
func (*ColumnRef) exprNode() {}
func (*Special) exprNode()   {}
func (*Unary) exprNode()     {}
func (*Binary) exprNode()    {}
func (*IsNull) exprNode()    {}
func (*IsBool) exprNode()    {}
func (*In) exprNode()        {}
func (*Between) exprNode()   {}
func (*Like) exprNode()      {}
func (*Cast) exprNode()      {}
func (*FuncCall) exprNode()  {}
func (*Case) exprNode()      {}
func (*Default) exprNode()   {}
func (*Subquery) exprNode()  {}

// Statement is one parsed SQL statement.
type Statement interface{ stmtNode() }

// Target is one SELECT list item.
type Target struct {
	Expr  Expr // nil when Star
	Alias string
	Star  bool
	// StarQualifier is set for t.*.
	StarQualifier string
}

// TableRef is a table in FROM with an optional alias.
type TableRef struct {
	Name  string
	Alias string // defaults to Name at resolution
}

// Join is one [INNER|LEFT] JOIN t ON expr, or CROSS JOIN (On nil). Comma
// joins parse as cross joins. RIGHT/FULL are 0A000 in v1, stated plainly.
type Join struct {
	Table TableRef
	On    Expr
	Left  bool // LEFT [OUTER] JOIN: unmatched left rows null-extended
}

type OrderItem struct {
	Expr       Expr
	Desc       bool
	NullsFirst *bool // nil = PostgreSQL default (ASC: last, DESC: first)
}

type Select struct {
	Distinct bool
	Targets  []Target
	From     *TableRef // nil: SELECT without FROM
	Joins    []Join
	Where    Expr
	GroupBy  []Expr
	Having   Expr
	OrderBy  []OrderItem
	Limit    Expr // nil, or expression; LimitAll for LIMIT ALL
	LimitAll bool
	Offset   Expr
	Union    *Select
	UnionAll bool
	CTEs     []CTE
}

type CTE struct {
	Name   string
	Select *Select
}

type Insert struct {
	Table         string
	Columns       []string // nil = all columns in order
	Rows          [][]Expr // VALUES; nil when Select set
	Select        *Select
	Returning     []Target
	DefaultValues bool
	OnConflict    *OnConflict
}

type OnConflict struct {
	Target    string // column name, may be empty
	DoNothing bool
	Set       []Assignment
}

type Assignment struct {
	Column string
	Expr   Expr
}

type Update struct {
	Table     string
	Alias     string
	Set       []Assignment
	Where     Expr
	Returning []Target
}

type Delete struct {
	Table     string
	Alias     string
	Where     Expr
	Returning []Target
}

type ColumnDef struct {
	Name       string
	Type       types.Type
	VarcharLen int // 0 = unbounded
	NotNull    bool
	PrimaryKey bool
	Unique     bool
	Default    Expr // nil = no default
	Serial     bool
	Check      Expr
	Checks     []Expr
	RefTable   string
	RefColumn  string
}

type CreateTable struct {
	Name        string
	IfNotExists bool
	Columns     []ColumnDef
	PrimaryKey  []string   // table-level, may be composite
	Uniques     [][]string // table-level UNIQUE constraints
	Checks      []Expr
	ForeignKeys []ForeignKeyDef
}

type ForeignKeyDef struct {
	Column, RefTable, RefColumn string
}

type DropTable struct {
	Names    []string
	IfExists bool
}

type CreateIndex struct {
	Name        string // may be empty: engine names it
	Table       string
	Column      string
	Unique      bool
	IfNotExists bool
}

type CreateSequence struct {
	Name        string
	IfNotExists bool
	Start       int64
	Increment   int64
}

type DropSequence struct {
	Names    []string
	IfExists bool
}

type DropIndex struct {
	Names    []string
	IfExists bool
}

// AlterTable is one action; multi-action ALTER is 0A000 in v1 so each
// action is one catalog version with one failure mode.
type AlterTable struct {
	Table string
	// Exactly one action is set.
	AddColumn    *ColumnDef
	AddIfNotEx   bool
	DropColumn   string
	DropIfExists bool
	RLS          string // "", "enable", "disable", "force", "no force"
}

type CreatePolicy struct {
	Name      string
	Table     string
	Command   string   // ALL, SELECT, INSERT, UPDATE, DELETE
	Roles     []string // nil = PUBLIC
	Using     Expr
	WithCheck Expr
}

type DropPolicy struct {
	Name     string
	Table    string
	IfExists bool
}

// Privilege is one GRANT/REVOKE item: SELECT, or SELECT (a, b), or ALL.
type Privilege struct {
	Name    string // SELECT, INSERT, UPDATE, DELETE, ALL
	Columns []string
}

type Grant struct {
	Revoke     bool
	Privileges []Privilege // nil for role membership
	Table      string
	Roles      []string // membership: roles being granted
	To         []string // grantees; "public" is PUBLIC
}

type CreateRole struct {
	Name     string
	Login    bool
	Super    bool
	Password *string // nil = no password clause
}

type AlterRole struct {
	Name     string
	Password *string
	PassNull bool
	Login    *bool
	Super    *bool
}

type DropRole struct {
	Names    []string
	IfExists bool
}

type Begin struct {
	Isolation string // "", "read committed", "repeatable read", "serializable"
	ReadOnly  *bool
}

type Commit struct{}
type Savepoint struct{ Name string }
type RollbackTo struct{ Name string }
type Release struct{ Name string }
type Rollback struct{}

// Copy is COPY t [(cols)] TO STDOUT | FROM STDIN, text format.
type Copy struct {
	Table     string
	Columns   []string
	To        bool // true = TO STDOUT, false = FROM STDIN
	Delimiter byte // 0 = tab
	NullText  string
	NullSet   bool
	Binary    bool
}

type Explain struct{ Inner Statement }

type Show struct{ Name string } // "all" for SHOW ALL

// Set is SET [SESSION|LOCAL] name = value, SET TRANSACTION ..., or
// SET SESSION CHARACTERISTICS (Name carries the normalized GUC).
type Set struct {
	Name        string
	Value       string
	Local       bool
	Transaction bool // SET TRANSACTION: only valid at txn start
}

type Reset struct{ Name string } // "all" for RESET ALL

// Simple is a no-argument utility command: VACUUM [t], ANALYZE [t],
// CHECKPOINT, DISCARD ALL/PLANS/..., DEALLOCATE handled separately.
type Simple struct {
	Kind  string // vacuum, analyze, checkpoint, discard, unlisten
	Table string // optional target / discard mode
}

type Prepare struct {
	Name       string
	ParamTypes []types.Type // declared, may be nil
	Inner      Statement
}

type Execute struct {
	Name string
	Args []Expr
}

type Deallocate struct {
	Name string // "" with All
	All  bool
}

func (*Select) stmtNode()         {}
func (*Insert) stmtNode()         {}
func (*Update) stmtNode()         {}
func (*Delete) stmtNode()         {}
func (*CreateTable) stmtNode()    {}
func (*DropTable) stmtNode()      {}
func (*CreateIndex) stmtNode()    {}
func (*DropIndex) stmtNode()      {}
func (*CreateSequence) stmtNode() {}
func (*DropSequence) stmtNode()   {}
func (*AlterTable) stmtNode()     {}
func (*CreatePolicy) stmtNode()   {}
func (*DropPolicy) stmtNode()     {}
func (*Grant) stmtNode()          {}
func (*CreateRole) stmtNode()     {}
func (*AlterRole) stmtNode()      {}
func (*DropRole) stmtNode()       {}
func (*Begin) stmtNode()          {}
func (*Commit) stmtNode()         {}
func (*Savepoint) stmtNode()      {}
func (*RollbackTo) stmtNode()     {}
func (*Release) stmtNode()        {}
func (*Rollback) stmtNode()       {}
func (*Copy) stmtNode()           {}
func (*Explain) stmtNode()        {}
func (*Show) stmtNode()           {}
func (*Set) stmtNode()            {}
func (*Reset) stmtNode()          {}
func (*Simple) stmtNode()         {}
func (*Prepare) stmtNode()        {}
func (*Execute) stmtNode()        {}
func (*Deallocate) stmtNode()     {}
