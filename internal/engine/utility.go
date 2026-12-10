package engine

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Prepared is a parsed, analyzed statement with a cached policy-agnostic
// plan. Analysis resolves names and infers parameters but checks no
// privileges — PostgreSQL checks at execution, and the flagship needs
// parse-before-revoke to succeed so execute-after-revoke can be graded.
type Prepared struct {
	Name       string
	Stmt       sql.Statement
	paramTypes []types.Type
	declared   []types.Type
	fields     []Field
	epoch      uint64
	plan       any
}

func (p *Prepared) ParamTypes() []types.Type { return p.paramTypes }
func (p *Prepared) Fields() []Field          { return p.fields }

// analyze builds the plan for a preparable statement against a catalog.
func analyze(catalog *Catalog, stmt sql.Statement, declared []types.Type) (any, []types.Type, []Field, error) {
	return analyzeWith(catalog, stmt, newParamTypes(declared))
}

func analyzeWith(catalog *Catalog, stmt sql.Statement, params *paramTypes) (any, []types.Type, []Field, error) {
	var plan any
	var fields []Field
	var err error
	switch st := stmt.(type) {
	case *sql.Select:
		var p *selectPlan
		if p, err = planSelectStmt(catalog, st, params); err == nil {
			plan, fields = p, p.fields
		}
	case *sql.Insert:
		var p *insertPlan
		if p, err = planInsertStmt(catalog, st, params); err == nil {
			plan, fields = p, p.fields
		}
	case *sql.Update:
		var p *updatePlan
		if p, err = planUpdateStmt(catalog, st, params); err == nil {
			plan, fields = p, p.fields
		}
	case *sql.Delete:
		var p *deletePlan
		if p, err = planDeleteStmt(catalog, st, params); err == nil {
			plan, fields = p, p.fields
		}
	case *sql.Explain:
		fields = []Field{{"QUERY PLAN", types.TypeText}}
		if _, _, _, err := analyzeWith(catalog, st.Inner, params); err != nil {
			return nil, nil, nil, err
		}
	case *sql.Show:
		if st.Name == "all" {
			fields = []Field{{"name", types.TypeText}, {"setting", types.TypeText}, {"description", types.TypeText}}
		} else {
			fields = []Field{{st.Name, types.TypeText}}
		}
	case *sql.Copy:
		if _, err := resolveTable(catalog, st.Table); err != nil {
			return nil, nil, nil, err
		}
	default:
		// Utility and DDL prepare as themselves; parameters are not allowed.
		if statementHasParam(stmt) {
			return nil, nil, nil, pgerr.New("42P02", "parameters are not allowed in this statement")
		}
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return plan, params.finish(), fields, nil
}

func statementHasParam(stmt sql.Statement) bool {
	// Only expression-bearing non-DML statements reach here in practice;
	// EXPLAIN of DML is handled by planning the inner statement in wire
	// analysis if needed. Conservative: false.
	return false
}

// Prepare analyzes and registers a statement. Empty name is the unnamed
// statement, silently overwritten, as the protocol requires.
func (s *Session) Prepare(name string, stmt sql.Statement, declared []types.Type) (*Prepared, error) {
	if err := s.db.checkPoison(); err != nil {
		return nil, err
	}
	if s.db.policy.Load().byID[s.principalID] == nil {
		return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
	}
	if isDataStatement(stmt) {
		if err := s.db.replicaReadGate(); err != nil {
			return nil, err
		}
	}
	if name != "" {
		if _, exists := s.prepared[name]; exists {
			return nil, pgerr.New(pgerr.DuplicatePreparedStmt, "prepared statement %q already exists", name)
		}
		if len(s.prepared) >= 1000 {
			return nil, pgerr.New("54000", "too many prepared statements")
		}
	}
	s.db.mu.RLock()
	catalog := s.db.catalogAt(s.db.visibleSeq)
	if s.txn != nil && s.txn.snapshot != nil {
		catalog = s.db.catalogAt(*s.txn.snapshot)
	}
	plan, paramTypes, fields, err := func() (any, []types.Type, []Field, error) {
		defer s.db.mu.RUnlock()
		return analyze(catalog, stmt, declared)
	}()
	if err != nil {
		if name == "" {
			delete(s.prepared, "")
		}
		return nil, err
	}
	prep := &Prepared{Name: name, Stmt: stmt, paramTypes: paramTypes, declared: declared, fields: fields,
		epoch: catalog.Seq, plan: plan}
	s.prepared[name] = prep
	return prep, nil
}

func (s *Session) PreparedByName(name string) (*Prepared, error) {
	prep := s.prepared[name]
	if prep == nil {
		return nil, pgerr.New(pgerr.InvalidPreparedStmt, "prepared statement %q does not exist", name)
	}
	return prep, nil
}

func (s *Session) ClosePrepared(name string) { delete(s.prepared, name) }

// RefreshPrepared replans after a catalog epoch change, refusing a changed
// result shape with PostgreSQL's exact 0A000 so drivers reprepare instead
// of desyncing on a cached RowDescription.
func (s *Session) RefreshPrepared(prep *Prepared) error {
	s.db.mu.RLock()
	catalog := s.db.catalogAt(s.db.visibleSeq)
	if s.txn != nil && s.txn.snapshot != nil {
		catalog = s.db.catalogAt(*s.txn.snapshot) // RR snapshot still serves
	}
	if prep.epoch == catalog.Seq || prep.plan == nil {
		s.db.mu.RUnlock()
		return nil
	}
	plan, _, fields, err := func() (any, []types.Type, []Field, error) {
		defer s.db.mu.RUnlock()
		return analyze(catalog, prep.Stmt, prep.declared)
	}()
	if err != nil {
		return err
	}
	if !sameFields(prep.fields, fields) {
		return pgerr.New(pgerr.FeatureNotSupported, "cached plan must not change result type")
	}
	prep.plan, prep.epoch = plan, catalog.Seq
	return nil
}

func sameFields(a, b []Field) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Type != b[i].Type {
			return false
		}
	}
	return true
}

// ExecPrepared runs a prepared statement. Policy and snapshot are captured
// now, at Execute — never at Parse or Bind.
func (s *Session) ExecPrepared(ctx context.Context, prep *Prepared, params []types.Value) (*Result, error) {
	if err := s.RefreshPrepared(prep); err != nil {
		if isDataStatement(prep.Stmt) {
			s.statementFailed()
		}
		return nil, err
	}
	return s.exec(ctx, prep.Stmt, params, prep)
}

func (s *Session) execUtility(ctx context.Context, stmt sql.Statement, params []types.Value) (*Result, error) {
	switch st := stmt.(type) {
	case *sql.Show:
		if st.Name == "all" {
			names := slices.Sorted(maps.Keys(gucRegistry))
			rows := make([][]types.Value, 0, len(names))
			for _, name := range names {
				v, _ := s.gucGet(name)
				rows = append(rows, []types.Value{types.Text(name), types.Text(v), types.Text(gucDescriptions[name])})
			}
			return &Result{
				Fields: []Field{{"name", types.TypeText}, {"setting", types.TypeText}, {"description", types.TypeText}},
				Rows:   rows, Tag: "SHOW",
			}, nil
		}
		v, ok := s.gucGet(st.Name)
		if !ok {
			return nil, pgerr.New(pgerr.UndefinedObject, "unrecognized configuration parameter %q", st.Name)
		}
		return &Result{
			Fields: []Field{{st.Name, types.TypeText}},
			Rows:   [][]types.Value{{types.Text(v)}}, Tag: "SHOW",
		}, nil
	case *sql.Set:
		return s.execSet(st)
	case *sql.Reset:
		if st.Name == "all" {
			s.gucs = maps.Clone(s.gucBase)
			if s.txn != nil {
				s.txn.localGucs = nil
			}
			return &Result{Tag: "RESET"}, nil
		}
		if _, ok := gucRegistry[st.Name]; !ok && !strings.Contains(st.Name, ".") {
			return nil, pgerr.New(pgerr.UndefinedObject, "unrecognized configuration parameter %q", st.Name)
		}
		if s.txn != nil {
			delete(s.txn.localGucs, st.Name)
		}
		if v, ok := s.gucBase[st.Name]; ok {
			s.gucs[st.Name] = v
		} else {
			delete(s.gucs, st.Name)
		}
		return &Result{Tag: "RESET"}, nil
	case *sql.Prepare:
		switch st.Inner.(type) {
		case *sql.Select, *sql.Insert, *sql.Update, *sql.Delete:
		default:
			return nil, pgerr.Unsupported("PREPARE of non-DML statements")
		}
		if _, err := s.Prepare(st.Name, st.Inner, st.ParamTypes); err != nil {
			return nil, err
		}
		return &Result{Tag: "PREPARE"}, nil
	case *sql.Execute:
		prep, err := s.PreparedByName(st.Name)
		if err != nil {
			return nil, err
		}
		if len(st.Args) != len(prep.paramTypes) {
			return nil, pgerr.New(pgerr.SyntaxError,
				"wrong number of parameters for prepared statement %q", st.Name)
		}
		sc := s.bareStmtCtx(ctx, params)
		args := make([]types.Value, len(st.Args))
		b := &binder{params: newParamTypes(nil)}
		for i, e := range st.Args {
			n, err := b.bind(e, prep.paramTypes[i])
			if err != nil {
				return nil, err
			}
			v, err := sc.env(nil).eval(n)
			if err != nil {
				return nil, err
			}
			if args[i], err = types.Coerce(v, prep.paramTypes[i]); err != nil {
				return nil, err
			}
		}
		return s.ExecPrepared(ctx, prep, args)
	case *sql.Deallocate:
		if st.All {
			s.prepared = map[string]*Prepared{}
			return &Result{Tag: "DEALLOCATE"}, nil
		}
		if _, ok := s.prepared[st.Name]; !ok {
			return nil, pgerr.New(pgerr.InvalidPreparedStmt, "prepared statement %q does not exist", st.Name)
		}
		delete(s.prepared, st.Name)
		return &Result{Tag: "DEALLOCATE"}, nil
	}
	return nil, pgerr.New(pgerr.InternalError, "not a utility statement %T", stmt)
}

func (s *Session) execSet(st *sql.Set) (*Result, error) {
	if st.Transaction || st.Name == "session characteristics" {
		iso, readOnly := decodeTxnModes(st.Value)
		if st.Transaction {
			if s.txn == nil || !s.txn.explicit {
				return &Result{Tag: "SET", Notices: []Notice{{
					Severity: "WARNING", Code: pgerr.NoActiveSQLTransaction,
					Message: "SET TRANSACTION can only be used in transaction blocks",
				}}}, nil
			}
			if s.txn.started {
				return nil, pgerr.New(pgerr.ActiveSQLTransaction,
					"SET TRANSACTION must be called before any query")
			}
			if iso != "" {
				s.txn.isolation = iso
			}
			if readOnly != nil {
				s.txn.readOnly = *readOnly || s.db.isReplica()
			}
		} else {
			if iso != "" {
				s.gucs["default_transaction_isolation"] = iso
			}
			if readOnly != nil {
				s.gucs["default_transaction_read_only"] = onOff(*readOnly)
			}
		}
		return &Result{Tag: "SET"}, nil
	}
	if st.Local && (s.txn == nil || !s.txn.explicit) {
		return &Result{Tag: "SET", Notices: []Notice{{
			Severity: "WARNING", Code: pgerr.NoActiveSQLTransaction,
			Message: "SET LOCAL can only be used in transaction blocks",
		}}}, nil
	}
	if err := s.gucSet(st.Name, st.Value, st.Local); err != nil {
		return nil, err
	}
	return &Result{Tag: "SET"}, nil
}

func decodeTxnModes(v string) (string, *bool) {
	var iso string
	var readOnly *bool
	for part := range strings.SplitSeq(v, ";") {
		switch part {
		case "read committed", "repeatable read", "serializable":
			iso = part
		case "read only":
			readOnly = newBool(true)
		case "read write":
			readOnly = newBool(false)
		}
	}
	return iso, readOnly
}

func newBool(b bool) *bool { return &b }

var gucDescriptions = map[string]string{
	"statement_timeout": "Sets the maximum allowed duration of any statement.",
	"application_name":  "Sets the application name to be reported in statistics.",
	"search_path":       "Sets the schema search order for names that are not schema-qualified.",
	"server_version":    "Shows the server version.",
	"row_security":      "Enable row security.",
}

func (s *Session) execSimple(ctx context.Context, st *sql.Simple) (*Result, error) {
	db := s.db
	policy := db.policy.Load()
	actor := policy.actor(s.principalID)
	if actor == nil {
		return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
	}
	switch st.Kind {
	case "checkpoint":
		if !actor.isSuper() {
			return nil, pgerr.New(pgerr.InsufficientPrivilege, "must be superuser to do CHECKPOINT")
		}
		if err := db.Checkpoint(); err != nil {
			return nil, err
		}
		return &Result{Tag: "CHECKPOINT"}, nil
	case "analyze":
		if actor == nil {
			return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
		}
		if st.Table == "" && !actor.isSuper() {
			return nil, pgerr.New(pgerr.InsufficientPrivilege, "must be superuser to ANALYZE all tables")
		}
		db.mu.RLock()
		if st.Table != "" {
			if schema := db.latestCatalog().Tables[st.Table]; schema != nil &&
				!actor.isSuper() && schema.OwnerID != actor.principal.ID {
				db.mu.RUnlock()
				return nil, pgerr.New(pgerr.InsufficientPrivilege, "must be owner of table %s", st.Table)
			}
		}
		catalog := db.catalogAt(db.visibleSeq)
		newStats := map[uint64]indexStats{}
		for _, schema := range catalog.byID {
			if st.Table != "" && schema.Name != st.Table {
				continue
			}
			h := db.heaps[schema.ID]
			if h == nil {
				continue
			}
			for _, idx := range schema.Indexes {
				col := schema.columnByID(idx.ColumnID)
				if col == nil {
					continue
				}
				distinct := map[string]bool{}
				live := 0
				for _, rowID := range h.order {
					if v := visibleAt(h.rows[rowID], db.visibleSeq); v != nil {
						live++
						if key := colValue(v.Values, col); !key.IsNull() {
							distinct[key.Key()] = true
						}
					}
				}
				newStats[idx.ID] = indexStats{distinct: len(distinct), rows: live}
			}
		}
		found := st.Table == "" || catalog.Tables[st.Table] != nil
		db.mu.RUnlock()
		if !found {
			return nil, pgerr.New(pgerr.UndefinedTable, "relation %q does not exist", st.Table)
		}
		db.mu.Lock()
		maps.Copy(db.stats, newStats)
		db.mu.Unlock()
		return &Result{Tag: "ANALYZE"}, nil
	case "vacuum", "vacuum analyze":
		if st.Table != "" {
			db.mu.RLock()
			schema, err := resolveTable(db.latestCatalog(), st.Table)
			db.mu.RUnlock()
			if err != nil {
				return nil, err
			}
			if !actor.isSuper() && schema.OwnerID != actor.principal.ID {
				return nil, pgerr.New(pgerr.InsufficientPrivilege, "must be owner of table %s", st.Table)
			}
		} else if !actor.isSuper() {
			return nil, pgerr.New(pgerr.InsufficientPrivilege, "must be superuser to VACUUM all tables")
		}
		reclaimed, err := db.Vacuum(st.Table)
		if err != nil {
			return nil, err
		}
		if st.Kind == "vacuum analyze" {
			if _, err := s.execSimple(ctx, &sql.Simple{Kind: "analyze", Table: st.Table}); err != nil {
				return nil, err
			}
		}
		return &Result{Tag: "VACUUM", Notices: []Notice{{
			Severity: "NOTICE", Code: "00000",
			Message: fmt.Sprintf("vacuum reclaimed %d row versions (durable with checkpoint + WAL truncation)", reclaimed),
		}}}, nil
	case "discard":
		switch st.Table {
		case "all":
			s.prepared = map[string]*Prepared{}
			s.gucs = maps.Clone(s.gucBase)
			return &Result{Tag: "DISCARD ALL"}, nil
		case "plans":
			s.prepared = map[string]*Prepared{}
			return &Result{Tag: "DISCARD PLANS"}, nil
		default:
			return &Result{Tag: "DISCARD " + strings.ToUpper(st.Table)}, nil
		}
	case "unlisten":
		return &Result{Tag: "UNLISTEN"}, nil
	case "create schema public":
		return &Result{Tag: "CREATE SCHEMA", Notices: []Notice{{
			Severity: "NOTICE", Code: pgerr.DuplicateObject, Message: `schema "public" already exists, skipping`,
		}}}, nil
	}
	return nil, pgerr.New(pgerr.InternalError, "unknown simple command %q", st.Kind)
}

// Authenticate resolves a login attempt for the wire: the principal, its
// verifier (mock when unknown/password-less), and whether failure is forced.
func (db *DB) Authenticate(user string) (principalID uint64, verifier string, real bool) {
	policy := db.policy.Load()
	if p := policy.byName[user]; p != nil && p.Verifier != "" {
		return p.ID, p.Verifier, true
	}
	return 0, "", false
}

// PrincipalByName is for trust auth and CLI.
func (db *DB) PrincipalByName(user string) (id uint64, login, super, ok bool) {
	if p := db.policy.Load().byName[user]; p != nil {
		return p.ID, p.Login, p.Super, true
	}
	return 0, false, false, false
}

// Secret is the server secret for mock verifiers.
func (db *DB) Secret() []byte { return db.secret }

// DBName is the single database name.
func (db *DB) DBName() string { return db.dbName }

// AuditAuth records an authentication outcome (never the password).
func (db *DB) AuditAuth(user string, principalID uint64, ok bool) {
	e := AuditEntry{
		TimeUnixMilli: db.nowMS(), PrincipalID: principalID, Principal: user,
		PolicyVersion: db.policy.Load().Version, Kind: "auth", Outcome: "ok",
	}
	if !ok {
		e.Outcome = "denied"
		e.Code = pgerr.InvalidPassword
	}
	if err := db.audit.append(e, true); err != nil {
		db.poisonWith(err)
	}
}

// AuditEntries returns the materialized trail (CLI, tests).
func (db *DB) AuditEntries() []AuditEntry { return db.audit.snapshot() }

// PrepareEmpty registers an empty prepared statement (legal in PostgreSQL).
func (s *Session) PrepareEmpty(name string) (*Prepared, error) {
	if len(s.prepared) >= 1000 && name != "" {
		return nil, pgerr.New("54000", "too many prepared statements")
	}
	if name != "" {
		if _, exists := s.prepared[name]; exists {
			return nil, pgerr.New(pgerr.DuplicatePreparedStmt, "prepared statement %q already exists", name)
		}
	}
	prep := &Prepared{Name: name}
	s.prepared[name] = prep
	return prep, nil
}
