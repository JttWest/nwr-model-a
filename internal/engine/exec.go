package engine

import (
	"context"
	"maps"
	"slices"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// stmtCtx is one statement's consistent world: one data snapshot, one
// policy snapshot, one actor. Everything a statement reads goes through it,
// so a join cannot mix policy versions and audit cannot lie about which
// version was enforced.
type stmtCtx struct {
	ctx      context.Context
	db       *DB
	session  *Session
	actor    *actor
	policy   *PolicySet
	snapshot uint64
	catalog  *Catalog
	params   []types.Value
	// policyCache memoizes bound RLS filters per table+command.
	policyCache map[string]*rlsFilter
	rowsScanned int
	subCache    map[*bound][][]types.Value
	cteCache    map[*selectPlan][][]types.Value
	outerRow    []rowData
}

func (sc *stmtCtx) env(rows []rowData) *evalEnv {
	return &evalEnv{
		ctx: sc.ctx, db: sc.db, session: sc.session, actor: sc.actor,
		policy: sc.policy, rows: rows, params: sc.params, seq: sc.snapshot, catalog: sc.catalog, sc: sc, outer: sc.outerRow,
	}
}

// checkCtx is the cooperative cancellation point, called in scan loops.
func (sc *stmtCtx) checkCtx() error {
	sc.rowsScanned++
	if sc.rowsScanned%1024 != 0 {
		return nil
	}
	select {
	case <-sc.ctx.Done():
		if sc.ctx.Err() == context.DeadlineExceeded {
			return pgerr.New(pgerr.QueryCanceled, "canceling statement due to statement timeout")
		}
		return pgerr.New(pgerr.QueryCanceled, "canceling statement due to user request")
	default:
		return nil
	}
}

func errReplicaStale(msg string) error {
	return pgerr.New(pgerr.ObjectNotInPrereqState, "%s", msg)
}

// statementKind names a statement for audit and dispatch.
func statementKind(stmt sql.Statement) string {
	switch stmt.(type) {
	case *sql.Select:
		return "select"
	case *sql.Insert:
		return "insert"
	case *sql.Update:
		return "update"
	case *sql.Delete:
		return "delete"
	case *sql.Copy:
		return "copy"
	case *sql.CreateTable, *sql.DropTable, *sql.CreateIndex, *sql.DropIndex:
		return "ddl"
	case *sql.AlterTable:
		return "ddl"
	case *sql.CreatePolicy, *sql.DropPolicy, *sql.Grant, *sql.CreateRole, *sql.AlterRole, *sql.DropRole:
		return "policy"
	}
	return "utility"
}

func isDataStatement(stmt sql.Statement) bool {
	switch stmt.(type) {
	case *sql.Select, *sql.Insert, *sql.Update, *sql.Delete, *sql.Copy, *sql.Explain:
		return true
	}
	return false
}

// isAutocommitClass: DDL and policy statements. They are rejected in
// explicit transactions and self-commit as segments of implicit batches,
// because split-plane atomicity inside a user transaction is exactly the
// fake this design refuses. ALTER TABLE ... ROW LEVEL SECURITY is policy
// plane; other ALTERs are data plane; both are autocommit-class.
func isAutocommitClass(stmt sql.Statement) bool {
	switch stmt.(type) {
	case *sql.CreateTable, *sql.DropTable, *sql.CreateIndex, *sql.DropIndex,
		*sql.AlterTable, *sql.CreateSequence, *sql.DropSequence, *sql.CreatePolicy, *sql.DropPolicy, *sql.Grant,
		*sql.CreateRole, *sql.AlterRole, *sql.DropRole:
		return true
	case *sql.Simple:
		return true // VACUUM/ANALYZE/CHECKPOINT/DISCARD
	}
	return false
}

func (s *Session) ensureTxn(explicit bool) *txnState {
	if s.txn == nil {
		s.txn = &txnState{
			explicit:    explicit,
			isolation:   s.gucs["default_transaction_isolation"],
			readOnly:    s.gucs["default_transaction_read_only"] == "on" || s.db.isReplica(),
			writes:      map[uint64]map[uint64]*pendingRow{},
			readTables:  map[uint64]bool{},
			gucSnapshot: maps.Clone(s.gucs),
		}
	}
	return s.txn
}

// endTxn discards transaction state; rollback also restores session GUCs
// changed inside it (PostgreSQL rolls SET back too).
func (s *Session) endTxn(rollback bool) {
	if s.txn != nil && s.txn.snapshot != nil {
		s.db.snapsMu.Lock()
		if s.db.activeSnaps[*s.txn.snapshot]--; s.db.activeSnaps[*s.txn.snapshot] <= 0 {
			delete(s.db.activeSnaps, *s.txn.snapshot)
		}
		s.db.snapsMu.Unlock()
	}
	if s.txn != nil && rollback && s.txn.gucSnapshot != nil {
		s.gucs = s.txn.gucSnapshot
	}
	if s.txn != nil {
		s.txnGen++
	}
	s.txn = nil
}

// EndCycle is the Sync / end-of-simple-query boundary: an implicit
// transaction commits here, not per statement, so a pipelined batch with an
// error in the second statement rolls back the first.
func (s *Session) EndCycle(ctx context.Context) error {
	if s.txn != nil && !s.txn.explicit {
		return s.commitTxn(ctx)
	}
	return nil
}

// RollbackImplicit discards an implicit transaction after an error.
func (s *Session) statementFailed() {
	if s.txn == nil {
		return
	}
	if s.txn.explicit {
		s.txn.aborted = true
	} else {
		s.endTxn(true)
	}
}

type auditInfo struct {
	kind   string
	tables []uint64
	rows   int64
	write  bool
	skip   bool
}

// Exec runs one statement with optional bound parameters.
func (s *Session) Exec(ctx context.Context, stmt sql.Statement, params []types.Value) (*Result, error) {
	return s.exec(ctx, stmt, params, nil)
}

func (s *Session) exec(ctx context.Context, stmt sql.Statement, params []types.Value, prep *Prepared) (*Result, error) {
	if err := s.db.checkPoison(); err != nil {
		return nil, pgerr.New("58000", "%s", err)
	}
	// Aborted explicit transaction: only COMMIT/ROLLBACK get through.
	if s.txn != nil && s.txn.explicit && s.txn.aborted {
		switch stmt.(type) {
		case *sql.Commit, *sql.Rollback, *sql.RollbackTo:
		default:
			return nil, pgerr.New(pgerr.FailedSQLTransaction,
				"current transaction is aborted, commands ignored until end of transaction block")
		}
	}
	switch stmt.(type) {
	case *sql.Commit, *sql.Rollback:
		return s.execTxnControl(ctx, stmt)
	}
	// Dropped principal: every next statement fails closed.
	if s.db.policy.Load().byID[s.principalID] == nil {
		return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
	}
	res, err := s.execInner(ctx, stmt, params, prep)
	if err != nil {
		// Every error, every statement kind: implicit batches roll back
		// whole, explicit transactions go to E. (A utility error after an
		// INSERT in one simple string must not leave the INSERT to commit
		// on the next statement.)
		if _, isBegin := stmt.(*sql.Begin); !isBegin {
			s.statementFailed()
		}
	}
	return res, err
}

func (s *Session) execInner(ctx context.Context, stmt sql.Statement, params []types.Value, prep *Prepared) (*Result, error) {
	switch st := stmt.(type) {
	case *sql.Savepoint:
		return s.execSavepoint(st.Name)
	case *sql.RollbackTo:
		return s.execRollbackTo(st.Name)
	case *sql.Release:
		return s.execRelease(st.Name)
	case *sql.Begin:
		return s.execBegin(st)
	case *sql.Show, *sql.Set, *sql.Reset, *sql.Prepare, *sql.Execute, *sql.Deallocate:
		return s.execUtility(ctx, stmt, params)
	case *sql.Simple:
		if st.Kind == "checkpoint" || st.Kind == "analyze" || st.Kind == "unlisten" {
			return s.execSimple(ctx, st)
		}
		return s.execAutocommit(ctx, stmt)
	}
	if isAutocommitClass(stmt) {
		return s.execAutocommit(ctx, stmt)
	}
	if isDataStatement(stmt) {
		if c, isCopy := stmt.(*sql.Copy); isCopy && !c.To {
			return nil, pgerr.New(pgerr.InternalError, "COPY FROM must go through BeginCopyIn")
		}
		return s.execData(ctx, stmt, params, prep)
	}
	return s.execUtility(ctx, stmt, params)
}

func (s *Session) execBegin(st *sql.Begin) (*Result, error) {
	if s.txn != nil && s.txn.explicit {
		return &Result{Tag: "BEGIN", Notices: []Notice{{
			Severity: "WARNING", Code: pgerr.ActiveSQLTransaction,
			Message: "there is already a transaction in progress",
		}}}, nil
	}
	if s.txn != nil {
		// INSERT; BEGIN in one batch: the implicit segment commits first
		// (documented segment semantics).
		if err := s.commitTxn(context.Background()); err != nil {
			return nil, err
		}
	}
	txn := s.ensureTxn(true)
	if st.Isolation != "" {
		txn.isolation = st.Isolation
	}
	if st.ReadOnly != nil {
		txn.readOnly = *st.ReadOnly || s.db.isReplica()
	}
	return &Result{Tag: "BEGIN"}, nil
}

func (s *Session) execTxnControl(ctx context.Context, stmt sql.Statement) (*Result, error) {
	_, isCommit := stmt.(*sql.Commit)
	if s.txn == nil {
		tag := "ROLLBACK"
		if isCommit {
			tag = "COMMIT"
		}
		return &Result{Tag: tag, Notices: []Notice{{
			Severity: "WARNING", Code: pgerr.NoActiveSQLTransaction,
			Message: "no transaction in progress",
		}}}, nil
	}
	if !s.txn.explicit {
		// COMMIT/ROLLBACK of an implicit batch segment.
		if isCommit {
			if err := s.commitTxn(ctx); err != nil {
				return nil, err
			}
			return &Result{Tag: "COMMIT"}, nil
		}
		s.endTxn(true)
		return &Result{Tag: "ROLLBACK"}, nil
	}
	if s.txn.aborted {
		s.endTxn(true)
		return &Result{Tag: "ROLLBACK"}, nil // COMMIT of aborted is ROLLBACK
	}
	if isCommit {
		if err := s.commitTxn(ctx); err != nil {
			// Serialization/WW/policy abort can land on COMMIT itself:
			// ErrorResponse, transaction gone, no CommandComplete.
			s.endTxn(true)
			return nil, err
		}
		return &Result{Tag: "COMMIT"}, nil
	}
	s.endTxn(true)
	return &Result{Tag: "ROLLBACK"}, nil
}

// execAutocommit runs DDL/policy as its own segment.
func (s *Session) execAutocommit(ctx context.Context, stmt sql.Statement) (*Result, error) {
	if s.txn != nil && s.txn.explicit {
		return nil, pgerr.New(pgerr.ActiveSQLTransaction,
			"%s cannot run inside a transaction block (DDL and policy changes are autocommit-only in privdb)",
			statementTag(stmt))
	}
	if s.txn != nil {
		if err := s.commitTxn(ctx); err != nil {
			return nil, err
		}
	}
	if s.db.isReplica() {
		if simple, ok := stmt.(*sql.Simple); !ok || simple.Kind != "discard" {
			return nil, pgerr.New(pgerr.ReadOnlySQLTransaction, "cannot execute %s in a read-only transaction", statementTag(stmt))
		}
	}
	if simple, ok := stmt.(*sql.Simple); ok {
		return s.execSimple(ctx, simple)
	}
	if isPolicyStatement(stmt) {
		return s.db.execPolicyStatement(ctx, s, stmt)
	}
	return s.db.execDDL(ctx, s, stmt)
}

func isPolicyStatement(stmt sql.Statement) bool {
	switch st := stmt.(type) {
	case *sql.CreatePolicy, *sql.DropPolicy, *sql.Grant, *sql.CreateRole, *sql.AlterRole, *sql.DropRole:
		return true
	case *sql.AlterTable:
		return st.RLS != ""
	}
	return false
}

func statementTag(stmt sql.Statement) string {
	switch stmt.(type) {
	case *sql.CreateTable:
		return "CREATE TABLE"
	case *sql.DropTable:
		return "DROP TABLE"
	case *sql.CreateIndex:
		return "CREATE INDEX"
	case *sql.DropIndex:
		return "DROP INDEX"
	case *sql.AlterTable:
		return "ALTER TABLE"
	case *sql.CreatePolicy:
		return "CREATE POLICY"
	case *sql.DropPolicy:
		return "DROP POLICY"
	case *sql.Grant:
		return "GRANT/REVOKE"
	case *sql.CreateRole:
		return "CREATE ROLE"
	case *sql.AlterRole:
		return "ALTER ROLE"
	case *sql.DropRole:
		return "DROP ROLE"
	case *sql.CreateSequence:
		return "CREATE SEQUENCE"
	case *sql.DropSequence:
		return "DROP SEQUENCE"
	case *sql.Simple:
		return "VACUUM/DISCARD"
	case *sql.Insert:
		return "INSERT"
	case *sql.Update:
		return "UPDATE"
	case *sql.Delete:
		return "DELETE"
	case *sql.Select:
		return "SELECT"
	}
	return "statement"
}

// execData runs SELECT/INSERT/UPDATE/DELETE/EXPLAIN under one snapshot pair.
func (s *Session) execData(ctx context.Context, stmt sql.Statement, params []types.Value, prep *Prepared) (*Result, error) {
	// Admin functions and table-less SELECTs are not data reads: the lease
	// gate must never block the catchup that would clear it.
	if sel, ok := stmt.(*sql.Select); ok && !selectHasDataRead(sel) {
		if selectHasAdminFunc(sel) {
			s.ensureTxn(false)
			sc := s.bareStmtCtx(ctx, params)
			if sc.actor == nil {
				return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
			}
			return runSelectNoFrom(sc, sel)
		}
	} else if err := s.db.replicaReadGate(); err != nil {
		return nil, err
	}
	txn := s.ensureTxn(false)
	txn.started = true
	if txn.readOnly {
		switch stmt.(type) {
		case *sql.Insert, *sql.Update, *sql.Delete:
			return nil, pgerr.New(pgerr.ReadOnlySQLTransaction,
				"cannot execute %s in a read-only transaction", statementTag(stmt))
		}
	}
	// Admin functions were handled above, outside the state read lock.

	s.db.mu.RLock()
	policy := s.db.policy.Load()
	actor := policy.actor(s.principalID)
	if actor == nil {
		s.db.mu.RUnlock()
		return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
	}
	var snapshot uint64
	if txn.isolation == "read committed" {
		snapshot = s.db.visibleSeq
	} else {
		if txn.snapshot == nil {
			v := s.db.visibleSeq
			txn.snapshot = &v
			s.db.snapsMu.Lock()
			s.db.activeSnaps[v]++
			s.db.snapsMu.Unlock()
		}
		snapshot = *txn.snapshot
	}
	sc := &stmtCtx{
		ctx: ctx, db: s.db, session: s, actor: actor, policy: policy,
		snapshot: snapshot, catalog: s.db.catalogAt(snapshot), params: params,
		policyCache: map[string]*rlsFilter{},
	}
	res, info, err := func() (*Result, *auditInfo, error) {
		defer s.db.mu.RUnlock()
		return runData(sc, stmt, prep)
	}()
	if info == nil {
		info = &auditInfo{kind: statementKind(stmt)}
	}
	if err != nil {
		s.auditDirect(sc, info, err)
		return nil, err
	}
	res.PolicyVersion = policy.Version
	if info.skip {
		return res, nil
	}
	entry := s.auditEntry(sc, info, nil)
	if info.write {
		txn.audit = append(txn.audit, entry)
		if len(res.Rows) > 0 {
			// RETURNING disclosed rows to the client: that read audits
			// directly, so savepoint/txn rollback cannot erase the trail.
			read := entry
			read.Kind = "returning"
			read.Rows = int64(len(res.Rows))
			if err := s.db.audit.append(read, true); err != nil {
				return nil, s.db.poisonWith(err)
			}
		}
		return res, nil
	}
	// Reads are audited before bytes are sent; audit failure discards rows.
	if err := s.db.audit.append(entry, true); err != nil {
		return nil, s.db.poisonWith(err)
	}
	return res, nil
}

func (s *Session) bareStmtCtx(ctx context.Context, params []types.Value) *stmtCtx {
	policy := s.db.policy.Load()
	s.db.mu.RLock()
	defer s.db.mu.RUnlock()
	return &stmtCtx{
		ctx: ctx, db: s.db, session: s, actor: policy.actor(s.principalID),
		policy: policy, snapshot: s.db.visibleSeq, catalog: s.db.catalogAt(s.db.visibleSeq),
		params: params, policyCache: map[string]*rlsFilter{},
	}
}

func selectHasAdminFunc(sel *sql.Select) bool {
	found := false
	exprs := []sql.Expr{sel.Where, sel.Having, sel.Limit, sel.Offset}
	for _, t := range sel.Targets {
		exprs = append(exprs, t.Expr)
	}
	exprs = append(exprs, sel.GroupBy...)
	for _, o := range sel.OrderBy {
		exprs = append(exprs, o.Expr)
	}
	for _, e := range exprs {
		walkExpr(e, func(x sql.Expr) {
			if fc, ok := x.(*sql.FuncCall); ok &&
				(fc.Name == "pg_promote" || fc.Name == "privdb_replica_catchup") {
				found = true
			}
		})
	}
	return found
}

func (s *Session) auditEntry(sc *stmtCtx, info *auditInfo, err error) AuditEntry {
	e := AuditEntry{
		TimeUnixMilli: s.db.nowMS(), PrincipalID: s.principalID, Principal: s.username,
		PolicyVersion: sc.policy.Version, Kind: info.kind, Tables: info.tables,
		Rows: info.rows, Outcome: "ok", Bypass: sc.actor.isSuper() && len(info.tables) > 0,
	}
	if err != nil {
		e.Rows = 0
		e.Code = pgerr.CodeOf(err)
		e.Outcome = "error"
		if e.Code == pgerr.InsufficientPrivilege {
			e.Outcome = "denied"
		}
	}
	return e
}

// auditDirect records a denial/error immediately (never buffered in a
// transaction that may roll back). Best-effort only in the sense that the
// original error is what the client sees; a broken audit log poisons.
func (s *Session) auditDirect(sc *stmtCtx, info *auditInfo, err error) {
	if info.skip || sc.actor == nil {
		return
	}
	if aerr := s.db.audit.append(s.auditEntry(sc, info, err), true); aerr != nil {
		s.db.poisonWith(aerr)
	}
}

// beginWrite pins policy version and catalog epoch at a transaction's first
// write, refusing writes from a snapshot DDL has overtaken.
func (sc *stmtCtx) beginWrite() error {
	if sc.db.isReplica() {
		return pgerr.New(pgerr.ReadOnlySQLTransaction, "cannot execute writes on a replica")
	}
	txn := sc.session.txn
	if txn.hasWrites || txn.firstWritePolicy != 0 {
		return nil
	}
	if sc.db.catalogAt(sc.db.visibleSeq).Seq != sc.catalog.Seq {
		return pgerr.New(pgerr.SerializationFailure,
			"could not serialize access due to concurrent schema change")
	}
	txn.firstWritePolicy = sc.policy.Version
	txn.writeEpoch = sc.catalog.Seq
	return nil
}

// AbortOnError applies statement-failure txn rules for errors detected
// before the engine (parse errors in an explicit transaction abort it).
func (s *Session) AbortOnError() { s.statementFailed() }

// RollbackAll discards any open transaction (connection loss).
func (s *Session) RollbackAll() { s.endTxn(true) }

// Savepoints snapshot the transaction write set (pending rows are replaced,
// never mutated, so map copies suffice). ROLLBACK TO is the one statement
// that un-aborts a failed transaction — the entire point for Django/JDBC
// nested atomic blocks.
func (s *Session) execSavepoint(name string) (*Result, error) {
	if s.txn == nil || !s.txn.explicit {
		return nil, pgerr.New(pgerr.NoActiveSQLTransaction, "SAVEPOINT can only be used in transaction blocks")
	}
	txn := s.txn
	writes := make(map[uint64]map[uint64]*pendingRow, len(txn.writes))
	for tableID, rows := range txn.writes {
		writes[tableID] = maps.Clone(rows)
	}
	// Duplicate name shadows the earlier savepoint.
	for i, sp := range txn.savepoints {
		if sp.name == name {
			txn.savepoints = append(txn.savepoints[:i], txn.savepoints[i+1:]...)
			break
		}
	}
	s.nextSPID++
	txn.savepoints = append(txn.savepoints, savepoint{
		name: name, writes: writes, writeOrder: slices.Clone(txn.writeOrder),
		auditLen: len(txn.audit), hasWrites: txn.hasWrites,
		firstWritePolicy: txn.firstWritePolicy, writeEpoch: txn.writeEpoch,
		id: s.nextSPID, gucs: maps.Clone(s.gucs), localGucs: maps.Clone(txn.localGucs),
		readTables: maps.Clone(txn.readTables),
	})
	return &Result{Tag: "SAVEPOINT"}, nil
}

func (s *Session) execRollbackTo(name string) (*Result, error) {
	if s.txn == nil || !s.txn.explicit {
		return nil, pgerr.New(pgerr.NoActiveSQLTransaction, "ROLLBACK TO SAVEPOINT can only be used in transaction blocks")
	}
	txn := s.txn
	for i := len(txn.savepoints) - 1; i >= 0; i-- {
		if txn.savepoints[i].name == name {
			sp := txn.savepoints[i]
			writes := make(map[uint64]map[uint64]*pendingRow, len(sp.writes))
			for tableID, rows := range sp.writes {
				writes[tableID] = maps.Clone(rows)
			}
			txn.writes = writes
			txn.writeOrder = slices.Clone(sp.writeOrder)
			txn.audit = txn.audit[:sp.auditLen]
			txn.hasWrites = sp.hasWrites
			txn.firstWritePolicy = sp.firstWritePolicy
			txn.writeEpoch = sp.writeEpoch
			if s.deadSP == nil {
				s.deadSP = map[uint64]bool{}
			}
			for _, dead := range txn.savepoints[i+1:] {
				s.deadSP[dead.id] = true
			}
			// Portals created inside the rolled-back subtransaction but
			// before any inner savepoint carry this savepoint's id; they
			// die too, so the target id is dead for pre-rollback portals
			// and a fresh id is issued for the surviving savepoint.
			s.deadSP[sp.id] = true
			s.nextSPID++
			txn.savepoints[i].id = s.nextSPID
			txn.savepoints = txn.savepoints[:i+1]
			txn.aborted = false
			s.gucs = maps.Clone(sp.gucs)
			txn.localGucs = maps.Clone(sp.localGucs)
			// readTables is monotonic: the client saw those reads.
			s.spGen++
			return &Result{Tag: "ROLLBACK"}, nil
		}
	}
	return nil, pgerr.New("3B001", "savepoint %q does not exist", name)
}

func (s *Session) execRelease(name string) (*Result, error) {
	if s.txn == nil || !s.txn.explicit {
		return nil, pgerr.New(pgerr.NoActiveSQLTransaction, "RELEASE SAVEPOINT can only be used in transaction blocks")
	}
	txn := s.txn
	for i := len(txn.savepoints) - 1; i >= 0; i-- {
		if txn.savepoints[i].name == name {
			txn.savepoints = txn.savepoints[:i]
			return &Result{Tag: "RELEASE"}, nil
		}
	}
	return nil, pgerr.New("3B001", "savepoint %q does not exist", name)
}

// CurrentSavepointID is the innermost savepoint identity (0 = none), for
// portal lifetime: portals older than an aborted subtransaction survive.
func (s *Session) CurrentSavepointID() uint64 {
	if s.txn == nil || len(s.txn.savepoints) == 0 {
		return 0
	}
	return s.txn.savepoints[len(s.txn.savepoints)-1].id
}

// SavepointAlive reports whether a portal's savepoint still exists.
func (s *Session) SavepointAlive(id uint64) bool {
	return id == 0 || !s.deadSP[id]
}

// selectHasDataRead reports whether a SELECT touches real tables anywhere:
// FROM, UNION branches, CTEs, or subqueries in any clause. Table-less
// classification must learn about all of them or the replica lease, audit,
// and state lock all leak at once.
func selectHasDataRead(sel *sql.Select) bool {
	if sel == nil {
		return false
	}
	if sel.From != nil || len(sel.CTEs) > 0 {
		return true
	}
	if selectHasDataRead(sel.Union) {
		return true
	}
	found := false
	exprs := []sql.Expr{sel.Where, sel.Having, sel.Limit, sel.Offset}
	for _, t := range sel.Targets {
		exprs = append(exprs, t.Expr)
	}
	exprs = append(exprs, sel.GroupBy...)
	for _, o := range sel.OrderBy {
		exprs = append(exprs, o.Expr)
	}
	for _, e := range exprs {
		walkExpr(e, func(x sql.Expr) {
			switch x.(type) {
			case *sql.Subquery:
				found = true
			case *sql.In:
				if x.(*sql.In).Sub != nil {
					found = true
				}
			}
		})
	}
	return found
}

// SavepointStack is the current savepoint identity stack, for portals.
func (s *Session) SavepointStack() []uint64 {
	if s.txn == nil {
		return nil
	}
	out := make([]uint64, len(s.txn.savepoints))
	for i, sp := range s.txn.savepoints {
		out[i] = sp.id
	}
	return out
}
