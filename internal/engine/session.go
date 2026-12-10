package engine

import (
	"maps"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/types"
)

// Field is one result column.
type Field struct {
	Name string
	Type types.Type
}

type Notice struct {
	Severity string // NOTICE, WARNING
	Code     string
	Message  string
}

// Result is one statement's outcome, materialized. The state lock is never
// held across network writes; MaxRows bounds what materialization can cost.
type Result struct {
	Fields  []Field // nil = no row description (NoData)
	Rows    [][]types.Value
	Tag     string
	Notices []Notice
	// PolicyVersion is the version this statement was enforced under.
	// Portals record it and refuse to resume under a different one.
	PolicyVersion uint64
	CopyOut       *CopyFormat // set for COPY TO STDOUT
}

type CopyFormat struct {
	Delimiter byte
	NullText  string
	Columns   int
	Binary    bool
	Types     []types.Type
}

type pendingRow struct {
	values   []types.Value
	deleted  bool
	baseSeq  uint64 // committed version this write is based on; 0 = insert
	inserted bool
}

type writeKey struct {
	tableID, rowID uint64
}

type txnState struct {
	explicit  bool
	aborted   bool
	isolation string
	readOnly  bool
	snapshot  *uint64 // RR/serializable, set at first statement
	started   bool    // a statement has run (SET TRANSACTION window closed)

	writes     map[uint64]map[uint64]*pendingRow
	writeOrder []writeKey
	readTables map[uint64]bool

	// Pinned at first write. COMMIT aborts if either moved: a long write
	// transaction cannot land writes a revocation or DDL has overtaken.
	firstWritePolicy uint64
	writeEpoch       uint64
	hasWrites        bool

	audit       []AuditEntry // buffered write entries, embedded at commit
	gucSnapshot map[string]string
	localGucs   map[string]string
	savepoints  []savepoint
}

type savepoint struct {
	name             string
	writes           map[uint64]map[uint64]*pendingRow
	writeOrder       []writeKey
	auditLen         int
	hasWrites        bool
	firstWritePolicy uint64
	writeEpoch       uint64
	id               uint64
	gucs             map[string]string
	localGucs        map[string]string
	readTables       map[uint64]bool
}

func (t *txnState) stage(tableID, rowID uint64, row *pendingRow) {
	if t.writes[tableID] == nil {
		t.writes[tableID] = map[uint64]*pendingRow{}
	}
	if _, ok := t.writes[tableID][rowID]; !ok {
		t.writeOrder = append(t.writeOrder, writeKey{tableID, rowID})
	}
	t.writes[tableID][rowID] = row
	t.hasWrites = true
}

func (t *txnState) dirty(tableID uint64) bool { return len(t.writes[tableID]) > 0 }

// Session is one connection's engine state. Not safe for concurrent use;
// the wire serves a connection from one goroutine.
type Session struct {
	db          *DB
	principalID uint64
	username    string
	backendPID  int32
	gucs        map[string]string
	gucBase     map[string]string
	txn         *txnState
	prepared    map[string]*Prepared
	txnGen      uint64
	spGen       uint64
	nextSPID    uint64
	deadSP      map[uint64]bool
	currvals    map[uint64]int64
}

// NewSession binds a session to an authenticated principal ID. Only the ID
// is kept: existence, roles, and superuser flag are re-resolved from the
// current policy snapshot on every statement.
func (db *DB) NewSession(principalID uint64, startup map[string]string) *Session {
	s := &Session{
		db: db, principalID: principalID,
		backendPID: db.nextBackendPID.Add(1),
		gucs:       map[string]string{}, prepared: map[string]*Prepared{},
	}
	if p := db.policy.Load().byID[principalID]; p != nil {
		s.username = p.Name
	}
	for name, def := range gucRegistry {
		if def.def != "" {
			s.gucs[name] = def.def
		}
	}
	// Startup parameters that are real GUCs; the wire has already rejected
	// what it must (bad encoding, replication).
	for k, v := range startup {
		k = strings.ToLower(k)
		if _, ok := gucRegistry[k]; ok || strings.Contains(k, ".") {
			s.gucSet(k, v, false) // invalid startup values keep defaults
		}
	}
	s.gucBase = maps.Clone(s.gucs)
	return s
}

func (s *Session) BackendPID() int32 { return s.backendPID }
func (s *Session) Username() string  { return s.username }

// TxnStatus is the ReadyForQuery byte: I, T, or E.
func (s *Session) TxnStatus() byte {
	if s.txn == nil || !s.txn.explicit {
		return 'I'
	}
	if s.txn.aborted {
		return 'E'
	}
	return 'T'
}

func (s *Session) InExplicitTxn() bool { return s.txn != nil && s.txn.explicit }

// TxnGeneration increments at every transaction end; portals record it at
// Bind and die when it moves.
func (s *Session) TxnGeneration() uint64 { return s.txnGen }

// SavepointGeneration increments on ROLLBACK TO; portals die with it.
func (s *Session) SavepointGeneration() uint64 { return s.spGen }

// TxnAborted reports the E state for portal resume checks.
func (s *Session) TxnAborted() bool { return s.txn != nil && s.txn.aborted }
