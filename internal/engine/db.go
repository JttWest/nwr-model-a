package engine

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/JttWest/nwr-model-a/internal/auth"
	"github.com/JttWest/nwr-model-a/internal/storage"
)

// Version is privdb's own version. VersionString must start with a
// PostgreSQL version drivers can parse (15.0: new enough for every feature
// claimed, old enough that drivers do not assume MERGE or protocol 3.2),
// with the honest parenthetical after it.
const Version = "0.1.0"

const VersionString = "PostgreSQL 15.0 compatible (privdb " + Version + ", privacy-native, from scratch)"

// File names in a data directory. One directory, six files, no surprises.
const (
	fileManifest   = "manifest.json"
	fileWAL        = "data.wal"
	filePolicy     = "policy.log"
	fileAudit      = "audit.log"
	fileCheckpoint = "checkpoint.dat"
	fileReplica    = "replica.json"
	fileSecret     = "server.secret"
	fileVisible    = "visible.seq"
)

type manifest struct {
	Format      int    `json:"format"`
	ClusterID   string `json:"cluster_id"`
	Incarnation string `json:"incarnation"`
	DBName      string `json:"db_name"`
	CreatedMS   int64  `json:"created_ms"`
}

// Options tune a DB. Zero values are the production defaults.
type Options struct {
	// NoWALSync disables fsync on commit. It exists so benchmarks can show
	// the fsync cost honestly; serve exposes it as a loud flag, never a
	// default, and REPORT numbers always say which mode they are.
	NoWALSync bool
	// AuditSync: "always" (default; reads group-fsynced before bytes are
	// sent) or "interval" (background sync; a power loss can lose up to
	// AuditInterval of read audit — never data or policy audit, which are
	// embedded in WAL/policy records).
	AuditSync     string
	AuditInterval time.Duration
	// MaxRows caps statement materialization (54000 beyond it).
	MaxRows int
	// ReplicaLease bounds how stale a replica's policy may be before reads
	// fail closed. This lease is the replica revocation bound.
	ReplicaLease time.Duration
	// Now is the clock (tests inject a fake for lease expiry).
	Now    func() time.Time
	Logger *slog.Logger
}

func (o *Options) withDefaults() {
	if o.AuditSync == "" {
		o.AuditSync = "always"
	}
	if o.AuditInterval == 0 {
		o.AuditInterval = 100 * time.Millisecond
	}
	if o.MaxRows == 0 {
		o.MaxRows = 1_000_000
	}
	if o.ReplicaLease == 0 {
		o.ReplicaLease = 5 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
}

type syncWaiter struct {
	seq uint64
	ch  chan error
}

type touchRecord struct {
	seq    uint64
	tables map[uint64]bool
	ddl    bool
}

// DB is one database in one directory.
type DB struct {
	dir         string
	dbName      string
	clusterID   string
	incarnation string
	secret      []byte
	opts        Options
	log         *slog.Logger
	lock        *storage.DirLock

	// State under mu: readers hold RLock for one statement, commit apply
	// holds Lock briefly (WAL fsync happens outside, under commitMu).
	mu           sync.RWMutex
	seq          uint64 // latest applied (may be pending fsync)
	visibleSeq   uint64 // latest durable: snapshots never pass this
	catalogs     []*Catalog
	heaps        map[uint64]*heapTable
	counters     Counters
	walHead      string
	touched      []touchRecord
	touchedFloor uint64 // serializable snapshots older than this abort
	snapsMu      sync.Mutex
	seqMu        sync.Mutex
	seqHigh      map[uint64]int64
	seqCache     map[uint64]*seqCacheEntry
	activeSnaps  map[uint64]int        // RR snapshots, for VACUUM horizon
	stats        map[uint64]indexStats // index ID -> ANALYZE output

	commitMu     sync.Mutex
	commitWG     sync.WaitGroup
	checkpointMu sync.Mutex
	syncMu       sync.Mutex
	syncWaiters  []syncWaiter
	syncing      bool
	wal          *storage.Log

	policyMu sync.Mutex
	// policyGate closes the commit-vs-revocation TOCTOU: commits and DDL
	// hold the read side across validate->WAL append, policy changes hold
	// the write side across append->publish. A revocation that has been
	// acknowledged can therefore never be overtaken by a write validated
	// under the old version. Lock order: policyGate -> commitMu -> mu;
	// policy statements take policyMu, plan under mu, release mu, then gate.
	policyGate sync.RWMutex
	policy     atomic.Pointer[PolicySet]
	// policyHeads is version -> record hash, for verifying WAL records'
	// policy binding (a divergent fork at the same version must not pass).
	policyHeads map[uint64]string
	policyLog   *storage.Log

	audit *auditLog

	replicaMu sync.Mutex
	replica   *replicaState

	poisonMu sync.Mutex
	poison   error

	nextBackendPID atomic.Int32
	// Row IDs are allocated lock-free at INSERT time; gaps from aborted
	// transactions are fine, reuse would not be. Commit records carry the
	// high-water mark so recovery never reissues one.
	nextRowID atomic.Uint64
	closed    atomic.Bool
}

type indexStats struct {
	distinct int
	rows     int
}

func (db *DB) now() time.Time { return db.opts.Now() }
func (db *DB) nowMS() int64   { return db.now().UnixMilli() }

func (db *DB) currentSeq() uint64 {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.seq
}

// Policy returns the current policy snapshot.
func (db *DB) Policy() *PolicySet { return db.policy.Load() }

func (db *DB) isReplica() bool {
	db.replicaMu.Lock()
	defer db.replicaMu.Unlock()
	return db.replica != nil
}

// poisonWith marks the DB unusable until restart. A WAL/policy write may be
// durable despite the error; continuing in memory would diverge from disk
// and reuse sequence numbers. Recovery is the only way back.
func (db *DB) poisonWith(err error) error {
	db.poisonMu.Lock()
	defer db.poisonMu.Unlock()
	if db.poison == nil {
		db.poison = fmt.Errorf("engine: database poisoned by a durable-write failure, restart to recover: %w", err)
		db.log.Error("database poisoned", "error", err)
	}
	return db.poison
}

func (db *DB) checkPoison() error {
	db.poisonMu.Lock()
	defer db.poisonMu.Unlock()
	return db.poison
}

func newID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func readManifest(dir string) (*manifest, error) {
	data, err := os.ReadFile(filepath.Join(dir, fileManifest))
	if err != nil {
		return nil, fmt.Errorf("engine: %s is not a privdb data directory (run privdb init): %w", dir, err)
	}
	var m manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("engine: corrupt manifest in %s: %w", dir, err)
	}
	if m.Format != 1 {
		return nil, fmt.Errorf("engine: data directory format %d, this build reads format 1", m.Format)
	}
	if m.ClusterID == "" || m.DBName == "" {
		return nil, fmt.Errorf("engine: manifest in %s is incomplete", dir)
	}
	return &m, nil
}

// Init creates a data directory with one superuser. The directory is built
// beside the target and renamed into place, manifest last inside it, so a
// crash during init leaves either nothing or a complete database — never a
// half-initialized directory that later code has to guess about.
func Init(dir, admin, password, dbName string) error {
	if admin == "" || dbName == "" {
		return fmt.Errorf("engine: admin and database name are required")
	}
	verifier, err := auth.NewVerifier(password)
	if err != nil {
		return err
	}
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("engine: %s exists and is not a directory", dir)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) > 0 {
			return fmt.Errorf("engine: %s already exists and is not empty", dir)
		}
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".privdb-init-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	if err := storage.WriteFileAtomic(filepath.Join(tmp, fileSecret), secret); err != nil {
		return err
	}
	// Policy version 1: the bootstrap superuser. Its audit entry is embedded
	// like every other policy change.
	state := &policyState{
		Version: 1, NextPrincipalID: 2,
		Principals: []Principal{{
			ID: 1, Name: admin, Login: true, Super: true, Verifier: verifier.String(),
		}},
	}
	rec := policyRecord{
		V: 1, Prev: genesisHash, TimeMS: time.Now().UnixMilli(), State: state,
		Audit: AuditEntry{
			Source: "policy/1", TimeUnixMilli: time.Now().UnixMilli(),
			PrincipalID: 1, Principal: admin, PolicyVersion: 1,
			Kind: "init", Outcome: "ok",
		},
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	policyLog, err := storage.OpenLog(filepath.Join(tmp, filePolicy), 0)
	if err != nil {
		return err
	}
	if err := policyLog.Append(1, payload); err != nil {
		policyLog.Close()
		return err
	}
	if err := policyLog.Close(); err != nil {
		return err
	}
	wal, err := storage.OpenLog(filepath.Join(tmp, fileWAL), 0)
	if err != nil {
		return err
	}
	if err := wal.Close(); err != nil {
		return err
	}
	// Materialize the init audit entry now so first open is not a "crash".
	auditFile, err := storage.OpenLog(filepath.Join(tmp, fileAudit), 0)
	if err != nil {
		return err
	}
	auditPayload, err := json.Marshal(auditRecord{V: 1, Seq: 1, Prev: genesisHash, Entry: rec.Audit})
	if err != nil {
		return err
	}
	if err := auditFile.Append(1, auditPayload); err != nil {
		auditFile.Close()
		return err
	}
	if err := auditFile.Close(); err != nil {
		return err
	}
	if err := storage.WriteFileAtomic(filepath.Join(tmp, fileSequences), []byte("{}")); err != nil {
		return err
	}
	m := manifest{
		Format: 1, ClusterID: newID(), Incarnation: newID(),
		DBName: dbName, CreatedMS: time.Now().UnixMilli(),
	}
	manifestBytes, _ := json.MarshalIndent(m, "", "  ")
	if err := storage.WriteFileAtomic(filepath.Join(tmp, fileManifest), manifestBytes); err != nil {
		return err
	}
	if err := storage.SyncDir(tmp); err != nil {
		return err
	}
	os.Remove(dir) // empty dir case
	if err := os.Rename(tmp, dir); err != nil {
		return fmt.Errorf("engine: install data directory: %w", err)
	}
	return storage.SyncDir(filepath.Dir(dir))
}

// catalogAt returns the catalog version a snapshot resolves against.
// Caller holds mu.
func (db *DB) catalogAt(snapshot uint64) *Catalog {
	// Catalogs are few (one per DDL); linear from the tail is fine and the
	// common case is the last one.
	for i := len(db.catalogs) - 1; i >= 0; i-- {
		if db.catalogs[i].Seq <= snapshot {
			return db.catalogs[i]
		}
	}
	return db.catalogs[0]
}

func (db *DB) latestCatalog() *Catalog { return db.catalogs[len(db.catalogs)-1] }

func (db *DB) heap(tableID uint64) *heapTable {
	h := db.heaps[tableID]
	if h == nil {
		h = newHeapTable()
		db.heaps[tableID] = h
	}
	return h
}

// Close syncs and releases the directory. Active sessions must be done.
func (db *DB) Close() error {
	if db.closed.Swap(true) {
		return nil
	}
	db.stopReplicaPoller()
	db.syncWALNow()
	var first error
	for _, closeFn := range []func() error{
		func() error { return db.audit.close() },
		func() error { return db.wal.Close() },
		func() error { return db.policyLog.Close() },
		func() error { return db.lock.Unlock() },
	} {
		if err := closeFn(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Status is the operator-facing summary (privdb status, bench headers).
type Status struct {
	ClusterID string
	DBName    string
	DataSeq   uint64
	PolicyVer uint64
	Tables    int
	Replica   bool
	WALBytes  int64
}

func (db *DB) Status() Status {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return Status{
		ClusterID: db.clusterID, DBName: db.dbName, DataSeq: db.visibleSeq,
		PolicyVer: db.policy.Load().Version, Tables: len(db.catalogAt(db.visibleSeq).byID),
		Replica: db.isReplica(), WALBytes: db.wal.Size(),
	}
}
