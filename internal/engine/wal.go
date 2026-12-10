package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/JttWest/nwr-model-a/internal/btree"
	"github.com/JttWest/nwr-model-a/internal/storage"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// rowChange is one row's new version in a commit record.
type rowChange struct {
	TableID uint64        `json:"t"`
	RowID   uint64        `json:"r"`
	Values  []types.Value `json:"values,omitempty"`
	Deleted bool          `json:"deleted,omitempty"`
}

// walRecord is one committed transaction (or one DDL statement): the atomic
// unit of the data plane. Prev hash-chains it; PolicyVersion/PolicyHead
// bind it to the policy it validated under, so data can never be applied or
// served ahead of policy, and a truncated policy tail is detected by any
// later commit. Audit entries ride inside: durable with the data or not
// at all.
type walRecord struct {
	V             int          `json:"v"`
	Seq           uint64       `json:"seq"`
	Prev          string       `json:"prev"`
	PolicyVersion uint64       `json:"policy_version"`
	PolicyHead    string       `json:"policy_head"`
	TimeMS        int64        `json:"time_ms"`
	Catalog       *catalogJSON `json:"catalog,omitempty"`
	Changes       []rowChange  `json:"changes,omitempty"`
	Counters      Counters     `json:"counters"`
	Audit         []AuditEntry `json:"audit,omitempty"`
	Note          string       `json:"note,omitempty"` // restore/promote markers
}

type policyRecord struct {
	V      int          `json:"v"`
	Prev   string       `json:"prev"`
	TimeMS int64        `json:"time_ms"`
	State  *policyState `json:"state"`
	Audit  AuditEntry   `json:"audit"`
}

// applyRecord folds one WAL record into in-memory state. Caller holds mu
// (Lock) or is in single-threaded recovery. prebuilt carries index trees
// built outside the lock for CREATE INDEX; recovery passes nil and builds
// here.
func (db *DB) applyRecord(rec *walRecord, head string, prebuilt map[uint64]*btree.Tree) {
	if rec.Catalog != nil {
		catalog := catalogFromJSON(*rec.Catalog)
		db.catalogs = append(db.catalogs, catalog)
		for _, schema := range catalog.byID {
			h := db.heap(schema.ID)
			for _, idx := range schema.Indexes {
				if h.indexes[idx.ID] == nil {
					if tree := prebuilt[idx.ID]; tree != nil {
						h.indexes[idx.ID] = tree
					} else {
						h.indexes[idx.ID] = buildIndex(h, schema, idx)
					}
				}
			}
		}
	}
	catalog := db.latestCatalog()
	touched := map[uint64]bool{}
	for _, ch := range rec.Changes {
		touched[ch.TableID] = true
		h := db.heap(ch.TableID)
		chain, existed := h.rows[ch.RowID]
		if !existed {
			h.order = append(h.order, ch.RowID)
		}
		wasLive := existed && !latestVersion(chain).Deleted
		h.rows[ch.RowID] = append(chain, version{Seq: rec.Seq, Values: ch.Values, Deleted: ch.Deleted})
		switch {
		case ch.Deleted && wasLive:
			h.live--
		case !ch.Deleted && !wasLive:
			h.live++
		}
		if !ch.Deleted {
			if schema := catalog.byID[ch.TableID]; schema != nil {
				for _, idx := range schema.Indexes {
					if tree := h.indexes[idx.ID]; tree != nil {
						if col := schema.columnByID(idx.ColumnID); col != nil {
							tree.Insert(btree.Key{V: colValue(ch.Values, col), Row: ch.RowID})
						}
					}
				}
			}
		}
	}
	db.seq = rec.Seq
	db.counters = rec.Counters
	db.walHead = head
	db.touched = append(db.touched, touchRecord{seq: rec.Seq, tables: touched, ddl: rec.Catalog != nil})
	if len(db.touched) > 16384 {
		db.touchedFloor = db.touched[len(db.touched)/2].seq
		db.touched = append([]touchRecord(nil), db.touched[len(db.touched)/2:]...)
	}
}

// buildIndex indexes every non-deleted version: entries are a candidate
// superset across snapshots, rechecked for visibility and policy at scan.
func buildIndex(h *heapTable, schema *TableSchema, idx IndexDef) *btree.Tree {
	tree := btree.New()
	col := schema.columnByID(idx.ColumnID)
	if col == nil {
		return tree
	}
	for _, rowID := range h.order {
		for _, v := range h.rows[rowID] {
			if !v.Deleted {
				tree.Insert(btree.Key{V: colValue(v.Values, col), Row: rowID})
			}
		}
	}
	return tree
}

// appendWAL marshals, appends+fsyncs one commit record, and returns its
// head hash. Caller holds commitMu and has already validated; any failure
// poisons the DB.
func (db *DB) appendWAL(rec *walRecord) (string, error) {
	payload, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	if len(payload) > storage.MaxRecord {
		return "", fmt.Errorf("engine: transaction commit record is %d bytes, limit is %d; split the transaction",
			len(payload), storage.MaxRecord)
	}
	if err := db.wal.Append(rec.Seq, payload); err != nil {
		return "", db.poisonWith(err)
	}
	return hashPayload(payload), nil
}

// Checkpoint format: a framed log (same framing as everything) whose first
// record is metadata and the rest are row chunks. Data-only and
// latest-live-only: no snapshot survives restart, PITR before the
// checkpoint ignores it and replays the retained WAL, and a corrupt
// checkpoint can fall back to that WAL until explicit offline truncation.
type checkpointMeta struct {
	V             int         `json:"v"`
	ClusterID     string      `json:"cluster_id"`
	Seq           uint64      `json:"seq"`
	WALOffset     int64       `json:"wal_offset"`
	WALHead       string      `json:"wal_head"`
	PolicyVersion uint64      `json:"policy_version"`
	AuditSeq      uint64      `json:"audit_seq"`
	Catalog       catalogJSON `json:"catalog"`
	Counters      Counters    `json:"counters"`
}

type checkpointRow struct {
	RowID  uint64        `json:"r"`
	Seq    uint64        `json:"seq"`
	Values []types.Value `json:"values"`
}

type checkpointChunk struct {
	TableID uint64          `json:"t"`
	Rows    []checkpointRow `json:"rows"`
}

// Checkpoint writes a checkpoint at the current seq. Capture is under the
// state read lock (values are immutable, so only references are copied);
// the file write happens outside every lock, so commits proceed during it
// and survive via the WAL suffix.
func (db *DB) Checkpoint() error {
	db.checkpointMu.Lock()
	defer db.checkpointMu.Unlock()
	return db.checkpointLocked()
}

func (db *DB) checkpointLocked() error {
	if err := db.checkPoison(); err != nil {
		return err
	}
	db.commitMu.Lock()
	db.commitWG.Wait() // in-flight committers finish audit materialization
	if err := db.syncWALNow(); err != nil {
		db.commitMu.Unlock()
		return err
	}
	// Embedded audit entries for everything in this checkpoint must be
	// durable in audit.log before recovery may skip their WAL records.
	// Captured and flushed under commitMu: a commit landing between the
	// flush and the capture would otherwise be in the checkpoint with its
	// audit entry nowhere durable.
	db.audit.mu.Lock()
	auditSeq := db.audit.seq
	db.audit.mu.Unlock()
	if err := db.audit.flush(); err != nil {
		db.commitMu.Unlock()
		return db.poisonWith(err)
	}
	db.mu.RLock()
	meta := checkpointMeta{
		V: 1, ClusterID: db.clusterID, Seq: db.seq, WALOffset: db.wal.Size(),
		WALHead: db.walHead, PolicyVersion: db.policy.Load().Version,
		AuditSeq: auditSeq, Catalog: db.latestCatalog().toJSON(), Counters: db.counters,
	}
	type tableRows struct {
		id   uint64
		rows []checkpointRow
	}
	var tables []tableRows
	for _, schema := range db.latestCatalog().byID {
		h := db.heaps[schema.ID]
		if h == nil {
			continue
		}
		tr := tableRows{id: schema.ID}
		for _, rowID := range h.order {
			if v := visibleAt(h.rows[rowID], db.seq); v != nil {
				tr.rows = append(tr.rows, checkpointRow{RowID: rowID, Seq: v.Seq, Values: v.Values})
			}
		}
		if len(tr.rows) > 0 {
			tables = append(tables, tr)
		}
	}
	db.mu.RUnlock()
	db.commitMu.Unlock()
	slices.SortFunc(tables, func(a, b tableRows) int {
		if a.id < b.id {
			return -1
		}
		return 1
	})

	f, err := os.CreateTemp(db.dir, ".checkpoint-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	writeFrame := func(seq uint64, v any) error {
		payload, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = f.Write(storage.Frame(seq, payload))
		return err
	}
	seq := uint64(0)
	if err := writeFrame(seq, meta); err != nil {
		f.Close()
		return err
	}
	// Chunks bounded by bytes, not rows: a 1000-row chunk of wide rows
	// could exceed the frame limit and make our own checkpoint unreadable.
	for _, tr := range tables {
		rows := tr.rows
		for len(rows) > 0 {
			n := min(1000, len(rows))
			for n > 1 {
				payload, err := json.Marshal(checkpointChunk{TableID: tr.id, Rows: rows[:n]})
				if err == nil && len(payload) <= storage.MaxRecord/2 {
					break
				}
				n /= 2
			}
			seq++
			if err := writeFrame(seq, checkpointChunk{TableID: tr.id, Rows: rows[:n]}); err != nil {
				f.Close()
				return err
			}
			rows = rows[n:]
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(db.dir, fileCheckpoint)); err != nil {
		return err
	}
	return storage.SyncDir(db.dir)
}

// loadCheckpoint returns (meta, heaps) or an error the caller may treat as
// "ignore it and replay the whole WAL" — except a cluster mismatch, which
// is never ignorable.
func loadCheckpoint(dir, clusterID string) (*checkpointMeta, map[uint64]*heapTable, error) {
	path := filepath.Join(dir, fileCheckpoint)
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil, nil, nil
	}
	contents, err := storage.ReadLog(path)
	if err != nil {
		return nil, nil, err
	}
	if contents.Tail != storage.TailClean || len(contents.Records) == 0 {
		return nil, nil, fmt.Errorf("engine: checkpoint has a %s tail", contents.Tail)
	}
	var meta checkpointMeta
	if err := json.Unmarshal(contents.Records[0].Payload, &meta); err != nil {
		return nil, nil, fmt.Errorf("engine: checkpoint metadata: %w", err)
	}
	if meta.V != 1 {
		return nil, nil, fmt.Errorf("engine: checkpoint format %d", meta.V)
	}
	if meta.ClusterID != clusterID {
		return nil, nil, fmt.Errorf("engine: checkpoint belongs to cluster %s, not %s", meta.ClusterID, clusterID)
	}
	heaps := map[uint64]*heapTable{}
	catalog := catalogFromJSON(meta.Catalog)
	for _, rec := range contents.Records[1:] {
		var chunk checkpointChunk
		if err := json.Unmarshal(rec.Payload, &chunk); err != nil {
			return nil, nil, fmt.Errorf("engine: checkpoint chunk: %w", err)
		}
		h := heaps[chunk.TableID]
		if h == nil {
			h = newHeapTable()
			heaps[chunk.TableID] = h
		}
		for _, row := range chunk.Rows {
			if _, dup := h.rows[row.RowID]; dup {
				return nil, nil, fmt.Errorf("engine: checkpoint repeats row %d", row.RowID)
			}
			h.rows[row.RowID] = []version{{Seq: row.Seq, Values: row.Values}}
			h.order = append(h.order, row.RowID)
			h.live++
		}
	}
	for _, schema := range catalog.byID {
		h := heaps[schema.ID]
		if h == nil {
			h = newHeapTable()
			heaps[schema.ID] = h
		}
		for _, idx := range schema.Indexes {
			h.indexes[idx.ID] = buildIndex(h, schema, idx)
		}
	}
	return &meta, heaps, nil
}

// groupSyncWAL makes records up to seq durable and visible, batching
// concurrent committers into one fsync. Records are appended and applied
// under commitMu but snapshots never pass visibleSeq, so no reader can see
// a commit a crash could still lose. Callers hold policyGate.R across this
// (a revocation cannot ack while a pre-revocation write is in flight).
func (db *DB) groupSyncWAL(seq uint64) error {
	if db.opts.NoWALSync {
		db.advanceVisible(seq)
		return nil
	}
	db.syncMu.Lock()
	if db.visibleSeqAtLeast(seq) {
		db.syncMu.Unlock()
		return nil
	}
	if db.syncing {
		ch := make(chan error, 1)
		db.syncWaiters = append(db.syncWaiters, syncWaiter{seq, ch})
		db.syncMu.Unlock()
		return <-ch
	}
	db.syncing = true
	var mine error
	first := true
	for {
		// Target captured before fsync: every record <= target was fully
		// written (append+apply are under commitMu/mu), so one fsync
		// makes exactly that prefix durable.
		db.mu.RLock()
		target := db.seq
		db.mu.RUnlock()
		db.syncMu.Unlock()
		err := db.wal.SyncNow()
		if err != nil {
			err = db.poisonWith(err)
		} else {
			db.advanceVisible(target)
		}
		db.syncMu.Lock()
		if first {
			mine, first = err, false
		}
		var remaining []syncWaiter
		for _, w := range db.syncWaiters {
			if err != nil || w.seq <= target {
				w.ch <- err
			} else {
				remaining = append(remaining, w)
			}
		}
		db.syncWaiters = remaining
		if len(remaining) == 0 || err != nil {
			db.syncing = false
			db.syncMu.Unlock()
			return mine
		}
	}
}

func (db *DB) visibleSeqAtLeast(seq uint64) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.visibleSeq >= seq
}

func (db *DB) advanceVisible(seq uint64) {
	db.mu.Lock()
	db.visibleSeq = max(db.visibleSeq, seq)
	visible := db.visibleSeq
	db.mu.Unlock()
	// Durable watermark for file shippers: written after the WAL fsync,
	// never fsynced itself (stale-low is safe, high is impossible because
	// the WAL was durable first). Replicas/clones refuse records past it.
	tmp := filepath.Join(db.dir, fileVisible+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		db.poisonWith(err)
		return
	}
	if _, err := f.WriteString(fmt.Sprint(visible)); err != nil {
		f.Close()
		db.poisonWith(err)
		return
	}
	if err := f.Sync(); err != nil { // watermark must survive power loss
		f.Close()
		db.poisonWith(err)
		return
	}
	f.Close()
	if err := os.Rename(tmp, filepath.Join(db.dir, fileVisible)); err != nil {
		db.poisonWith(err)
		return
	}
	if err := storage.SyncDir(db.dir); err != nil {
		db.poisonWith(err)
	}
}

// durableWatermark reads a directory's visible.seq (0 = none recorded).
func durableWatermark(dir string) uint64 {
	data, err := os.ReadFile(filepath.Join(dir, fileVisible))
	if err != nil {
		return 0
	}
	var n uint64
	fmt.Sscan(string(data), &n)
	return n
}

// syncWALNow forces durability of everything applied (checkpoint, close).
func (db *DB) syncWALNow() error {
	db.mu.RLock()
	seq := db.seq
	db.mu.RUnlock()
	return db.groupSyncWAL(seq)
}

// TruncateWAL checkpoints, then rewrites the WAL to only the suffix after
// the checkpoint. Crash-safe in both orders by recovery design: a
// checkpoint offset past a truncated file reads the suffix from 0, and
// offset 0 against a full WAL skips covered records after verifying the
// chain head. PITR before the checkpoint seq is gone after this — that is
// the point, and restore refuses such targets explicitly.
func (db *DB) TruncateWAL() error {
	if db.isReplica() {
		return fmt.Errorf("engine: refusing to truncate a replica WAL; re-clone instead")
	}
	db.checkpointMu.Lock()
	defer db.checkpointMu.Unlock()
	if err := db.checkpointLocked(); err != nil {
		return err
	}
	db.commitMu.Lock()
	defer db.commitMu.Unlock()
	if err := db.syncWALNow(); err != nil {
		return err
	}
	meta, _, err := loadCheckpoint(db.dir, db.clusterID)
	if err != nil || meta == nil {
		return fmt.Errorf("engine: checkpoint missing after checkpointing: %v", err)
	}
	contents, err := storage.ReadLogFrom(filepath.Join(db.dir, fileWAL), meta.WALOffset)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(db.dir, ".wal-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	for _, rec := range contents.Records {
		if _, err := tmp.Write(storage.Frame(rec.Seq, rec.Payload)); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := db.wal.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(db.dir, fileWAL)); err != nil {
		return db.poisonWith(err)
	}
	if err := storage.SyncDir(db.dir); err != nil {
		return db.poisonWith(err)
	}
	info, err := os.Stat(filepath.Join(db.dir, fileWAL))
	if err != nil {
		return db.poisonWith(err)
	}
	wal, err := storage.OpenLog(filepath.Join(db.dir, fileWAL), info.Size())
	if err != nil {
		return db.poisonWith(err)
	}
	wal.Sync = false
	db.wal = wal
	db.log.Info("WAL truncated", "checkpoint_seq", meta.Seq, "wal_bytes", info.Size())
	return nil
}
