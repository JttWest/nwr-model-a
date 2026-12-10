package engine

import (
	"context"
	"fmt"

	"github.com/JttWest/nwr-model-a/internal/btree"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// commitTxn validates and durably commits the session's transaction.
// Validation is at commit, under commitMu, against latest committed state:
// first-committer-wins for write-write conflicts at every isolation level
// (a documented deviation from PostgreSQL read-committed row re-evaluation),
// unique constraints rechecked, policy version and catalog epoch unchanged
// since first write, and coarse table-level RW validation for serializable.
func (s *Session) commitTxn(ctx context.Context) error {
	txn := s.txn
	if txn == nil {
		return nil
	}
	if txn.aborted {
		s.endTxn(true)
		return nil
	}
	if !txn.hasWrites {
		// Write statements that changed nothing still audit.
		for _, e := range txn.audit {
			if err := s.db.audit.append(e, true); err != nil {
				s.endTxn(true)
				return s.db.poisonWith(err)
			}
		}
		s.endTxn(false)
		return nil
	}
	db := s.db
	if db.isReplica() {
		s.endTxn(true)
		return pgerr.New(pgerr.ReadOnlySQLTransaction, "cannot execute writes on a replica")
	}
	if err := db.checkPoison(); err != nil {
		s.endTxn(true)
		return err
	}
	db.policyGate.RLock()
	defer db.policyGate.RUnlock()
	db.commitMu.Lock()
	db.commitWG.Add(1) // under commitMu: checkpoint barrier cannot deadlock
	defer db.commitWG.Done()
	if err := db.checkPoison(); err != nil {
		db.commitMu.Unlock()
		s.endTxn(true)
		return err
	}

	db.mu.RLock()
	err := db.validateCommit(s, txn)
	var rec *walRecord
	if err == nil {
		rec = db.buildCommitRecord(txn)
	}
	db.mu.RUnlock()
	if err != nil {
		db.commitMu.Unlock()
		s.endTxn(true)
		return err
	}
	head, err := db.appendWAL(rec)
	if err != nil {
		db.commitMu.Unlock()
		s.endTxn(true)
		return err
	}
	db.mu.Lock()
	db.applyRecord(rec, head, nil)
	db.mu.Unlock()
	db.commitMu.Unlock()
	// Group fsync outside commitMu (concurrent committers batch), inside
	// policyGate.R (a revocation cannot ack while this write is in flight).
	// The record is applied but invisible until durable.
	if err := db.groupSyncWAL(rec.Seq); err != nil {
		s.endTxn(true)
		return err
	}
	// Materialize embedded audit only after the WAL fsync: an audit
	// fsync by a concurrent read must never witness an undurable commit.
	// Checkpoint barriers on commitWG, so it cannot capture the gap.
	for _, e := range rec.Audit {
		if err := db.audit.append(e, false); err != nil {
			s.endTxn(false)
			return db.poisonWith(err)
		}
	}
	s.endTxn(false)
	return nil
}

// validateCommit runs under mu.RLock + commitMu: no commit can interleave,
// readers are unaffected.
func (db *DB) validateCommit(s *Session, txn *txnState) error {
	if db.latestCatalog().Seq != txn.writeEpoch {
		return pgerr.New(pgerr.SerializationFailure,
			"could not serialize access due to concurrent schema change")
	}
	if v := db.policy.Load().Version; v != txn.firstWritePolicy {
		// Any policy change, not just relevant ones: policy changes are
		// rare, false positives are cheap, and "relevant" is where bugs live.
		return pgerr.New(pgerr.SerializationFailure,
			"could not serialize access due to concurrent policy change (policy version %d -> %d)",
			txn.firstWritePolicy, v)
	}
	catalog := db.latestCatalog()
	for tableID, rows := range txn.writes {
		schema := catalog.byID[tableID]
		if schema == nil {
			return pgerr.New(pgerr.SerializationFailure,
				"could not serialize access due to concurrent schema change")
		}
		h := db.heaps[tableID]
		for rowID, pending := range rows {
			if pending.inserted {
				continue
			}
			latest := latestVersion(h.rows[rowID])
			if latest == nil || latest.Seq != pending.baseSeq {
				return pgerr.New(pgerr.SerializationFailure,
					"could not serialize access due to concurrent update")
			}
		}
		var candidates []uniqueCandidate
		for rowID, pending := range rows {
			if !pending.deleted {
				candidates = append(candidates, uniqueCandidate{rowID, pending.values})
			}
		}
		if err := checkUnique(schema, h, db.seq, rows, candidates, true); err != nil {
			return err
		}
		// FK revalidation against latest: concurrent parent delete or
		// child insert must not slip through statement-time checks.
		sc := &stmtCtx{db: db, session: s, snapshot: db.seq, catalog: catalog,
			policy: db.policy.Load(), policyCache: map[string]*rlsFilter{}}
		sc.actor = sc.policy.actor(s.principalID)
		for _, cand := range candidates {
			if err := sc.checkForeignKeys(schema, cand.values); err != nil {
				return err
			}
		}
		for rowID, pending := range rows {
			if pending.inserted {
				continue
			}
			if base := visibleAt(h.rows[rowID], pending.baseSeq); base != nil {
				var newValues []types.Value
				if !pending.deleted {
					newValues = pending.values
				}
				if err := sc.checkParentRestrict(schema, base.Values, newValues); err != nil {
					return err
				}
			}
		}
	}
	if txn.isolation == "serializable" && txn.snapshot != nil {
		if *txn.snapshot < db.touchedFloor {
			return pgerr.New(pgerr.SerializationFailure,
				"could not serialize access: snapshot is older than retained conflict history")
		}
		// Coarse but correct: abort if any commit after the snapshot touched
		// a table this transaction read or wrote (phantoms included, because
		// read sets are recorded at scan open, not per returned row).
		for _, t := range db.touched {
			if t.seq <= *txn.snapshot {
				continue
			}
			if t.ddl {
				return pgerr.New(pgerr.SerializationFailure,
					"could not serialize access due to concurrent schema change")
			}
			for tableID := range t.tables {
				if txn.readTables[tableID] || len(txn.writes[tableID]) > 0 {
					return pgerr.New(pgerr.SerializationFailure,
						"could not serialize access due to read/write dependencies among transactions")
				}
			}
		}
	}
	return nil
}

func (db *DB) buildCommitRecord(txn *txnState) *walRecord {
	seq := db.seq + 1
	policy := db.policy.Load()
	rec := &walRecord{
		V: 1, Seq: seq, Prev: db.walHead,
		PolicyVersion: policy.Version, PolicyHead: policy.Head,
		TimeMS: db.nowMS(), Counters: db.counters,
	}
	rec.Counters.NextRowID = max(rec.Counters.NextRowID, db.nextRowID.Load())
	for _, key := range txn.writeOrder {
		pending := txn.writes[key.tableID][key.rowID]
		if pending.inserted && pending.deleted {
			continue // inserted and deleted in one txn: never existed
		}
		rec.Changes = append(rec.Changes, rowChange{
			TableID: key.tableID, RowID: key.rowID,
			Values: pending.values, Deleted: pending.deleted,
		})
	}
	for i, e := range txn.audit {
		e.Source = fmt.Sprintf("data/%d/%d", seq, i)
		e.DataSeq = seq
		rec.Audit = append(rec.Audit, e)
	}
	return rec
}

type uniqueCandidate struct {
	rowID  uint64
	values []types.Value
}

// checkUnique proves candidates collide with nothing: not each other, not
// the overlay, not committed rows visible at snapshot. NULLs never collide.
// Single-column constraints go through the B-tree (candidates are a
// superset; every one is rechecked against effective state); composite
// constraints scan, which docs state plainly.
//
// The error never carries the key: a unique violation already reveals that
// a hidden row exists (PostgreSQL too), it does not get to say more.
// atCommit: overlay holds candidates' new values, so candidates are
// excluded from existing; at statement time overlay is pre-statement and
// candidates stay in at old values (immediate swap semantics).
func checkUnique(schema *TableSchema, h *heapTable, snapshot uint64,
	overlay map[uint64]*pendingRow, candidates []uniqueCandidate, atCommit bool) error {
	if len(candidates) == 0 {
		return nil
	}
	violation := pgerr.New(pgerr.UniqueViolation,
		"duplicate key value violates unique constraint on table %q", schema.Name)
	effective := func(rowID uint64) ([]types.Value, bool) {
		if p, ok := overlay[rowID]; ok {
			return p.values, !p.deleted
		}
		if v := visibleAt(h.rows[rowID], snapshot); v != nil {
			return v.Values, true
		}
		return nil, false
	}
	for _, constraint := range schema.uniqueConstraints() {
		cols := make([]*Column, len(constraint))
		for i, id := range constraint {
			cols[i] = schema.columnByID(id)
			if cols[i] == nil {
				cols = nil
				break
			}
		}
		if cols == nil {
			continue // constraint column dropped: DDL removes it; belt and braces
		}
		keyOf := func(values []types.Value) (string, bool) {
			vals := make([]types.Value, len(cols))
			for i, c := range cols {
				vals[i] = colValue(values, c)
				if vals[i].IsNull() {
					return "", false
				}
			}
			return types.RowKey(vals), true
		}
		seen := map[string]uint64{}
		for _, cand := range candidates {
			key, ok := keyOf(cand.values)
			if !ok {
				continue
			}
			if other, dup := seen[key]; dup && other != cand.rowID {
				return violation
			}
			seen[key] = cand.rowID
		}
		if len(cols) == 1 {
			if idx := schema.indexOn(cols[0].ID); idx != nil && h.indexes[idx.ID] != nil {
				// Overlay rows are not in the tree yet; index them once,
				// not once per candidate (that was quadratic in txn size).
				overlayKeys := map[string]uint64{}
				for rowID, p := range overlay {
					if !p.deleted {
						if v := colValue(p.values, cols[0]); !v.IsNull() {
							overlayKeys[v.Key()] = rowID
						}
					}
				}
				for _, cand := range candidates {
					v := colValue(cand.values, cols[0])
					if v.IsNull() {
						continue
					}
					b := &btree.Bound{V: v, Inclusive: true}
					conflict := false
					h.indexes[idx.ID].Scan(b, b, func(k btree.Key) bool {
						if k.Row == cand.rowID {
							return true
						}
						if values, live := effective(k.Row); live {
							if types.Equal(colValue(values, cols[0]), v) {
								conflict = true
								return false
							}
						}
						return true
					})
					if conflict {
						return violation
					}
					if other, dup := overlayKeys[v.Key()]; dup && other != cand.rowID {
						return violation
					}
				}
				continue
			}
		}
		// Scan path: composite constraints, or no index.
		// First-wins, candidates included at their pre-statement values:
		// a candidate can neither overwrite its victim nor swap keys.
		existing := map[string]uint64{}
		candidateIDs := map[uint64]bool{}
		if atCommit {
			for _, cand := range candidates {
				candidateIDs[cand.rowID] = true
			}
		}
		for _, rowID := range h.order {
			if candidateIDs[rowID] {
				continue
			}
			if values, live := effective(rowID); live {
				if key, ok := keyOf(values); ok {
					if _, dup := existing[key]; !dup {
						existing[key] = rowID
					}
				}
			}
		}
		for rowID, p := range overlay {
			if !p.deleted && !candidateIDs[rowID] {
				if key, ok := keyOf(p.values); ok {
					if _, dup := existing[key]; !dup {
						existing[key] = rowID
					}
				}
			}
		}
		for _, cand := range candidates {
			if key, ok := keyOf(cand.values); ok {
				if other, dup := existing[key]; dup && other != cand.rowID {
					return violation
				}
			}
		}
	}
	return nil
}
