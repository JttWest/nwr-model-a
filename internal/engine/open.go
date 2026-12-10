package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/storage"
)

// Open recovers a database. Order is the contract:
//
//  1. policy.log, strictly (corrupt tail or missing file = refuse: guessing
//     would revive revoked permissions);
//  2. audit.log chain;
//  3. checkpoint if it proves itself, else the retained WAL from zero;
//  4. WAL suffix, hash-chained, never ahead of policy;
//  5. audit reconciliation for embedded entries a crash kept out of
//     audit.log — before serving anything.
//
// A refused start leaves files byte-identical: truncation happens only
// after every check that can refuse has passed.
func Open(dir string, opts Options) (*DB, error) {
	opts.withDefaults()
	m, err := readManifest(dir)
	if err != nil {
		return nil, err
	}
	lock, err := storage.LockDir(dir)
	if err != nil {
		return nil, err
	}
	db := &DB{
		dir: dir, dbName: m.DBName, clusterID: m.ClusterID, incarnation: m.Incarnation,
		opts: opts, log: opts.Logger, lock: lock,
		heaps: map[uint64]*heapTable{}, counters: initialCounters(),
		walHead: genesisHash, stats: map[uint64]indexStats{}, activeSnaps: map[uint64]int{},
	}
	fail := func(err error) (*DB, error) {
		lock.Unlock()
		return nil, err
	}
	if db.secret, err = os.ReadFile(filepath.Join(dir, fileSecret)); err != nil {
		return fail(fmt.Errorf("engine: read server secret: %w", err))
	}

	// 1. Policy.
	policyContents, policyRecords, policySet, err := readPolicyLog(filepath.Join(dir, filePolicy))
	if err != nil {
		return fail(err)
	}
	if policyContents.Tail == storage.TailTorn {
		db.log.Warn("policy log torn tail truncated (unacknowledged change lost)",
			"bytes", policyContents.TailBytes, "version", policySet.Version)
	}
	db.policy.Store(policySet)
	db.policyHeads = map[uint64]string{}
	for i, rec := range policyContents.Records {
		db.policyHeads[uint64(i+1)] = hashPayload(rec.Payload)
	}

	// 2. Audit.
	auditContents, err := storage.ReadLog(filepath.Join(dir, fileAudit))
	if err != nil {
		return fail(err)
	}
	if auditContents.Tail == storage.TailCorrupt {
		// A full-length torn write of a materialized entry must not brick
		// the database: embedded entries reconcile from WAL/policy, a read
		// entry in the tail is lost and said so. Mid-file damage is still
		// fatal in ReadLog.
		db.log.Warn("audit log corrupt tail truncated; embedded entries will reconcile, a read entry may be lost",
			"bytes", auditContents.TailBytes)
	}
	auditEntries, auditSeq, auditHead, err := parseAuditLog(auditContents)
	if err != nil {
		return fail(err)
	}
	if err := checkLogWitnesses(dir, auditEntries); err != nil {
		return fail(err)
	}

	// 3+4. Checkpoint and WAL suffix.
	db.catalogs = []*Catalog{newCatalog(0, nil)}
	var walOffset int64
	meta, heaps, err := loadCheckpoint(dir, m.ClusterID)
	if err != nil {
		if strings.Contains(err.Error(), "belongs to cluster") {
			return fail(err)
		}
		// The WAL is retained precisely so this is safe.
		db.log.Warn("ignoring unusable checkpoint, replaying full WAL", "error", err)
		meta = nil
	}
	if meta != nil {
		if meta.PolicyVersion > policySet.Version {
			return fail(fmt.Errorf("engine: checkpoint is at policy version %d but policy.log ends at %d; policy history was lost",
				meta.PolicyVersion, policySet.Version))
		}
		if auditSeq < meta.AuditSeq {
			// Corrupt/torn audit tail below the checkpoint: retained WAL
			// can reconcile everything, so ignore the checkpoint instead
			// of bricking.
			// If the WAL was truncated there is no full WAL to replay:
			// keep the intact checkpoint and accept the audit tail loss.
			truncated := false
			if contents, err := storage.ReadLog(filepath.Join(dir, fileWAL)); err == nil && len(contents.Records) > 0 {
				var first walRecord
				if json.Unmarshal(contents.Records[0].Payload, &first) == nil && first.Prev != genesisHash {
					truncated = true
				}
			} else if err == nil && len(contents.Records) == 0 {
				truncated = true
			}
			if !truncated {
				db.log.Warn("audit below checkpoint requirement, replaying full WAL",
					"audit_seq", auditSeq, "checkpoint_audit_seq", meta.AuditSeq)
				meta = nil
			} else {
				db.log.Warn("audit tail lost below checkpoint; checkpoint kept, tail entries gone",
					"audit_seq", auditSeq, "checkpoint_audit_seq", meta.AuditSeq)
			}
		}
	}
	if meta != nil {
		db.seq = meta.Seq
		db.counters = meta.Counters
		db.walHead = meta.WALHead
		db.heaps = heaps
		db.catalogs = []*Catalog{catalogFromJSON(meta.Catalog)}
		walOffset = meta.WALOffset
	}
	// WAL base discipline: never trust a bare offset. Try the checkpoint
	// offset only if the first record there chains from the checkpoint
	// head; otherwise read from 0 and skip covered records, verifying the
	// chain. This handles truncation, regrowth past the old offset, and
	// second truncations with one rule.
	walContents, err := readWALForRecovery(dir, meta, walOffset)
	if err != nil {
		return fail(err)
	}
	if walContents.Tail != storage.TailClean {
		db.log.Warn("WAL damaged tail truncated; records after the last valid frame were never acknowledged or were lost to corruption",
			"tail", walContents.Tail.String(), "bytes", walContents.TailBytes, "seq", db.seq)
	}
	var walRecords []*walRecord
	for _, rec := range walContents.Records {
		var r walRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return fail(fmt.Errorf("engine: WAL record at offset %d: %w", rec.Offset, err))
		}
		if err := db.validateWALRecord(&r, rec, policySet); err != nil {
			return fail(err)
		}
		db.applyRecord(&r, hashPayload(rec.Payload), nil)
		walRecords = append(walRecords, &r)
	}

	// Valid-prefix truncation is still loss: audit witnesses must not be
	// ahead of what recovery actually has.
	for _, e := range auditEntries {
		if e.DataSeq > db.seq {
			return fail(fmt.Errorf("engine: audit witnesses data seq %d but WAL ends at %d; data history was truncated", e.DataSeq, db.seq))
		}
		if e.PolicyVersion > policySet.Version {
			return fail(fmt.Errorf("engine: audit witnesses policy version %d but policy.log ends at %d; a revocation was truncated away", e.PolicyVersion, policySet.Version))
		}
	}
	db.counters = maxCounters(db.counters, policyFloor(policySet.state))
	if db.counters.NextSeqID == 0 {
		db.counters.NextSeqID = 1
	}
	for _, seq := range db.latestCatalog().Sequences {
		db.counters.NextSeqID = max(db.counters.NextSeqID, seq.ID+1)
	}
	if len(db.latestCatalog().Sequences) > 0 {
		if _, err := os.Stat(filepath.Join(dir, fileSequences)); err != nil {
			return fail(fmt.Errorf("engine: sequences exist but %s is missing; refusing to reissue values", fileSequences))
		}
	}
	if err := db.loadSequenceHighWater(); err != nil {
		return fail(err)
	}

	// Open logs for append only now: every refusal above left bytes alone.
	if db.policyLog, err = storage.OpenLog(filepath.Join(dir, filePolicy), policyContents.ValidBytes); err != nil {
		return fail(err)
	}
	if db.wal, err = storage.OpenLog(filepath.Join(dir, fileWAL), walContents.ValidBytes); err != nil {
		return fail(err)
	}
	db.wal.Sync = false // group commit syncs explicitly
	db.visibleSeq = db.seq
	db.advanceVisible(db.seq)
	auditFile, err := storage.OpenLog(filepath.Join(dir, fileAudit), auditContents.ValidBytes)
	if err != nil {
		return fail(err)
	}
	auditFile.Sync = false // auditLog group-syncs explicitly
	db.audit = &auditLog{
		log: auditFile, seq: auditSeq, head: auditHead,
		entries: auditEntries, syncMode: opts.AuditSync,
		sources: map[string]bool{}, onError: db.poisonWith,
	}
	for _, e := range auditEntries {
		if e.Source != "" {
			db.audit.sources[e.Source] = true
		}
	}

	// 5. Reconcile embedded audit entries.
	if err := db.reconcileAudit(policyRecords, walRecords); err != nil {
		return fail(err)
	}
	if opts.AuditSync == "interval" {
		db.audit.startIntervalSync(opts.AuditInterval)
	}
	if err := db.loadReplicaState(); err != nil {
		return fail(err)
	}
	db.nextRowID.Store(db.counters.NextRowID)
	db.log.Info("database open", "dir", dir, "db", db.dbName, "data_seq", db.seq,
		"policy_version", policySet.Version, "replica", db.isReplica())
	return db, nil
}

// checkLogWitnesses refuses silent total loss: init creates every log and
// an init audit entry, so a missing log is damage, an empty audit is
// damage, and an empty WAL is damage whenever audit or a checkpoint
// witnesses committed data. (Found by adversarial review: deleted WAL
// used to open as an empty database.)
func checkLogWitnesses(dir string, auditEntries []AuditEntry) error {
	for _, f := range []string{fileWAL, filePolicy, fileAudit} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			return fmt.Errorf("engine: %s is missing while a manifest exists; refusing to invent an empty database", f)
		}
	}
	if len(auditEntries) == 0 {
		return fmt.Errorf("engine: audit log is empty while a manifest exists; audit history was lost")
	}
	walInfo, err := os.Stat(filepath.Join(dir, fileWAL))
	if err != nil {
		return err
	}
	if walInfo.Size() == 0 {
		if _, err := os.Stat(filepath.Join(dir, fileCheckpoint)); err == nil {
			return nil // truncated to empty: checkpoint validates below
		}
		for _, e := range auditEntries {
			if e.DataSeq > 0 {
				return fmt.Errorf("engine: WAL is empty but audit witnesses data seq %d; data history was lost", e.DataSeq)
			}
		}
	}
	return nil
}

func (db *DB) validateWALRecord(r *walRecord, rec storage.Record, policy *PolicySet) error {
	switch {
	case r.V != 1:
		return fmt.Errorf("engine: WAL record format %d at offset %d", r.V, rec.Offset)
	case rec.Seq != r.Seq:
		return fmt.Errorf("engine: WAL frame seq %d != record seq %d", rec.Seq, r.Seq)
	case r.Prev != db.walHead:
		return fmt.Errorf("engine: WAL chain broken at offset %d (seq %d): history is missing or divergent", rec.Offset, r.Seq)
	case r.Seq <= db.seq:
		return fmt.Errorf("engine: WAL seq regression %d after %d", r.Seq, db.seq)
	case db.policyHeads[r.PolicyVersion] != "" && r.PolicyHead != db.policyHeads[r.PolicyVersion]:
		return fmt.Errorf("engine: WAL record seq %d binds policy version %d head %s, local history has %s; divergent policy fork",
			r.Seq, r.PolicyVersion, r.PolicyHead, db.policyHeads[r.PolicyVersion])
	case r.PolicyVersion > policy.Version:
		return fmt.Errorf("engine: data seq %d validated under policy version %d, but policy.log ends at %d; refusing to serve data ahead of policy",
			r.Seq, r.PolicyVersion, policy.Version)
	}
	return nil
}

// readPolicyLog is the strict reader: missing, empty, corrupt-tailed, or
// chain-broken policy history refuses. The catastrophic fallback would be
// re-initializing default-allow; there is no fallback.
func readPolicyLog(path string) (*storage.LogContents, []*policyRecord, *PolicySet, error) {
	contents, err := storage.ReadLog(path)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(contents.Records) == 0 {
		return nil, nil, nil, fmt.Errorf("engine: policy log %s is missing or empty while a manifest exists; refusing to invent permissions", path)
	}
	if contents.Tail == storage.TailCorrupt {
		return nil, nil, nil, fmt.Errorf("engine: policy log has a corrupt final record; it may be an acknowledged revocation, so startup refuses (restore policy.log from a current bundle)")
	}
	records, set, err := parsePolicyRecords(contents)
	return contents, records, set, err
}

func parsePolicyRecords(contents *storage.LogContents) ([]*policyRecord, *PolicySet, error) {
	head := genesisHash
	var records []*policyRecord
	for i, rec := range contents.Records {
		var r policyRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return nil, nil, fmt.Errorf("engine: policy record at offset %d: %w", rec.Offset, err)
		}
		if r.V != 1 || r.State == nil || r.State.Version != uint64(i+1) ||
			rec.Seq != r.State.Version || r.Prev != head {
			return nil, nil, fmt.Errorf("engine: policy chain broken at offset %d (expected version %d)", rec.Offset, i+1)
		}
		head = hashPayload(rec.Payload)
		records = append(records, &r)
	}
	set, err := newPolicySet(records[len(records)-1].State, head)
	return records, set, err
}

// reconcileAudit materializes embedded entries missing from audit.log, in
// policy-then-data order per source (exact interleaving of a crash window
// is unknowable; presence and content are what audit promises).
func (db *DB) reconcileAudit(policyRecords []*policyRecord, walRecords []*walRecord) error {
	present := map[string]bool{}
	for _, e := range db.audit.entries {
		if e.Source != "" {
			present[e.Source] = true
		}
	}
	var missing []AuditEntry
	for _, r := range policyRecords {
		if r.Audit.Source != "" && !present[r.Audit.Source] {
			missing = append(missing, r.Audit)
		}
	}
	for _, r := range walRecords {
		for _, e := range r.Audit {
			if e.Source != "" && !present[e.Source] {
				missing = append(missing, e)
			}
		}
	}
	for _, e := range missing {
		e.Recovered = true
		if err := db.audit.append(e, false); err != nil {
			return fmt.Errorf("engine: audit reconciliation: %w", err)
		}
	}
	if len(missing) > 0 {
		db.log.Warn("reconciled embedded audit entries after crash", "count", len(missing))
		if err := db.audit.flush(); err != nil {
			return err
		}
	}
	return nil
}

// VerifyDirectory checks a data directory offline (privdb verify): policy
// chain, WAL chain against policy, audit chain, checkpoint shape. It takes
// no lock and writes nothing, so it can run against a live directory's copy.
func VerifyDirectory(dir string) (Status, error) {
	m, err := readManifest(dir)
	if err != nil {
		return Status{}, err
	}
	policyContents, _, policySet, err := readPolicyLog(filepath.Join(dir, filePolicy))
	if err != nil {
		return Status{}, err
	}
	auditContents, err := storage.ReadLog(filepath.Join(dir, fileAudit))
	if err != nil {
		return Status{}, err
	}
	auditEntries, _, _, err := parseAuditLog(auditContents)
	if err != nil {
		return Status{}, err
	}
	if err := checkLogWitnesses(dir, auditEntries); err != nil {
		return Status{}, err
	}
	meta, _, err := loadCheckpoint(dir, m.ClusterID)
	if err != nil {
		return Status{}, err
	}
	var walOffset int64
	if meta != nil {
		walOffset = meta.WALOffset
	}
	walContents, err := readWALForRecovery(dir, meta, walOffset)
	if err != nil {
		return Status{}, err
	}
	if walContents.Tail != storage.TailClean || auditContents.Tail != storage.TailClean {
		return Status{}, fmt.Errorf("engine: damaged log tail (wal %s, audit %s); open the database to recover first",
			walContents.Tail, auditContents.Tail)
	}
	heads := map[uint64]string{}
	for i, rec := range policyContents.Records {
		heads[uint64(i+1)] = hashPayload(rec.Payload)
	}
	head := genesisHash
	var seq uint64
	tables := 0
	if meta != nil {
		head, seq, tables = meta.WALHead, meta.Seq, len(meta.Catalog.Tables)
	}
	for _, rec := range walContents.Records {
		var r walRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return Status{}, fmt.Errorf("engine: WAL record at offset %d: %w", rec.Offset, err)
		}
		if r.Prev != head || r.Seq <= seq || rec.Seq != r.Seq {
			return Status{}, fmt.Errorf("engine: WAL chain broken at offset %d", rec.Offset)
		}
		if r.PolicyVersion > policySet.Version {
			return Status{}, fmt.Errorf("engine: data seq %d is ahead of policy version %d", r.Seq, policySet.Version)
		}
		if heads[r.PolicyVersion] != "" && r.PolicyHead != heads[r.PolicyVersion] {
			return Status{}, fmt.Errorf("engine: WAL seq %d binds a divergent policy head", r.Seq)
		}
		if r.Catalog != nil {
			tables = len(r.Catalog.Tables)
		}
		head, seq = hashPayload(rec.Payload), r.Seq
	}
	return Status{
		ClusterID: m.ClusterID, DBName: m.DBName, DataSeq: seq,
		PolicyVer: policySet.Version, Tables: tables, WALBytes: walContents.ValidBytes,
	}, nil
}

// readWALForRecovery returns the WAL records recovery must apply.
func readWALForRecovery(dir string, meta *checkpointMeta, offset int64) (*storage.LogContents, error) {
	path := filepath.Join(dir, fileWAL)
	if meta != nil && offset > 0 {
		if info, err := os.Stat(path); err == nil && offset <= info.Size() {
			if contents, err := storage.ReadLogFrom(path, offset); err == nil && offset < info.Size() {
				if len(contents.Records) > 0 {
					var first walRecord
					if json.Unmarshal(contents.Records[0].Payload, &first) == nil &&
						first.Prev == meta.WALHead && first.Seq > meta.Seq {
						return contents, nil
					}
				}
			}
		}
	}
	contents, err := storage.ReadLog(path)
	if err != nil {
		return nil, err
	}
	if meta == nil {
		if len(contents.Records) > 0 {
			var first walRecord
			if json.Unmarshal(contents.Records[0].Payload, &first) == nil && first.Prev != genesisHash {
				return nil, fmt.Errorf("engine: WAL was truncated but no usable checkpoint exists; refusing a partial database")
			}
		}
		return contents, nil
	}
	// Skip covered records, verifying the internal chain and the head at
	// the checkpoint seq when that record is present.
	var head string
	kept := contents.Records[:0]
	for _, rec := range contents.Records {
		var r walRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return nil, err
		}
		if r.Seq <= meta.Seq {
			if head != "" && r.Prev != head {
				return nil, fmt.Errorf("engine: WAL chain broken before checkpoint at seq %d", r.Seq)
			}
			head = hashPayload(rec.Payload)
			if r.Seq == meta.Seq && head != meta.WALHead {
				return nil, fmt.Errorf("engine: WAL head at checkpoint seq does not match checkpoint")
			}
			continue
		}
		kept = append(kept, rec)
	}
	contents.Records = kept
	return contents, nil
}
