package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/storage"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// replicaState is persisted in replica.json; its presence is what makes a
// directory a replica. Source is a primary data directory polled read-only
// (file shipping): policy first, then data, never data ahead of policy.
type replicaState struct {
	SourceDir        string `json:"source_dir"`
	Manual           bool   `json:"manual,omitempty"` // no background polling
	LastPolicySyncMS int64  `json:"last_policy_sync_ms"`
	KnownStale       bool   `json:"known_stale,omitempty"`
	stopPoll         chan struct{}
	pollWG           *sync.WaitGroup
}

func (db *DB) loadReplicaState() error {
	data, err := os.ReadFile(filepath.Join(db.dir, fileReplica))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var r replicaState
	if err := json.Unmarshal(data, &r); err != nil {
		return fmt.Errorf("engine: corrupt replica state: %w", err)
	}
	db.replica = &r
	return nil
}

func (db *DB) saveReplicaState() error {
	db.replicaMu.Lock()
	if db.replica == nil {
		db.replicaMu.Unlock()
		return nil
	}
	r := *db.replica // snapshot under the lock; marshal outside it
	db.replicaMu.Unlock()
	data, _ := json.MarshalIndent(&r, "", "  ")
	return storage.WriteFileAtomic(filepath.Join(db.dir, fileReplica), data)
}

// replicaReadGate enforces the lease: a replica whose policy may be stale
// refuses data reads instead of serving revoked rows. The lease is the
// defined revocation bound for replicas.
func (db *DB) replicaReadGate() error {
	db.replicaMu.Lock()
	if db.replica == nil {
		db.replicaMu.Unlock()
		return nil
	}
	r := *db.replica
	db.replicaMu.Unlock()
	if r.KnownStale {
		return errReplicaStale("replica knows its policy is stale; catch up policy before reading")
	}
	last := time.UnixMilli(r.LastPolicySyncMS)
	if db.now().Sub(last) > db.opts.ReplicaLease {
		return errReplicaStale("replica policy lease expired; refusing reads until policy sync succeeds")
	}
	return nil
}

// policyBundle is the portable current-policy artifact: the whole policy.log
// plus identity. Version numbers are not identity — cluster UUID and hash
// ancestry are checked on every use, so a bundle from another cluster or a
// divergent fork at a higher version is refused.
type policyBundle struct {
	ClusterID string `json:"cluster_id"`
	Version   uint64 `json:"version"`
	Head      string `json:"head"`
	// Data high-water at export: promotion/restore must stay ahead of every
	// seq and ID the source ever allocated, not just the local lagging ones.
	DataSeq  uint64           `json:"data_seq"`
	Counters Counters         `json:"counters"`
	SeqHigh  map[string]int64 `json:"seq_high,omitempty"`
}

// ExportPolicyBundle writes dir's current policy as a bundle in dest.
func ExportPolicyBundle(dir, dest string) error {
	m, err := readManifest(dir)
	if err != nil {
		return err
	}
	contents, _, set, err := readPolicyLog(filepath.Join(dir, filePolicy))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return err
	}
	if err := copyPrefix(filepath.Join(dir, filePolicy), filepath.Join(dest, filePolicy), contents.ValidBytes); err != nil {
		return err
	}
	seq, counters, err := walHighWater(dir)
	if err != nil {
		return err
	}
	bundle := policyBundle{ClusterID: m.ClusterID, Version: set.Version, Head: set.Head,
		DataSeq: seq, Counters: counters}
	if data, err := os.ReadFile(filepath.Join(dir, fileSequences)); err == nil {
		json.Unmarshal(data, &bundle.SeqHigh)
	}
	data, _ := json.MarshalIndent(bundle, "", "  ")
	return storage.WriteFileAtomic(filepath.Join(dest, "bundle.json"), data)
}

func readBundle(dest string) (*policyBundle, *storage.LogContents, error) {
	data, err := os.ReadFile(filepath.Join(dest, "bundle.json"))
	if err != nil {
		return nil, nil, fmt.Errorf("engine: read policy bundle: %w", err)
	}
	var bundle policyBundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, nil, fmt.Errorf("engine: corrupt policy bundle: %w", err)
	}
	contents, records, set, err := readPolicyLog(filepath.Join(dest, filePolicy))
	if err != nil {
		return nil, nil, err
	}
	_ = records
	if set.Version != bundle.Version || set.Head != bundle.Head {
		return nil, nil, fmt.Errorf("engine: policy bundle manifest does not match its log")
	}
	return &bundle, contents, nil
}

func copyPrefix(src, dst string, n int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.CopyN(out, in, n); err != nil && n > 0 {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	return storage.SyncDir(filepath.Dir(dst))
}

// applyPolicyRecords appends policy records beyond the local version after
// proving ancestry: the source record at the local version must hash to the
// local head. Caller holds policyMu.
func (db *DB) applyPolicyRecords(contents *storage.LogContents) (int, error) {
	local := db.policy.Load()
	if uint64(len(contents.Records)) < local.Version {
		return 0, fmt.Errorf("engine: policy source ends at version %d, local is %d; refusing to go backwards",
			len(contents.Records), local.Version)
	}
	if local.Version > 0 {
		atLocal := contents.Records[local.Version-1]
		if hashPayload(atLocal.Payload) != local.Head {
			return 0, fmt.Errorf("engine: policy source diverges from local history at version %d", local.Version)
		}
	}
	applied := 0
	for _, rec := range contents.Records[local.Version:] {
		var r policyRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return applied, err
		}
		if r.V != 1 || r.State == nil || rec.Seq != r.State.Version ||
			r.Prev != db.policy.Load().Head || r.State.Version != db.policy.Load().Version+1 {
			return applied, fmt.Errorf("engine: policy chain broken applying record at offset %d", rec.Offset)
		}
		if err := db.policyLog.Append(rec.Seq, rec.Payload); err != nil {
			return applied, db.poisonWith(err)
		}
		set, err := newPolicySet(r.State, hashPayload(rec.Payload))
		if err != nil {
			return applied, db.poisonWith(err)
		}
		db.policy.Store(set)
		db.policyHeads[set.Version] = set.Head
		if err := db.audit.appendNew(r.Audit); err != nil {
			return applied, db.poisonWith(err)
		}
		applied++
	}
	return applied, nil
}

// catchupPolicy syncs policy from the replica source. Success (even with
// nothing new) renews the lease: the source was reachable and current.
func (db *DB) catchupPolicy() (int, error) {
	db.policyMu.Lock()
	defer db.policyMu.Unlock()
	return db.catchupPolicyLocked()
}

// catchupPolicyLocked assumes policyMu. Replica and poison are rechecked
// under it: a catchup that queued behind promotion must not apply old-
// primary policy to the new primary (grant resurrection on reused IDs).
func (db *DB) catchupPolicyLocked() (int, error) {
	if err := db.checkPoison(); err != nil {
		return 0, err
	}
	db.replicaMu.Lock()
	r := db.replica
	db.replicaMu.Unlock()
	if r == nil {
		return 0, fmt.Errorf("engine: not a replica")
	}
	// Strict reader: a corrupt final record on the source may be an
	// acknowledged revocation; syncing the valid prefix and renewing the
	// lease would serve it as current.
	contents, _, _, err := readPolicyLog(filepath.Join(r.SourceDir, filePolicy))
	if err != nil {
		db.replicaMu.Lock()
		r.KnownStale = true
		db.replicaMu.Unlock()
		db.saveReplicaState()
		return 0, err
	}
	db.policyGate.Lock()
	applied, err := db.applyPolicyRecords(contents)
	db.policyGate.Unlock()
	if err != nil {
		return applied, err
	}
	db.replicaMu.Lock()
	r.LastPolicySyncMS = db.nowMS()
	r.KnownStale = false
	db.replicaMu.Unlock()
	db.saveReplicaState()
	return applied, nil
}

// catchupData applies WAL records the local log does not have, stopping
// before any record validated under a policy version this replica has not
// reached: data never outruns policy.
func (db *DB) catchupData() (int, error) {
	db.replicaMu.Lock()
	r := db.replica
	db.replicaMu.Unlock()
	if r == nil {
		return 0, fmt.Errorf("engine: not a replica")
	}
	if err := db.checkPoison(); err != nil {
		return 0, err
	}
	db.policyGate.RLock()
	defer db.policyGate.RUnlock()
	db.commitMu.Lock()
	defer db.commitMu.Unlock()
	if err := db.checkPoison(); err != nil {
		return 0, err
	}
	if !db.isReplica() {
		return 0, fmt.Errorf("engine: not a replica (promoted during catchup)")
	}
	if info, err := os.Stat(filepath.Join(r.SourceDir, fileWAL)); err == nil && info.Size() < db.wal.Size() {
		return 0, fmt.Errorf("engine: source WAL was truncated; re-clone this replica (privdb replica init)")
	}
	if err := db.mirrorSequences(r.SourceDir); err != nil {
		return 0, err
	}
	contents, err := storage.ReadLogFrom(filepath.Join(r.SourceDir, fileWAL), db.wal.Size())
	if err != nil {
		return 0, err
	}
	if contents.Tail == storage.TailCorrupt {
		return 0, fmt.Errorf("engine: replica source WAL has a corrupt final record; refusing to call this caught up")
	}
	applied := 0
	var pendingAudit []AuditEntry
	watermark := durableWatermark(r.SourceDir)
	for _, rec := range contents.Records {
		if rec.Seq > watermark {
			break // un-fsynced primary commit: never ship or serve it
		}
		var record walRecord
		if err := json.Unmarshal(rec.Payload, &record); err != nil {
			return applied, err
		}
		if record.PolicyVersion > db.policy.Load().Version {
			db.log.Info("replica data catchup stopped at policy boundary",
				"seq", record.Seq, "needs_policy", record.PolicyVersion)
			break
		}
		db.mu.RLock()
		err := db.validateWALRecord(&record, rec, db.policy.Load())
		db.mu.RUnlock()
		if err != nil {
			return applied, err
		}
		if err := db.wal.Append(rec.Seq, rec.Payload); err != nil {
			return applied, db.poisonWith(err)
		}
		db.mu.Lock()
		db.applyRecord(&record, hashPayload(rec.Payload), nil)
		db.nextRowID.Store(max(db.nextRowID.Load(), db.counters.NextRowID))
		db.mu.Unlock()
		pendingAudit = append(pendingAudit, record.Audit...)
		applied++
	}
	if applied > 0 || db.seq > db.visibleSeq {
		if err := db.syncWALNow(); err != nil {
			return applied, err
		}
		for _, e := range pendingAudit {
			if err := db.audit.appendNew(e); err != nil {
				return applied, db.poisonWith(err)
			}
		}
	}
	return applied, nil
}

// ReplicaCatchup syncs "policy", "data", or "all" (policy first).
func (db *DB) ReplicaCatchup(what string) (string, error) {
	switch what {
	case "policy":
		n, err := db.catchupPolicy()
		return fmt.Sprintf("policy: %d versions applied, now at %d", n, db.policy.Load().Version), err
	case "data":
		n, err := db.catchupData()
		return fmt.Sprintf("data: %d records applied, now at seq %d", n, db.currentSeq()), err
	case "all", "":
		p, err := db.catchupPolicy()
		if err != nil {
			return "", err
		}
		d, err := db.catchupData()
		return fmt.Sprintf("policy: %d applied (v%d), data: %d applied (seq %d)",
			p, db.policy.Load().Version, d, db.currentSeq()), err
	}
	return "", fmt.Errorf("engine: catchup target %q (policy, data, all)", what)
}

// StartReplicaPoller begins background file shipping for a non-manual
// replica. The server calls it; tests use manual replicas for determinism.
func (db *DB) StartReplicaPoller() {
	db.replicaMu.Lock()
	r := db.replica
	if r == nil || r.Manual || r.stopPoll != nil {
		db.replicaMu.Unlock()
		return
	}
	r.stopPoll = make(chan struct{})
	stop := r.stopPoll
	r.pollWG = &sync.WaitGroup{}
	r.pollWG.Add(1)
	db.replicaMu.Unlock()
	go func() {
		defer r.pollWG.Done()
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if _, err := db.ReplicaCatchup("all"); err != nil {
					db.log.Warn("replica catchup failed", "error", err)
				}
			}
		}
	}()
}

func (db *DB) stopReplicaPoller() {
	db.replicaMu.Lock()
	r := db.replica
	if r == nil || r.stopPoll == nil {
		db.replicaMu.Unlock()
		return
	}
	close(r.stopPoll)
	r.stopPoll = nil
	db.replicaMu.Unlock()
	r.pollWG.Wait() // no straggler catchup may land after promotion/close
}

// PromoteOptions fences promotion. The default final policy sync from the
// source is the normal path; a bundle is for when the primary is gone;
// MinPolicyVersion is the operator's fencing token — a replica that cannot
// prove it has seen a revocation must not start accepting reads as primary.
type PromoteOptions struct {
	MinPolicyVersion uint64
	BundleDir        string
	SkipSourceSync   bool // primary unreachable; bundle/min-version must carry the proof
	ActorID          uint64
	ActorName        string
}

// Promote turns a replica into a primary in place: sessions, prepared
// plans, and snapshots survive; data is deliberately NOT caught up (the
// lag is real, and the flagship test proves an authorized post-pause row
// stays absent); policy is brought current or promotion refuses.
func (db *DB) Promote(opts PromoteOptions) error {
	db.replicaMu.Lock()
	r := db.replica
	db.replicaMu.Unlock()
	if r == nil {
		return fmt.Errorf("engine: not a replica")
	}
	if err := db.checkPoison(); err != nil {
		return err
	}
	if opts.SkipSourceSync && opts.BundleDir == "" && opts.MinPolicyVersion == 0 {
		return fmt.Errorf("engine: skipping source sync requires a policy bundle or --min-policy-version proof")
	}
	db.stopReplicaPoller()
	// policyMu across sync through marker+replica=nil: a manual catchup
	// queued behind us rechecks replica state and refuses, instead of
	// importing old-primary grants onto reused IDs.
	db.policyMu.Lock()
	defer db.policyMu.Unlock()
	if !db.isReplica() {
		return fmt.Errorf("engine: not a replica")
	}
	var highSeq uint64
	highCounters := initialCounters()
	if opts.BundleDir != "" {
		bundle, contents, err := readBundle(opts.BundleDir)
		if err != nil {
			return err
		}
		if bundle.ClusterID != db.clusterID {
			return fmt.Errorf("engine: policy bundle is for cluster %s, not %s", bundle.ClusterID, db.clusterID)
		}
		highSeq, highCounters = bundle.DataSeq, bundle.Counters
		if bundle.SeqHigh != nil && bundle.DataSeq >= db.currentSeq() {
			data, _ := json.Marshal(bundle.SeqHigh)
			storage.WriteFileAtomic(filepath.Join(db.dir, fileSequences), data)
			db.seqMu.Lock()
			db.seqCache = map[uint64]*seqCacheEntry{}
			db.loadSequenceHighWaterLocked()
			db.seqMu.Unlock()
		}
		db.policyGate.Lock()
		_, err = db.applyPolicyRecords(contents)
		db.policyGate.Unlock()
		if err != nil {
			return err
		}
	} else if !opts.SkipSourceSync {
		if _, err := db.catchupPolicyLocked(); err != nil {
			return fmt.Errorf("engine: final policy sync before promotion failed: %w", err)
		}
		// Data high-water from the source WAL, without applying it: the
		// marker must stay ahead of every seq/ID the primary allocated,
		// including tables this replica never saw but policy still names.
		var err error
		if highSeq, highCounters, err = walHighWater(r.SourceDir); err != nil {
			return fmt.Errorf("engine: read source high-water before promotion: %w", err)
		}
		if err := db.mirrorSequences(r.SourceDir); err != nil {
			return fmt.Errorf("engine: mirror sequences before promotion: %w", err)
		}
	}
	if v := db.policy.Load().Version; v < opts.MinPolicyVersion {
		db.replicaMu.Lock()
		r.KnownStale = true
		db.replicaMu.Unlock()
		db.saveReplicaState()
		return fmt.Errorf("engine: refusing promotion: policy version %d is below required %d; this replica may not have seen a revocation",
			v, opts.MinPolicyVersion)
	}
	db.commitMu.Lock()
	defer db.commitMu.Unlock()
	if !db.isReplica() {
		return fmt.Errorf("engine: not a replica")
	}
	if err := db.checkPoison(); err != nil {
		return err
	}
	// Marker record: seq and counters past the source high-water and the
	// policy ID floor, promotion audit embedded, timeline fork explicit.
	db.mu.RLock()
	seq := max(db.seq, highSeq) + 1
	head := db.walHead
	counters := maxCounters(maxCounters(db.counters, highCounters), policyFloor(db.policy.Load().state))
	db.mu.RUnlock()
	policy := db.policy.Load()
	entry := AuditEntry{
		Source: fmt.Sprintf("data/%d/0", seq), TimeUnixMilli: db.nowMS(),
		PrincipalID: opts.ActorID, Principal: opts.ActorName,
		PolicyVersion: policy.Version, Kind: "promote", Outcome: "ok", DataSeq: seq,
	}
	rec := &walRecord{
		V: 1, Seq: seq, Prev: head, PolicyVersion: policy.Version,
		PolicyHead: policy.Head, TimeMS: db.nowMS(), Counters: counters,
		Audit: []AuditEntry{entry}, Note: "promote",
	}
	rec.Counters.NextRowID = max(rec.Counters.NextRowID, db.nextRowID.Load())
	newHead, err := db.appendWAL(rec)
	if err != nil {
		return err
	}
	db.mu.Lock()
	db.applyRecord(rec, newHead, nil)
	db.mu.Unlock()
	if err := db.groupSyncWAL(seq); err != nil {
		return err
	}
	if err := db.audit.append(entry, false); err != nil {
		return db.poisonWith(err)
	}
	if err := os.Remove(filepath.Join(db.dir, fileReplica)); err != nil {
		return err
	}
	if err := storage.SyncDir(db.dir); err != nil {
		return err
	}
	db.replicaMu.Lock()
	db.replica = nil
	db.replicaMu.Unlock()
	db.incarnation = newID()
	m, err := readManifest(db.dir)
	if err != nil {
		return err
	}
	m.Incarnation = db.incarnation
	data, _ := json.MarshalIndent(m, "", "  ")
	if err := storage.WriteFileAtomic(filepath.Join(db.dir, fileManifest), data); err != nil {
		return err
	}
	db.log.Info("replica promoted", "data_seq", seq, "policy_version", policy.Version)
	return nil
}

func (db *DB) sqlPromote(env *evalEnv) (types.Value, error) {
	if !env.actor.isSuper() {
		return types.Null, pgerr.New(pgerr.InsufficientPrivilege, "must be superuser to promote")
	}
	if !db.isReplica() {
		return types.Bool(false), nil // pg_promote on a primary: false, as PostgreSQL
	}
	err := db.Promote(PromoteOptions{ActorID: env.actor.principal.ID, ActorName: env.actor.principal.Name})
	if err != nil {
		return types.Null, pgerr.New(pgerr.ObjectNotInPrereqState, "%s", err)
	}
	return types.Bool(true), nil
}

func (db *DB) sqlReplicaCatchup(env *evalEnv, n *bound) (types.Value, error) {
	if !env.actor.isSuper() {
		return types.Null, pgerr.New(pgerr.InsufficientPrivilege, "must be superuser to control replication")
	}
	what := "all"
	if len(n.args) == 1 {
		v, err := env.eval(n.args[0])
		if err != nil {
			return types.Null, err
		}
		what = v.Text()
	}
	summary, err := db.ReplicaCatchup(what)
	if err != nil {
		return types.Null, pgerr.New(pgerr.ObjectNotInPrereqState, "%s", err)
	}
	return types.Text(summary), nil
}

// cloneDirectory copies a database's valid file prefixes into dest (which
// must not exist), with a fresh incarnation. The source may be live: each
// log is copied to its last valid frame, policy first so data in the copy
// is never ahead of policy in the copy.
func cloneDirectory(source, dest string, replica *replicaState) (*manifest, error) {
	m, err := readManifest(source)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(dest); err == nil {
		return nil, fmt.Errorf("engine: %s already exists", dest)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".privdb-clone-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	// Policy first, then data bounded by that policy, then audit.
	policyContents, _, policySet, err := readPolicyLog(filepath.Join(source, filePolicy))
	if err != nil {
		return nil, err
	}
	if err := copyPrefix(filepath.Join(source, filePolicy), filepath.Join(tmp, filePolicy), policyContents.ValidBytes); err != nil {
		return nil, err
	}
	walContents, err := storage.ReadLog(filepath.Join(source, fileWAL))
	if err != nil {
		return nil, err
	}
	if walContents.Tail == storage.TailCorrupt {
		return nil, fmt.Errorf("engine: source WAL has a corrupt final record; refusing to clone a silent prefix")
	}
	walBytes := walContents.ValidBytes
	var walSeq uint64
	if meta, _, err := loadCheckpoint(source, m.ClusterID); err == nil && meta != nil {
		walSeq = meta.Seq
	}
	watermark := durableWatermark(source)
	if watermark == 0 && walContents.ValidBytes > 0 {
		return nil, fmt.Errorf("engine: source has WAL data but no durable watermark; open the primary once to record it")
	}
	for _, rec := range walContents.Records {
		var r walRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return nil, err
		}
		if r.PolicyVersion > policySet.Version || r.Seq > watermark {
			walBytes = rec.Offset
			break
		}
		walSeq = max(walSeq, r.Seq)
	}
	if err := copyPrefix(filepath.Join(source, fileWAL), filepath.Join(tmp, fileWAL), walBytes); err != nil {
		return nil, err
	}
	auditContents, err := storage.ReadLog(filepath.Join(source, fileAudit))
	if err != nil {
		return nil, err
	}
	// Audit bounded to what was copied: a live source keeps committing,
	// and audit-ahead-of-data would refuse to open (witness check) or
	// collide with marker sources later.
	auditBytes := auditContents.ValidBytes
	for _, rec := range auditContents.Records {
		var r auditRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return nil, err
		}
		if r.Entry.DataSeq > walSeq || r.Entry.PolicyVersion > policySet.Version {
			auditBytes = rec.Offset
			break
		}
	}
	if err := copyPrefix(filepath.Join(source, fileAudit), filepath.Join(tmp, fileAudit), auditBytes); err != nil {
		return nil, err
	}
	// Checkpoint travels with the clone: after WAL truncation it is the
	// only copy of pre-suffix data.
	if meta, _, err := loadCheckpoint(source, m.ClusterID); err == nil && meta != nil &&
		meta.Seq <= walSeq && meta.PolicyVersion <= policySet.Version {
		if info, err := os.Stat(filepath.Join(source, fileCheckpoint)); err == nil {
			if err := copyPrefix(filepath.Join(source, fileCheckpoint), filepath.Join(tmp, fileCheckpoint), info.Size()); err != nil {
				return nil, err
			}
		}
	} // else: checkpoint newer than copied WAL/audit — discard, replay WAL
	if info, err := os.Stat(filepath.Join(source, fileSequences)); err == nil {
		if err := copyPrefix(filepath.Join(source, fileSequences), filepath.Join(tmp, fileSequences), info.Size()); err != nil {
			return nil, err
		}
	}
	secret, err := os.ReadFile(filepath.Join(source, fileSecret))
	if err != nil {
		return nil, err
	}
	if err := storage.WriteFileAtomic(filepath.Join(tmp, fileSecret), secret); err != nil {
		return nil, err
	}
	if replica != nil {
		// replica.json inside the clone, before rename: a crash must never
		// leave a stale clone that opens as a writable primary.
		data, _ := json.MarshalIndent(replica, "", "  ")
		if err := storage.WriteFileAtomic(filepath.Join(tmp, fileReplica), data); err != nil {
			return nil, err
		}
	}
	m.Incarnation = newID()
	data, _ := json.MarshalIndent(m, "", "  ")
	if err := storage.WriteFileAtomic(filepath.Join(tmp, fileManifest), data); err != nil {
		return nil, err
	}
	if err := storage.SyncDir(tmp); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return nil, err
	}
	return m, storage.SyncDir(filepath.Dir(dest))
}

// InitReplica clones a primary into a replica directory. No checkpoint is
// copied: the retained WAL is the truth, and the replica can checkpoint
// itself once open.
func InitReplica(source, dest string, manual bool) error {
	abs, err := filepath.Abs(source)
	if err != nil {
		return err
	}
	r := &replicaState{SourceDir: abs, Manual: manual, LastPolicySyncMS: time.Now().UnixMilli()}
	_, err = cloneDirectory(source, dest, r)
	return err
}

// policyFloor is the ID floor current policy imposes: every table and
// column ID policy still names must never be reissued, even if the data
// plane never saw that table (lagging replica, PITR, bundle restore).
func policyFloor(state *policyState) Counters {
	floor := initialCounters()
	for _, tp := range state.Tables {
		floor.NextTableID = max(floor.NextTableID, tp.TableID+1)
		for _, g := range tp.ColumnGrants {
			floor.NextColumnID = max(floor.NextColumnID, g.ColumnID+1)
		}
		for _, pol := range tp.Policies {
			for _, cols := range []map[string]uint64{pol.UsingCols, pol.CheckCols} {
				for _, id := range cols {
					floor.NextColumnID = max(floor.NextColumnID, id+1)
				}
			}
		}
	}
	return floor
}

// walHighWater reads a directory's WAL tail facts without applying anything:
// the seq and counters a promotion or restore must stay ahead of.
func walHighWater(dir string) (uint64, Counters, error) {
	contents, err := storage.ReadLog(filepath.Join(dir, fileWAL))
	if err != nil {
		return 0, initialCounters(), err
	}
	if contents.Tail == storage.TailCorrupt {
		return 0, initialCounters(), fmt.Errorf("engine: WAL in %s has a corrupt final record; high-water is unknowable", dir)
	}
	seq := uint64(0)
	counters := initialCounters()
	if m, err := readManifest(dir); err == nil {
		if meta, _, err := loadCheckpoint(dir, m.ClusterID); err == nil && meta != nil {
			seq = max(seq, meta.Seq)
			counters = maxCounters(counters, meta.Counters)
		}
	}
	watermark := durableWatermark(dir)
	if watermark == 0 && contents.ValidBytes > 0 {
		return 0, counters, fmt.Errorf("engine: %s has WAL data but no durable watermark; open it once to record one", dir)
	}
	for _, rec := range contents.Records {
		var r walRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return 0, counters, err
		}
		if r.Seq > watermark {
			continue // pending group-commit record: not durable, not shipped
		}
		seq = max(seq, r.Seq)
		counters = maxCounters(counters, r.Counters)
	}
	return seq, counters, nil
}

// mirrorSequences copies the source sequence high-waters whole-file
// (atomic rename on the source side; setval backwards is legal, so never
// max-merge) and drops local caches.
func (db *DB) mirrorSequences(source string) error {
	data, err := os.ReadFile(filepath.Join(source, fileSequences))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := storage.WriteFileAtomic(filepath.Join(db.dir, fileSequences), data); err != nil {
		return err
	}
	db.seqMu.Lock()
	defer db.seqMu.Unlock()
	db.seqCache = map[uint64]*seqCacheEntry{}
	return db.loadSequenceHighWaterLocked()
}
