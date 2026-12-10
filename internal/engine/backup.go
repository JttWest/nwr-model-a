package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/JttWest/nwr-model-a/internal/storage"
)

// Backup and restore. A backup is a physical clone (unencrypted, SCRAM
// verifiers included — filesystem-trusted, stated in docs) plus a manifest
// recording exactly what it contains. Restore is where the privacy contract
// bites: data may go back to any seq, policy may not go back at all. The
// operator supplies a current policy bundle, or explicitly accepts the
// backup's policy on a fresh machine — the one trust assumption that cannot
// be engineered away, named instead of hidden.

type backupManifest struct {
	ClusterID     string   `json:"cluster_id"`
	DBName        string   `json:"db_name"`
	DataSeq       uint64   `json:"data_seq"`
	PolicyVersion uint64   `json:"policy_version"`
	PolicyHead    string   `json:"policy_head"`
	Counters      Counters `json:"counters"`
	CreatedMS     int64    `json:"created_ms"`
}

// Backup clones dir (live or not) into dest with a backup manifest.
func Backup(dir, dest string) (*backupManifest, error) {
	m, err := cloneDirectory(dir, dest, nil)
	if err != nil {
		return nil, err
	}
	_, _, policySet, err := readPolicyLog(filepath.Join(dest, filePolicy))
	if err != nil {
		return nil, err
	}
	walContents, err := storage.ReadLog(filepath.Join(dest, fileWAL))
	if err != nil {
		return nil, err
	}
	b := &backupManifest{
		ClusterID: m.ClusterID, DBName: m.DBName, PolicyVersion: policySet.Version,
		PolicyHead: policySet.Head, Counters: initialCounters(), CreatedMS: time.Now().UnixMilli(),
	}
	for _, rec := range walContents.Records {
		var r walRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return nil, err
		}
		b.DataSeq = r.Seq
		b.Counters = maxCounters(b.Counters, r.Counters)
	}
	if meta, _, err := loadCheckpoint(dest, m.ClusterID); err == nil && meta != nil {
		b.DataSeq = max(b.DataSeq, meta.Seq)
		b.Counters = maxCounters(b.Counters, meta.Counters)
	}
	data, _ := json.MarshalIndent(b, "", "  ")
	if err := storage.WriteFileAtomic(filepath.Join(dest, "backup.json"), data); err != nil {
		return nil, err
	}
	return b, nil
}

// RestoreOptions: exactly one of BundleDir / AcceptBackupPolicy.
type RestoreOptions struct {
	BundleDir          string
	AcceptBackupPolicy bool
	TargetSeq          uint64 // 0 = all data in the backup (PITR otherwise)
}

// Restore builds a new data directory from a backup. Data replays to
// TargetSeq; policy is the bundle's, whole. ID counters and seq are bumped
// past everything the source ever allocated — via a marker record — so a
// table created after PITR cannot reuse an ID a grant still names.
func Restore(backupDir, dest string, opts RestoreOptions) error {
	data, err := os.ReadFile(filepath.Join(backupDir, "backup.json"))
	if err != nil {
		return fmt.Errorf("engine: %s is not a privdb backup: %w", backupDir, err)
	}
	var b backupManifest
	if err := json.Unmarshal(data, &b); err != nil {
		return fmt.Errorf("engine: corrupt backup manifest: %w", err)
	}
	if (opts.BundleDir == "") == !opts.AcceptBackupPolicy {
		return fmt.Errorf("engine: restore requires exactly one of a current policy bundle or explicit --accept-backup-policy")
	}
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("engine: %s already exists", dest)
	}
	// Resolve policy first: refusal must leave no directory behind.
	policySource := filepath.Join(backupDir, filePolicy)
	highSeq, highCounters := b.DataSeq, b.Counters
	var bundleSeqHigh map[string]int64
	if opts.BundleDir != "" {
		bundle, contents, err := readBundle(opts.BundleDir)
		if err != nil {
			return err
		}
		if bundle.ClusterID != b.ClusterID {
			return fmt.Errorf("engine: policy bundle is for cluster %s, backup is %s", bundle.ClusterID, b.ClusterID)
		}
		if bundle.Version < b.PolicyVersion {
			return fmt.Errorf("engine: refusing restore: policy bundle version %d is older than the backup's %d; revoked permissions would revive",
				bundle.Version, b.PolicyVersion)
		}
		if b.PolicyVersion > 0 {
			atBackup := contents.Records[b.PolicyVersion-1]
			if hashPayload(atBackup.Payload) != b.PolicyHead {
				return fmt.Errorf("engine: policy bundle does not descend from the backup's policy history")
			}
		}
		policySource = filepath.Join(opts.BundleDir, filePolicy)
		if bundle.DataSeq >= b.DataSeq {
			bundleSeqHigh = bundle.SeqHigh
		}
		highSeq = max(highSeq, bundle.DataSeq)
		highCounters = maxCounters(highCounters, bundle.Counters)
	}
	policyContents, _, policySet, err := readPolicyLog(policySource)
	if err != nil {
		return err
	}
	walContents, err := storage.ReadLog(filepath.Join(backupDir, fileWAL))
	if err != nil {
		return err
	}
	if walContents.Tail != storage.TailClean {
		return fmt.Errorf("engine: backup WAL has a %s tail; refusing to restore a silent prefix", walContents.Tail)
	}
	if n := len(walContents.Records); n > 0 && walContents.Records[n-1].Seq > b.DataSeq {
		return fmt.Errorf("engine: backup WAL ends at seq %d, manifest says %d", walContents.Records[n-1].Seq, b.DataSeq)
	}
	target := opts.TargetSeq
	if target == 0 {
		target = b.DataSeq
	}
	if target > b.DataSeq {
		return fmt.Errorf("engine: PITR target seq %d is beyond backup data seq %d", target, b.DataSeq)
	}
	var walBytes int64
	var head string = genesisHash
	if meta, _, err := loadCheckpoint(backupDir, b.ClusterID); err == nil && meta != nil {
		head = meta.WALHead // truncated WAL: suffix chains from the checkpoint
	}
	for _, rec := range walContents.Records {
		var r walRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return err
		}
		if r.Seq > target {
			break
		}
		walBytes = rec.Offset + int64(len(storage.Frame(rec.Seq, rec.Payload)))
		head = hashPayload(rec.Payload)
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dest), ".privdb-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := copyPrefix(policySource, filepath.Join(tmp, filePolicy), policyContents.ValidBytes); err != nil {
		return err
	}
	if err := copyPrefix(filepath.Join(backupDir, fileWAL), filepath.Join(tmp, fileWAL), walBytes); err != nil {
		return err
	}
	auditContents, err := storage.ReadLog(filepath.Join(backupDir, fileAudit))
	if err != nil {
		return err
	}
	if err := copyPrefix(filepath.Join(backupDir, fileAudit), filepath.Join(tmp, fileAudit), auditContents.ValidBytes); err != nil {
		return err
	}
	if meta, _, err := loadCheckpoint(backupDir, b.ClusterID); err == nil && meta != nil {
		fullWAL := len(walContents.Records) > 0
		if fullWAL {
			var first walRecord
			fullWAL = json.Unmarshal(walContents.Records[0].Payload, &first) == nil && first.Prev == genesisHash
		}
		if target < meta.Seq && fullWAL {
			meta = nil // full WAL retained: checkpoint must not destroy PITR range
		} else if target < meta.Seq {
			return fmt.Errorf("engine: PITR target seq %d is before checkpoint seq %d; WAL was truncated", target, meta.Seq)
		}
		if meta != nil {
			if info, err := os.Stat(filepath.Join(backupDir, fileCheckpoint)); err == nil {
				if err := copyPrefix(filepath.Join(backupDir, fileCheckpoint), filepath.Join(tmp, fileCheckpoint), info.Size()); err != nil {
					return err
				}
			}
		}
	}
	if info, err := os.Stat(filepath.Join(backupDir, fileSequences)); err == nil {
		if err := copyPrefix(filepath.Join(backupDir, fileSequences), filepath.Join(tmp, fileSequences), info.Size()); err != nil {
			return err
		}
	}
	if bundleSeqHigh != nil {
		data, _ := json.Marshal(bundleSeqHigh)
		if err := storage.WriteFileAtomic(filepath.Join(tmp, fileSequences), data); err != nil {
			return err
		}
	}
	secret, err := os.ReadFile(filepath.Join(backupDir, fileSecret))
	if err != nil {
		return err
	}
	if err := storage.WriteFileAtomic(filepath.Join(tmp, fileSecret), secret); err != nil {
		return err
	}
	// Marker: seq and counters past everything the source ever reached.
	markerSeq := highSeq + 1
	entry := AuditEntry{
		Source: fmt.Sprintf("data/%d/0", markerSeq), TimeUnixMilli: time.Now().UnixMilli(),
		Principal: "restore", PolicyVersion: policySet.Version,
		Kind: "restore", Outcome: "ok", DataSeq: markerSeq,
	}
	rec := &walRecord{
		V: 1, Seq: markerSeq, Prev: head, PolicyVersion: policySet.Version,
		PolicyHead: policySet.Head, TimeMS: time.Now().UnixMilli(),
		Counters: maxCounters(highCounters, policyFloor(policySet.state)), Audit: []AuditEntry{entry},
		Note: fmt.Sprintf("restore to seq %d under policy version %d", target, policySet.Version),
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	wal, err := storage.OpenLog(filepath.Join(tmp, fileWAL), walBytes)
	if err != nil {
		return err
	}
	if err := wal.Append(markerSeq, payload); err != nil {
		wal.Close()
		return err
	}
	if err := wal.Close(); err != nil {
		return err
	}
	m := manifest{
		Format: 1, ClusterID: b.ClusterID, Incarnation: newID(),
		DBName: b.DBName, CreatedMS: time.Now().UnixMilli(),
	}
	manifestBytes, _ := json.MarshalIndent(m, "", "  ")
	if err := storage.WriteFileAtomic(filepath.Join(tmp, fileManifest), manifestBytes); err != nil {
		return err
	}
	if err := storage.SyncDir(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	return storage.SyncDir(filepath.Dir(dest))
}
