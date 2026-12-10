package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/JttWest/nwr-model-a/internal/storage"
)

// AuditEntry is one audited outcome. What is *not* here is the design: no
// SQL text, no literals, no parameters, no row values, no error messages
// (which embed literals), no hidden-row counts. Rows is the authorized
// count the caller actually saw or changed; denials record 0.
type AuditEntry struct {
	// Source is the deterministic ID of an entry embedded in a WAL or
	// policy record ("data/42/0", "policy/7"), "" for direct entries
	// (reads, denials, auth). Reconciliation dedups on it.
	Source        string   `json:"source,omitempty"`
	TimeUnixMilli int64    `json:"time_ms"`
	PrincipalID   uint64   `json:"principal_id"`
	Principal     string   `json:"principal"`
	PolicyVersion uint64   `json:"policy_version"`
	Kind          string   `json:"kind"` // select, insert, update, delete, copy_to, ddl, policy, auth, ...
	Tables        []uint64 `json:"tables,omitempty"`
	Rows          int64    `json:"rows"`
	Outcome       string   `json:"outcome"` // ok, denied, error
	Code          string   `json:"code,omitempty"`
	Bypass        bool     `json:"bypass,omitempty"` // superuser bypassed grants/RLS
	DataSeq       uint64   `json:"data_seq,omitempty"`
	Recovered     bool     `json:"recovered,omitempty"` // materialized at startup
}

type auditRecord struct {
	V     int        `json:"v"`
	Seq   uint64     `json:"seq"`
	Prev  string     `json:"prev"`
	Entry AuditEntry `json:"entry"`
}

func hashPayload(payload []byte) string {
	h := sha256.Sum256(payload)
	return hex.EncodeToString(h[:])
}

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// auditLog is the materialized audit trail. Write/policy entries are born
// inside WAL/policy records (durable with the operation, reconciled here at
// startup if a crash intervened); reads and denials are appended directly
// and group-fsynced before the client sees bytes, unless the operator
// explicitly chose interval sync with its stated loss window.
//
// The hash chain is tamper-evident against naive edits given an anchored
// head; it is not keyed, so a writer with filesystem access can rechain.
// Docs state this; nobody here claims tamper-proof.
type auditLog struct {
	mu       sync.Mutex
	log      *storage.Log
	seq      uint64
	head     string
	entries  []AuditEntry
	syncMode string // "always" | "interval"
	waiters  []chan error
	buf      []byte // interval mode: framed entries awaiting the flusher
	flushMu  sync.Mutex
	sources  map[string]bool
	onError  func(error) error
	syncing  bool
	stop     chan struct{}
	done     chan struct{}
}

func (a *auditLog) append(entry AuditEntry, durable bool) error {
	a.mu.Lock()
	a.seq++
	rec := auditRecord{V: 1, Seq: a.seq, Prev: a.head, Entry: entry}
	payload, err := json.Marshal(rec)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	if a.syncMode == "interval" {
		// Buffered: the flusher writes and fsyncs every interval. The
		// stated loss window is that interval, for read audit only.
		a.buf = append(a.buf, storage.Frame(a.seq, payload)...)
		a.head = hashPayload(payload)
		a.entries = append(a.entries, entry)
		if entry.Source != "" {
			if a.sources == nil {
				a.sources = map[string]bool{}
			}
			a.sources[entry.Source] = true
		}
		a.mu.Unlock()
		return nil
	}
	if err := a.log.Append(a.seq, payload); err != nil {
		a.mu.Unlock()
		return err
	}
	a.head = hashPayload(payload)
	a.entries = append(a.entries, entry)
	if entry.Source != "" {
		if a.sources == nil {
			a.sources = map[string]bool{}
		}
		a.sources[entry.Source] = true
	}
	if !durable {
		a.mu.Unlock()
		return nil
	}
	// Group fsync: queue behind an in-flight sync, or become the syncer
	// and keep syncing while waiters accumulate during each fsync.
	if a.syncing {
		ch := make(chan error, 1)
		a.waiters = append(a.waiters, ch)
		a.mu.Unlock()
		return <-ch
	}
	a.syncing = true
	var mine error
	first := true
	for {
		// One fsync covers exactly the batch appended before it started;
		// waiters who arrive during it wait for the next round, never get
		// told success early.
		batch := a.waiters
		a.waiters = nil
		a.mu.Unlock()
		err := a.log.SyncNow()
		a.mu.Lock()
		for _, ch := range batch {
			ch <- err
		}
		if first {
			mine, first = err, false
		}
		if len(a.waiters) == 0 || err != nil {
			for _, ch := range a.waiters {
				ch <- err
			}
			a.waiters = nil
			a.syncing = false
			a.mu.Unlock()
			return mine
		}
	}
}

func (a *auditLog) startIntervalSync(d time.Duration) {
	a.stop = make(chan struct{})
	a.done = make(chan struct{})
	go func() {
		defer close(a.done)
		t := time.NewTicker(d)
		defer t.Stop()
		for {
			select {
			case <-a.stop:
				return
			case <-t.C:
				a.flush() // failure surfaces on next append (poisoned log)
			}
		}
	}()
}

// flush writes buffered interval-mode entries and fsyncs.
func (a *auditLog) flush() error {
	a.flushMu.Lock()
	defer a.flushMu.Unlock()
	a.mu.Lock()
	buf := a.buf
	a.mu.Unlock()
	if len(buf) > 0 {
		if err := a.log.WriteRaw(buf); err != nil {
			if a.onError != nil {
				a.onError(err) // buf retained; DB poisoned, reads stop
			}
			return err
		}
		a.mu.Lock()
		a.buf = a.buf[len(buf):]
		a.mu.Unlock()
	}
	if err := a.log.SyncNow(); err != nil && a.onError != nil {
		a.onError(err)
		return err
	}
	return nil
}

// appendNew appends an embedded entry unless its Source is already present
// (clone audit may already carry entries catchup delivers again).
func (a *auditLog) appendNew(entry AuditEntry) error {
	if entry.Source != "" {
		a.mu.Lock()
		present := a.sources[entry.Source]
		a.mu.Unlock()
		if present {
			return nil
		}
	}
	return a.append(entry, false)
}

func (a *auditLog) close() error {
	if a.stop != nil {
		close(a.stop)
		<-a.done
	}
	if err := a.flush(); err != nil {
		a.log.Close()
		return err
	}
	return a.log.Close()
}

func (a *auditLog) snapshot() []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AuditEntry(nil), a.entries...)
}

// parseAuditLog validates the chain and returns entries plus head/seq.
// It is also the verifier `privdb audit verify` uses; tests recompute the
// chain independently from the documented format.
func parseAuditLog(contents *storage.LogContents) ([]AuditEntry, uint64, string, error) {
	head := genesisHash
	var seq uint64
	var entries []AuditEntry
	for _, rec := range contents.Records {
		var r auditRecord
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			return nil, 0, "", fmt.Errorf("engine: audit record at offset %d: %w", rec.Offset, err)
		}
		if r.V != 1 || r.Seq != seq+1 || rec.Seq != r.Seq || r.Prev != head {
			return nil, 0, "", fmt.Errorf("engine: audit chain broken at offset %d (seq %d)", rec.Offset, r.Seq)
		}
		head = hashPayload(rec.Payload)
		seq = r.Seq
		entries = append(entries, r.Entry)
	}
	return entries, seq, head, nil
}
