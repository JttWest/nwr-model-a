package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/storage"
)

func quietOpts() Options { return Options{Logger: slog.New(slog.DiscardHandler)} }

func TestWALRedoAndCheckpoint(t *testing.T) {
	db, dir := newTestDB(t)
	_, app, _ := seedFixture(t, db)
	exec(t, app, "CREATE TABLE counter (id bigint PRIMARY KEY, n bigint); INSERT INTO counter VALUES (1, 0)")
	for range 5 {
		exec(t, app, "UPDATE counter SET n = n + 1")
	}
	if err := db.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	// Commits after the checkpoint survive via the WAL suffix; the counter
	// makes double-apply visible.
	for range 3 {
		exec(t, app, "UPDATE counter SET n = n + 1")
	}
	exec(t, app, "ALTER TABLE docs ADD COLUMN extra bigint DEFAULT 7")
	exec(t, app, "INSERT INTO docs (id, dept, title) VALUES (9, 'eng', 'post')")
	for range 2 { // restart twice: replay must be idempotent
		db = reopen(t, db, dir)
		alice := session(t, db, "alice")
		expectRows(t, alice, "SELECT id FROM docs ORDER BY id", "1", "2", "4", "9")
		app = session(t, db, "app")
		expectRows(t, app, "SELECT n FROM counter", "8")
		expectRows(t, app, "SELECT DISTINCT extra FROM docs", "7")
	}
	// Corrupt checkpoint falls back to the retained WAL.
	db.Close()
	path := filepath.Join(dir, fileCheckpoint)
	data, _ := os.ReadFile(path)
	data[len(data)/2] ^= 0xff
	os.WriteFile(path, data, 0o600)
	db, err := Open(dir, quietOpts())
	if err != nil {
		t.Fatalf("corrupt checkpoint should fall back: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	app = session(t, db, "app")
	expectRows(t, app, "SELECT n FROM counter", "8")
	// Counters not reused after recovery.
	exec(t, app, "INSERT INTO docs (id, dept) VALUES (10, 'eng')")
	expectRows(t, app, "SELECT count(*) FROM docs", "7")
}

// Deterministic corruption: what must refuse, what must truncate, and
// refused starts leave bytes identical.
func TestCorruptionMatrix(t *testing.T) {
	build := func(t *testing.T) string {
		db, dir := newTestDB(t)
		admin := session(t, db, "admin")
		exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v text)")
		exec(t, admin, "INSERT INTO t VALUES (1,'one')")
		exec(t, admin, "INSERT INTO t VALUES (2,'two')")
		exec(t, admin, "CREATE USER alice")
		exec(t, admin, "INSERT INTO t VALUES (3,'three')") // WAL record names policy v2
		db.Close()
		return dir
	}
	mutate := func(t *testing.T, dir, file string, fn func([]byte) []byte) []byte {
		path := filepath.Join(dir, file)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		out := fn(append([]byte(nil), data...))
		os.WriteFile(path, out, 0o600)
		return out
	}
	expectRefuse := func(t *testing.T, dir, file string, mutated []byte) {
		t.Helper()
		if _, err := Open(dir, quietOpts()); err == nil {
			t.Fatalf("Open succeeded on corrupted %s", file)
		}
		after, _ := os.ReadFile(filepath.Join(dir, file))
		if string(after) != string(mutated) {
			t.Fatalf("refused start modified %s", file)
		}
	}

	t.Run("torn WAL tail truncates", func(t *testing.T) {
		dir := build(t)
		// An unacknowledged torn write: partial frame after the last commit.
		// (Truncating an acknowledged record is refused by audit witnesses,
		// tested below.)
		mutate(t, dir, fileWAL, func(d []byte) []byte {
			return append(d, storage.Frame(99, []byte(`{"v":1,"seq":99}`))[:17]...)
		})
		db, err := Open(dir, quietOpts())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		admin := session(t, db, "admin")
		expectRows(t, admin, "SELECT id FROM t ORDER BY id", "1", "2", "3")
		// And the log continues cleanly (tail was truncated, not appended past).
		exec(t, admin, "INSERT INTO t VALUES (9,'nine')")
		db.Close()
		db, err = Open(dir, quietOpts())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		expectRows(t, session(t, db, "admin"), "SELECT id FROM t ORDER BY id", "1", "2", "3", "9")
	})
	t.Run("mid WAL bitflip refuses", func(t *testing.T) {
		dir := build(t)
		mutated := mutate(t, dir, fileWAL, func(d []byte) []byte { d[40] ^= 0xff; return d })
		expectRefuse(t, dir, fileWAL, mutated)
	})
	t.Run("corrupt policy tail refuses", func(t *testing.T) {
		dir := build(t)
		mutated := mutate(t, dir, filePolicy, func(d []byte) []byte { d[len(d)-3] ^= 0xff; return d })
		expectRefuse(t, dir, filePolicy, mutated)
	})
	t.Run("truncated acked WAL refuses", func(t *testing.T) {
		dir := build(t)
		mutate(t, dir, fileWAL, func(d []byte) []byte { return d[:len(d)-5] })
		if _, err := Open(dir, quietOpts()); err == nil {
			t.Fatal("audit-witnessed WAL truncation opened silently")
		}
	})
	t.Run("torn policy tail loses only unacked", func(t *testing.T) {
		db0, dir := newTestDB(t)
		admin0 := session(t, db0, "admin")
		exec(t, admin0, "CREATE TABLE t (id bigint PRIMARY KEY)")
		exec(t, admin0, "CREATE USER alice") // last thing: no WAL names v2
		db0.Close()
		mutate(t, dir, filePolicy, func(d []byte) []byte {
			return append(d, storage.Frame(99, []byte(`{"v":1}`))[:13]...)
		})
		db, err := Open(dir, quietOpts())
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, _, _, ok := db.PrincipalByName("alice"); !ok {
			t.Fatal("acknowledged policy change lost to a torn tail")
		}
	})
	t.Run("deleted policy log refuses", func(t *testing.T) {
		dir := build(t)
		os.Remove(filepath.Join(dir, filePolicy))
		if _, err := Open(dir, quietOpts()); err == nil {
			t.Fatal("missing policy log re-initialized default-allow")
		}
	})
	t.Run("data ahead of policy refuses", func(t *testing.T) {
		// Truncate policy to its first record while WAL records name later
		// versions: the WAL's policy binding catches the lost revocation.
		dir := build(t)
		contents, _ := storage.ReadLog(filepath.Join(dir, filePolicy))
		first := contents.Records[0]
		mutate(t, dir, filePolicy, func(d []byte) []byte {
			return d[:first.Offset+int64(len(storage.Frame(first.Seq, first.Payload)))]
		})
		if _, err := Open(dir, quietOpts()); err == nil ||
			!strings.Contains(err.Error(), "ahead of policy") {
			t.Fatalf("data ahead of policy: %v", err)
		}
	})
	t.Run("audit mid corruption refuses", func(t *testing.T) {
		dir := build(t)
		mutated := mutate(t, dir, fileAudit, func(d []byte) []byte { d[40] ^= 0xff; return d })
		expectRefuse(t, dir, fileAudit, mutated)
	})
	t.Run("second opener refused by flock", func(t *testing.T) {
		db, dir := newTestDB(t)
		_ = db
		if _, err := Open(dir, quietOpts()); err == nil {
			t.Fatal("second open on same directory succeeded")
		}
	})
}

// Audit chain recomputed independently from the documented format.
func TestAuditChainIndependent(t *testing.T) {
	db, dir := newTestDB(t)
	_, _, alice := seedFixture(t, db)
	exec(t, alice, "SELECT * FROM docs")
	db.Close()
	contents, err := storage.ReadLog(filepath.Join(dir, fileAudit))
	if err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("0", 64)
	for i, rec := range contents.Records {
		var r struct {
			Seq  uint64 `json:"seq"`
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(rec.Payload, &r); err != nil {
			t.Fatal(err)
		}
		if r.Seq != uint64(i+1) || r.Prev != head {
			t.Fatalf("chain broken at %d", i)
		}
		h := sha256.Sum256(rec.Payload)
		head = hex.EncodeToString(h[:])
	}
	// Tamper: flip a byte in a middle record's payload -> CRC or chain fails.
	path := filepath.Join(dir, fileAudit)
	data, _ := os.ReadFile(path)
	data[60] ^= 0x01
	os.WriteFile(path, data, 0o600)
	if _, err := VerifyDirectory(dir); err == nil {
		t.Fatal("tampered audit verified clean")
	}
}

// PITR and backup: historical data, current permissions, ID-reuse probe.
func TestPITRAndBackup(t *testing.T) {
	db, dir := newTestDB(t)
	_, app, alice := seedFixture(t, db)
	exec(t, app, "CREATE POLICY ops_too ON docs TO alice USING (dept = 'ops')")
	seqAtOps := db.Status().DataSeq
	exec(t, app, "INSERT INTO docs VALUES (5, 'eng', 'zeta', 50, 's5')")
	exec(t, app, "CREATE TABLE later (id bigint PRIMARY KEY)")
	exec(t, app, "GRANT SELECT ON later TO alice")
	laterID := db.latestCatalog().Tables["later"].ID
	exec(t, app, "DROP POLICY ops_too ON docs") // the revocation
	_ = alice
	db.Close()

	backupDir := filepath.Join(t.TempDir(), "backup")
	if _, err := Backup(dir, backupDir); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(t.TempDir(), "bundle")
	if err := ExportPolicyBundle(dir, bundleDir); err != nil {
		t.Fatal(err)
	}
	// PITR to before zeta/later/revocation, under current policy.
	restored := filepath.Join(t.TempDir(), "restored")
	if err := Restore(backupDir, restored, RestoreOptions{BundleDir: bundleDir, TargetSeq: seqAtOps}); err != nil {
		t.Fatal(err)
	}
	rdb, err := Open(restored, quietOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer rdb.Close()
	ralice, rapp := session(t, rdb, "alice"), session(t, rdb, "app")
	// Historical data (no row 5), current permissions (ops stays revoked).
	expectRows(t, ralice, "SELECT id FROM docs ORDER BY id", "1", "2", "4")
	expectRows(t, rapp, "SELECT count(*) FROM docs", "5")
	// ID-reuse probe: a new table must not reuse "later"'s ID and inherit
	// alice's grant on it.
	exec(t, rapp, "CREATE TABLE fresh (id bigint PRIMARY KEY, v text)")
	fresh := rdb.latestCatalog().Tables["fresh"]
	if fresh.ID <= laterID {
		t.Fatalf("table ID reused after PITR: fresh=%d later was %d", fresh.ID, laterID)
	}
	exec(t, rapp, "INSERT INTO fresh VALUES (1, 'secret')")
	mustErr(t, ralice, "SELECT * FROM fresh", "42501")

	// Restore refusals: no bundle and no explicit accept; stale bundle.
	if err := Restore(backupDir, filepath.Join(t.TempDir(), "x1"), RestoreOptions{}); err == nil {
		t.Fatal("restore without policy decision succeeded")
	}
	// A bundle from another cluster.
	other, otherDir := newTestDB(t)
	other.Close()
	otherBundle := filepath.Join(t.TempDir(), "other-bundle")
	if err := ExportPolicyBundle(otherDir, otherBundle); err != nil {
		t.Fatal(err)
	}
	if err := Restore(backupDir, filepath.Join(t.TempDir(), "x2"),
		RestoreOptions{BundleDir: otherBundle}); err == nil {
		t.Fatal("cross-cluster bundle accepted")
	}
	// Explicit accept works (fresh-machine trust, named).
	accepted := filepath.Join(t.TempDir(), "accepted")
	if err := Restore(backupDir, accepted, RestoreOptions{AcceptBackupPolicy: true}); err != nil {
		t.Fatal(err)
	}
	adb, err := Open(accepted, quietOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer adb.Close()
	expectRows(t, session(t, adb, "alice"), "SELECT id FROM docs ORDER BY id", "1", "2", "4", "5")
}

// Stale bundle: policy older than the backup must refuse.
func TestRestoreStaleBundle(t *testing.T) {
	db, dir := newTestDB(t)
	_, app, _ := seedFixture(t, db)
	staleBundle := filepath.Join(t.TempDir(), "stale")
	db.Close()
	if err := ExportPolicyBundle(dir, staleBundle); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir, quietOpts())
	if err != nil {
		t.Fatal(err)
	}
	app = session(t, db, "app")
	exec(t, app, "REVOKE DELETE ON docs FROM alice") // policy moves past the bundle
	db.Close()
	backupDir := filepath.Join(t.TempDir(), "backup")
	if _, err := Backup(dir, backupDir); err != nil {
		t.Fatal(err)
	}
	err = Restore(backupDir, filepath.Join(t.TempDir(), "x"), RestoreOptions{BundleDir: staleBundle})
	if err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("stale bundle: %v", err)
	}
}

func TestMissingAndEmptyLogsRefuse(t *testing.T) {
	build := func(t *testing.T) string {
		db, dir := newTestDB(t)
		admin := session(t, db, "admin")
		exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY); INSERT INTO t VALUES (1)")
		db.Close()
		return dir
	}
	for _, file := range []string{fileWAL, fileAudit, filePolicy} {
		dir := build(t)
		os.Remove(filepath.Join(dir, file))
		if _, err := Open(dir, quietOpts()); err == nil {
			t.Fatalf("deleted %s opened silently", file)
		}
		dir = build(t)
		os.WriteFile(filepath.Join(dir, file), nil, 0o600)
		if _, err := Open(dir, quietOpts()); err == nil {
			t.Fatalf("empty %s opened silently", file)
		}
	}
	// A genuinely empty database (no data commits) still opens.
	dir := filepath.Join(t.TempDir(), "db")
	if err := Init(dir, "admin", "pw", "postgres"); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dir, quietOpts())
	if err != nil {
		t.Fatalf("fresh database refused: %v", err)
	}
	db.Close()
}

// CRC-valid tampering: an attacker who recomputes frame CRCs is caught by
// the SHA-256 hash chain, in every log.
func TestCRCValidTamperCaughtByChain(t *testing.T) {
	for _, file := range []string{fileWAL, filePolicy, fileAudit} {
		t.Run(file, func(t *testing.T) {
			db, dir := newTestDB(t)
			admin := session(t, db, "admin")
			exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v text)")
			exec(t, admin, "INSERT INTO t VALUES (1, 'one')")
			exec(t, admin, "CREATE USER alice")
			exec(t, admin, "INSERT INTO t VALUES (2, 'two')")
			db.Close()
			path := filepath.Join(dir, file)
			contents, err := storage.ReadLog(path)
			if err != nil || len(contents.Records) < 2 {
				t.Fatalf("records %d %v", len(contents.Records), err)
			}
			// Rewrite the first record's payload slightly, reframe with a
			// correct CRC, keep the rest byte-identical.
			data, _ := os.ReadFile(path)
			first := contents.Records[0]
			payload := append([]byte(nil), first.Payload...)
			for i, c := range payload {
				if c == 'o' { // one -> 0ne-ish, still valid JSON-ish bytes
					payload[i] = '0'
					break
				}
			}
			frame := storage.Frame(first.Seq, payload)
			copy(data[first.Offset:], frame)
			os.WriteFile(path, data, 0o600)
			if _, err := Open(dir, quietOpts()); err == nil {
				t.Fatalf("CRC-valid tamper in %s opened clean", file)
			}
		})
	}
}

// Audit reconciliation: embedded write entries missing from audit.log are
// recovered at startup; the trail verifies afterwards.
func TestAuditReconciliation(t *testing.T) {
	db, dir := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY)")
	exec(t, admin, "INSERT INTO t VALUES (1)")
	before := len(db.AuditEntries())
	db.Close()
	// Drop the last audit record (crash between WAL fsync and audit append).
	path := filepath.Join(dir, fileAudit)
	contents, _ := storage.ReadLog(path)
	last := contents.Records[len(contents.Records)-1]
	os.Truncate(path, last.Offset)
	db, err := Open(dir, quietOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if got := len(db.AuditEntries()); got != before {
		t.Fatalf("audit entries %d, want %d reconciled", got, before)
	}
	recovered := false
	for _, e := range db.AuditEntries() {
		if e.Recovered {
			recovered = true
		}
	}
	if !recovered {
		t.Fatal("reconciled entry not marked recovered")
	}
	db.Close()
	if _, err := VerifyDirectory(dir); err != nil {
		t.Fatalf("verify after reconciliation: %v", err)
	}
}

func TestWALTruncation(t *testing.T) {
	db, dir := newTestDB(t)
	_, app, _ := seedFixture(t, db)
	for i := range 20 {
		exec(t, app, "UPDATE docs SET amount = amount + 1 WHERE id = 1")
		_ = i
	}
	if err := db.TruncateWAL(); err != nil {
		t.Fatal(err)
	}
	exec(t, app, "INSERT INTO docs VALUES (9,'eng','post-truncate',1,'s')")
	db = reopen(t, db, dir)
	alice := session(t, db, "alice")
	expectRows(t, alice, "SELECT id FROM docs ORDER BY id", "1", "2", "4", "9")
	// Backup/restore after truncation carries the checkpoint.
	db.Close()
	backupDir := filepath.Join(t.TempDir(), "backup")
	if _, err := Backup(dir, backupDir); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := Restore(backupDir, restored, RestoreOptions{AcceptBackupPolicy: true}); err != nil {
		t.Fatal(err)
	}
	rdb, err := Open(restored, quietOpts())
	if err != nil {
		t.Fatal(err)
	}
	defer rdb.Close()
	expectRows(t, session(t, rdb, "alice"), "SELECT id FROM docs ORDER BY id", "1", "2", "4", "9")
	// PITR before the checkpoint refuses explicitly.
	if err := Restore(backupDir, filepath.Join(t.TempDir(), "x"),
		RestoreOptions{AcceptBackupPolicy: true, TargetSeq: 1}); err == nil {
		t.Fatal("PITR before truncated checkpoint succeeded")
	}
	// Corrupt checkpoint + truncated WAL refuses, never a partial database.
	rdb.Close()
	path := filepath.Join(restored, fileCheckpoint)
	data, _ := os.ReadFile(path)
	data[len(data)/2] ^= 0xff
	os.WriteFile(path, data, 0o600)
	if _, err := Open(restored, quietOpts()); err == nil {
		t.Fatal("corrupt checkpoint with truncated WAL opened partial")
	}
}

// Round 3: truncation normal cases — empty suffix, regrowth past the old
// checkpoint offset, and a second truncation.
func TestWALTruncationRegrowth(t *testing.T) {
	db, dir := newTestDB(t)
	admin := session(t, db, "admin")
	exec(t, admin, "CREATE TABLE t (id bigint PRIMARY KEY, v text)")
	for i := range 50 {
		exec(t, admin, "INSERT INTO t VALUES ("+itoaTest(i)+", 'x')")
	}
	if err := db.TruncateWAL(); err != nil {
		t.Fatal(err)
	}
	// Empty WAL + checkpoint must reopen (CLI offline truncate shape).
	db = reopen(t, db, dir)
	admin = session(t, db, "admin")
	expectRows(t, admin, "SELECT count(*) FROM t", "50")
	// Regrow well past the pre-truncation checkpoint offset.
	for i := 50; i < 400; i++ {
		exec(t, admin, "INSERT INTO t VALUES ("+itoaTest(i)+", 'regrown-padding-padding')")
	}
	db = reopen(t, db, dir)
	admin = session(t, db, "admin")
	expectRows(t, admin, "SELECT count(*) FROM t", "400")
	if _, err := VerifyDirectory(dir); err != nil {
		t.Fatalf("verify after regrowth: %v", err)
	}
	// Second truncation.
	if err := db.TruncateWAL(); err != nil {
		t.Fatal(err)
	}
	exec(t, admin, "INSERT INTO t VALUES (999, 'after-second')")
	db = reopen(t, db, dir)
	expectRows(t, session(t, db, "admin"), "SELECT count(*) FROM t", "401")
	if _, err := VerifyDirectory(dir); err != nil {
		t.Fatalf("verify after second truncation: %v", err)
	}
}

func itoaTest(i int) string {
	return fmt.Sprint(i)
}
