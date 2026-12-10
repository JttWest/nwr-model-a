package wire_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The CLI is a production path: init, sql, status, verify, audit, backup,
// bundle, restore, replica — through the real binary.
func TestCLISmoke(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	run := func(wantErr bool, args ...string) string {
		cmd := exec.Command(privdbBinary, args...)
		cmd.Env = append(os.Environ(), "PRIVDB_PASSWORD=admin-pw")
		out, err := cmd.CombinedOutput()
		if wantErr && err == nil {
			t.Fatalf("%v succeeded, want error:\n%s", args, out)
		}
		if !wantErr && err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run(false, "init", "--data-dir", dir, "--admin", "admin")
	out := run(false, "sql", "--data-dir", dir, "--user", "admin", "-c",
		"CREATE TABLE t (id bigint PRIMARY KEY, v text); INSERT INTO t VALUES (1,'one'); SELECT * FROM t")
	if !strings.Contains(out, "one") || !strings.Contains(out, "INSERT 0 1") {
		t.Fatalf("sql output:\n%s", out)
	}
	if out := run(false, "status", "--data-dir", dir); !strings.Contains(out, "policy version:") {
		t.Fatalf("status:\n%s", out)
	}
	run(false, "verify", "--data-dir", dir)
	run(false, "audit", "verify", "--data-dir", dir)
	if out := run(false, "audit", "show", "--data-dir", dir); strings.Contains(out, "one") {
		t.Fatalf("audit show leaks row value:\n%s", out)
	}
	run(false, "checkpoint", "--data-dir", dir)
	backup := filepath.Join(t.TempDir(), "backup")
	bundle := filepath.Join(t.TempDir(), "bundle")
	restored := filepath.Join(t.TempDir(), "restored")
	run(false, "backup", "--data-dir", dir, "--to", backup)
	run(false, "bundle", "--data-dir", dir, "--to", bundle)
	run(true, "restore", "--backup", backup, "--to", filepath.Join(t.TempDir(), "x"))
	run(false, "restore", "--backup", backup, "--to", restored, "--bundle", bundle)
	out = run(false, "sql", "--data-dir", restored, "--user", "admin", "-c", "SELECT v FROM t")
	if !strings.Contains(out, "one") {
		t.Fatalf("restored sql:\n%s", out)
	}
	replica := filepath.Join(t.TempDir(), "replica")
	run(false, "replica", "init", "--from", dir, "--to", replica, "--manual")
	run(false, "replica", "catchup", "--data-dir", replica)
	run(false, "replica", "promote", "--data-dir", replica)
	if out := run(false, "version"); !strings.Contains(out, "privdb") {
		t.Fatalf("version: %s", out)
	}
	run(true, "bench", "--audit-sync", "BOGUS")
}
