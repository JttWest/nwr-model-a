package storage

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeLog(t *testing.T, records ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "x.log")
	l, err := OpenLog(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range records {
		if err := l.Append(uint64(i+1), []byte(r)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func mutate(t *testing.T, path string, fn func([]byte) []byte) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, fn(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadLogRoundTrip(t *testing.T) {
	path := writeLog(t, `{"a":1}`, `{"b":2}`, `{"c":3}`)
	got, err := ReadLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Records) != 3 || got.Tail != TailClean || got.TailBytes != 0 {
		t.Fatalf("got %d records tail=%v tailBytes=%d", len(got.Records), got.Tail, got.TailBytes)
	}
	if string(got.Records[1].Payload) != `{"b":2}` {
		t.Fatalf("record 1 = %s", got.Records[1].Payload)
	}
	if got, err := ReadLog(filepath.Join(t.TempDir(), "missing")); err != nil || len(got.Records) != 0 {
		t.Fatalf("missing file: %v %v", got, err)
	}
}

// Every truncation point of the final frame must read as a torn tail with
// the earlier records intact — this is the crash-during-commit shape.
func TestTornTailEveryOffset(t *testing.T) {
	full := writeLog(t, "first-record", "second-record-payload")
	data, _ := os.ReadFile(full)
	firstFrame := int64(len(Frame(1, []byte("first-record"))))
	for cut := firstFrame + 1; cut < int64(len(data)); cut++ {
		path := filepath.Join(t.TempDir(), "x.log")
		os.WriteFile(path, data[:cut], 0o600)
		got, err := ReadLog(path)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if len(got.Records) != 1 || got.Tail != TailTorn || got.ValidBytes != firstFrame {
			t.Fatalf("cut %d: %d records tail=%v valid=%d", cut, len(got.Records), got.Tail, got.ValidBytes)
		}
	}
}

func TestZeroTailIsTorn(t *testing.T) {
	path := writeLog(t, "one")
	mutate(t, path, func(d []byte) []byte { return append(d, make([]byte, 4096)...) })
	got, err := ReadLog(path)
	if err != nil || len(got.Records) != 1 || got.Tail != TailTorn {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCorruptFinalFrameVsMidFile(t *testing.T) {
	// Bit flip in the last record: ambiguous corrupt tail, caller decides.
	path := writeLog(t, "one", "two", "three")
	mutate(t, path, func(d []byte) []byte { d[len(d)-1] ^= 0xff; return d })
	got, err := ReadLog(path)
	if err != nil || len(got.Records) != 2 || got.Tail != TailCorrupt {
		t.Fatalf("final flip: %+v %v", got, err)
	}
	// Bit flip with records after it: never a crash shape, always fatal.
	path = writeLog(t, "one", "two", "three")
	mutate(t, path, func(d []byte) []byte { d[25] ^= 0xff; return d })
	_, err = ReadLog(path)
	var cerr *CorruptionError
	if !errors.As(err, &cerr) {
		t.Fatalf("mid flip: err = %v, want CorruptionError", err)
	}
	// Garbage with nothing valid after it is a corrupt tail (caller
	// decides); garbage with a valid frame after it is fatal corruption.
	// This is the corrupted-length-mid-file case: without the resync scan
	// it would look like a torn tail and drop acknowledged records.
	path = writeLog(t, "one")
	mutate(t, path, func(d []byte) []byte { return append(d, []byte("garbagegarbagegarbagegarbage")...) })
	got, err = ReadLog(path)
	if err != nil || got.Tail != TailCorrupt || len(got.Records) != 1 {
		t.Fatalf("garbage tail: %+v %v", got, err)
	}
	path = writeLog(t, "one", "two", "three")
	mutate(t, path, func(d []byte) []byte {
		second := len(Frame(1, []byte("one")))
		d[second+19] ^= 0xff // corrupt second frame's length
		return d
	})
	if _, err := ReadLog(path); !errors.As(err, &cerr) {
		t.Fatalf("corrupt length mid-file: err = %v, want CorruptionError", err)
	}
	// Suffix reads (checkpoint / replica polling) start at a boundary.
	path = writeLog(t, "one", "two", "three")
	got, err = ReadLogFrom(path, int64(len(Frame(1, []byte("one")))))
	if err != nil || len(got.Records) != 2 || got.Records[0].Seq != 2 {
		t.Fatalf("suffix: %+v %v", got, err)
	}
}

func TestTruncateAndContinue(t *testing.T) {
	path := writeLog(t, "one", "two")
	mutate(t, path, func(d []byte) []byte { return d[:len(d)-2] }) // torn second
	got, err := ReadLog(path)
	if err != nil || got.Tail != TailTorn {
		t.Fatal(got, err)
	}
	l, err := OpenLog(path, got.ValidBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Append(3, []byte("three")); err != nil {
		t.Fatal(err)
	}
	l.Close()
	got, err = ReadLog(path)
	if err != nil || len(got.Records) != 2 || string(got.Records[1].Payload) != "three" || got.Tail != TailClean {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestOversizeRecordRejectedNotBroken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	l, _ := OpenLog(path, 0)
	defer l.Close()
	if err := l.Append(1, make([]byte, MaxRecord+1)); err == nil {
		t.Fatal("oversize append succeeded")
	}
	if err := l.Append(1, []byte("still works")); err != nil {
		t.Fatalf("log poisoned by a rejected (unwritten) record: %v", err)
	}
}

func TestDirLockExcludesSecondHolder(t *testing.T) {
	dir := t.TempDir()
	a, err := LockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// flock is per open-file-description, so a second holder in this same
	// process is excluded exactly as another process would be.
	if _, err := LockDir(dir); err == nil {
		t.Fatal("second lock succeeded")
	}
	a.Unlock()
	b, err := LockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	b.Unlock()
}

func TestWriteFileAtomic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checkpoint.json")
	if err := WriteFileAtomic(path, []byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("v2-longer")); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "v2-longer" {
		t.Fatalf("got %s", data)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("tmp file lingered after success")
	}
}
