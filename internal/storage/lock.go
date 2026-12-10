package storage

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// DirLock is an advisory exclusive lock on a data directory. Two servers on
// one directory would interleave WAL frames from divergent in-memory states;
// the lock makes that a startup error instead of silent corruption. The OS
// releases it when the process dies, so a crashed server never wedges the
// directory.
type DirLock struct {
	f *os.File
}

// LockDir takes the lock or fails immediately (never blocks: a second
// server should say so, not queue up behind the first).
func LockDir(dir string) (*DirLock, error) {
	path := filepath.Join(dir, "privdb.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("storage: open lock %s: %w", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("storage: data directory %s is in use by another privdb process", dir)
	}
	// Record the owner for the operator; the flock, not this text, is truth.
	if err := f.Truncate(0); err == nil {
		fmt.Fprintf(f, "pid %d\n", os.Getpid())
	}
	return &DirLock{f: f}, nil
}

// Unlock releases the lock.
func (l *DirLock) Unlock() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	cerr := l.f.Close()
	l.f = nil
	if err != nil {
		return err
	}
	return cerr
}
