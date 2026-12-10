// Package storage is privdb's durability substrate: CRC-framed append-only
// logs, atomic file replacement, directory sync, and the data-directory
// lock. It knows nothing about transactions or policies; callers own the
// meaning of payloads and the decision of what a damaged tail implies.
//
// Frame format (all logs, no exceptions), 24-byte binary header:
//
//	"PDP1" | uint16 format=1 | uint16 reserved | uint64 seq |
//	uint32 payload length | uint32 CRC32C(header[:20] + payload) | payload
//
// Payloads are JSON documents that carry their own format version and, for
// chained logs, the SHA-256 of the previous payload. One frame is one
// atomic unit — a committed transaction, one policy version, one audit
// record — written with a single Write and fsynced before the operation is
// acknowledged. That is the whole atomicity story: a crash leaves a prefix
// of whole frames plus at most one damaged tail.
//
// Damage classification is the subtle part. A corrupted length mid-file
// looks exactly like an incomplete tail, and truncating it would silently
// drop acknowledged records after it. So on the first bad frame the reader
// resync-scans for any later CRC-valid frame: found means mid-file
// corruption (fatal), none means the damage really is the tail.
package storage

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// MaxRecord bounds one frame. A transaction whose commit record would
// exceed it is rejected before anything is written, never split.
const MaxRecord = 64 << 20

const (
	frameHeaderSize = 24
	frameFormat     = 1
)

var frameMagic = []byte("PDP1")

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// TailState describes what follows the last valid frame.
type TailState int

const (
	// TailClean: the file ends exactly at a frame boundary.
	TailClean TailState = iota
	// TailTorn: a partial frame or zero-filled tail, with no valid frame
	// after it — a crash during the single Write of a record that was
	// therefore never acknowledged. Safe to truncate.
	TailTorn
	// TailCorrupt: a complete-but-CRC-bad or garbage final frame, with no
	// valid frame after it. Ambiguous: a torn write flushed at full
	// length, or rot in an acknowledged record. The data WAL truncates it
	// loudly; the policy log refuses to start, because guessing wrong
	// there revives revoked permissions.
	TailCorrupt
)

func (t TailState) String() string {
	switch t {
	case TailTorn:
		return "torn"
	case TailCorrupt:
		return "corrupt"
	}
	return "clean"
}

// Record is one valid frame.
type Record struct {
	Seq     uint64
	Offset  int64
	Payload []byte
}

// LogContents is a log (or log suffix) read back.
type LogContents struct {
	Records    []Record
	ValidBytes int64 // offset just past the last valid frame
	Tail       TailState
	TailBytes  int64
}

// CorruptionError is damage that cannot be a crash tail: a bad frame with a
// CRC-valid frame after it. Always fatal to the caller; privdb never skips
// a record and keeps going.
type CorruptionError struct {
	Path   string
	Offset int64
	Reason string
}

func (e *CorruptionError) Error() string {
	return fmt.Sprintf("storage: corrupt log %s at offset %d: %s", e.Path, e.Offset, e.Reason)
}

// ReadLog reads a whole log. A missing file is an empty clean log (first
// boot creates files lazily under the dir lock).
func ReadLog(path string) (*LogContents, error) { return ReadLogFrom(path, 0) }

// ReadLogFrom reads frames starting at offset (checkpoint WAL suffix,
// replica polling). The offset must be a frame boundary the caller recorded
// from an earlier validated read or checkpoint.
func ReadLogFrom(path string, offset int64) (*LogContents, error) {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		if offset == 0 {
			return &LogContents{}, nil
		}
		return nil, fmt.Errorf("storage: log %s missing but offset %d was recorded", path, offset)
	}
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("storage: stat %s: %w", path, err)
	}
	size := info.Size()
	if offset > size {
		return nil, &CorruptionError{path, offset,
			fmt.Sprintf("recorded offset beyond end of file (%d bytes)", size)}
	}
	out := &LogContents{}
	off := offset
	for off < size {
		rec, next, tail, err := readFrame(f, size, off)
		if err != nil {
			return nil, err
		}
		if tail != TailClean {
			// Damage here is only a tail if nothing valid follows it.
			later, err := findValidFrame(f, size, off+1)
			if err != nil {
				return nil, err
			}
			if later >= 0 {
				return nil, &CorruptionError{path, off,
					fmt.Sprintf("bad frame with a valid frame after it at %d", later)}
			}
			out.Tail = tail
			break
		}
		out.Records = append(out.Records, rec)
		off = next
	}
	out.ValidBytes = off
	out.TailBytes = size - off
	return out, nil
}

// readFrame parses one frame at off. tail != TailClean describes damage;
// the caller still has to prove nothing valid follows.
func readFrame(f *os.File, size, off int64) (Record, int64, TailState, error) {
	if size-off < frameHeaderSize {
		return Record{}, off, TailTorn, nil
	}
	header := make([]byte, frameHeaderSize)
	if _, err := f.ReadAt(header, off); err != nil {
		return Record{}, off, TailClean, fmt.Errorf("storage: read header at %d: %w", off, err)
	}
	if allZero(header) {
		zero, err := rangeIsZero(f, off, size)
		if err != nil {
			return Record{}, off, TailClean, err
		}
		if zero {
			return Record{}, off, TailTorn, nil
		}
		return Record{}, off, TailCorrupt, nil
	}
	n := binary.BigEndian.Uint32(header[16:])
	if !bytes.Equal(header[:4], frameMagic) ||
		binary.BigEndian.Uint16(header[4:]) != frameFormat ||
		n == 0 || n > MaxRecord {
		return Record{}, off, TailCorrupt, nil
	}
	if size-off < frameHeaderSize+int64(n) {
		return Record{}, off, TailTorn, nil
	}
	payload := make([]byte, n)
	if _, err := f.ReadAt(payload, off+frameHeaderSize); err != nil {
		return Record{}, off, TailClean, fmt.Errorf("storage: read payload at %d: %w", off, err)
	}
	if frameCRC(header, payload) != binary.BigEndian.Uint32(header[20:]) {
		return Record{}, off, TailCorrupt, nil
	}
	rec := Record{Seq: binary.BigEndian.Uint64(header[8:]), Offset: off, Payload: payload}
	return rec, off + frameHeaderSize + int64(n), TailClean, nil
}

func frameCRC(header, payload []byte) uint32 {
	c := crc32.Checksum(header[:20], castagnoli)
	return crc32.Update(c, castagnoli, payload)
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func rangeIsZero(f *os.File, off, size int64) (bool, error) {
	buf := make([]byte, 32<<10)
	for off < size {
		n, err := f.ReadAt(buf[:min(int64(len(buf)), size-off)], off)
		if err != nil && err != io.EOF {
			return false, fmt.Errorf("storage: scan tail: %w", err)
		}
		if !allZero(buf[:n]) {
			return false, nil
		}
		off += int64(n)
	}
	return true, nil
}

// findValidFrame resync-scans [from, size) for a CRC-valid frame, returning
// its offset or -1. Chunked with overlap so a huge damaged region is never
// loaded whole; candidates are proven by CRC, so magic bytes inside JSON
// payloads cannot produce a false positive in practice.
func findValidFrame(f *os.File, size, from int64) (int64, error) {
	const chunk = 1 << 20
	buf := make([]byte, chunk)
	for base := from; base < size; {
		n, err := f.ReadAt(buf[:min(int64(chunk), size-base)], base)
		if err != nil && err != io.EOF {
			return -1, fmt.Errorf("storage: resync scan: %w", err)
		}
		for i := 0; i+4 <= n; {
			j := bytes.Index(buf[i:n], frameMagic)
			if j < 0 {
				break
			}
			cand := base + int64(i+j)
			if _, _, tail, err := readFrame(f, size, cand); err == nil && tail == TailClean {
				return cand, nil
			}
			i += j + 1
		}
		if base+int64(n) >= size {
			break
		}
		base += int64(n) - 3 // overlap: magic may straddle the boundary
	}
	return -1, nil
}

// Frame wraps a payload for appending. Exported for tests that must build
// damaged files byte by byte.
func Frame(seq uint64, payload []byte) []byte {
	buf := make([]byte, frameHeaderSize+len(payload))
	copy(buf, frameMagic)
	binary.BigEndian.PutUint16(buf[4:], frameFormat)
	binary.BigEndian.PutUint64(buf[8:], seq)
	binary.BigEndian.PutUint32(buf[16:], uint32(len(payload)))
	copy(buf[frameHeaderSize:], payload)
	binary.BigEndian.PutUint32(buf[20:], frameCRC(buf, payload))
	return buf
}

// Log is an open append-only log. One writer, externally serialized: the
// engine holds its commit or policy mutex around Append, so frames from
// concurrent operations can never interleave.
type Log struct {
	// mu guards size/broken and serializes writes. SyncNow deliberately
	// does not hold it across fsync, so group-commit callers can append
	// the next batch while the previous one syncs.
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
	// Sync controls the fsync before Append returns. It exists so a server
	// can offer an explicit, loudly-documented --wal-sync=off; the default
	// everywhere is true.
	Sync bool
	// broken is set by the first failed append. A log with a hole in it
	// must never accept another record: that would turn a recoverable torn
	// tail into mid-file corruption. Recovery on restart is the only way back.
	broken error
}

// OpenLog opens path for append, first truncating it to validBytes (the
// caller's recovery decision) and fsyncing the truncation, so a damaged
// tail cannot reappear behind new records after another crash.
func OpenLog(path string, validBytes int64) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("storage: open log %s: %w", path, err)
	}
	if err := f.Truncate(validBytes); err != nil {
		f.Close()
		return nil, fmt.Errorf("storage: truncate %s to %d: %w", path, validBytes, err)
	}
	if _, err := f.Seek(validBytes, io.SeekStart); err != nil {
		f.Close()
		return nil, fmt.Errorf("storage: seek %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, fmt.Errorf("storage: sync %s: %w", path, err)
	}
	if err := SyncDir(filepath.Dir(path)); err != nil {
		f.Close()
		return nil, err
	}
	return &Log{path: path, f: f, size: validBytes, Sync: true}, nil
}

// Append writes one frame with a single Write and, unless Sync is off,
// fsyncs before returning. A failed or short write poisons nothing on disk
// that recovery will accept (CRC), but the caller must treat the operation
// as not committed and should stop the server: appending past a hole would
// turn a torn tail into mid-file corruption.
func (l *Log) Append(seq uint64, payload []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return l.broken
	}
	if len(payload) == 0 || len(payload) > MaxRecord {
		return fmt.Errorf("storage: record of %d bytes outside (0, %d]", len(payload), MaxRecord)
	}
	frame := Frame(seq, payload)
	n, err := l.f.Write(frame)
	l.size += int64(n)
	switch {
	case err != nil:
		l.broken = fmt.Errorf("storage: append %s: %w", l.path, err)
	case n != len(frame):
		l.broken = fmt.Errorf("storage: short append to %s: %d of %d bytes", l.path, n, len(frame))
	case l.Sync:
		if err := l.f.Sync(); err != nil {
			// The frame may or may not be durable; the operation was not
			// acknowledged, and no later record may be appended past it
			// in this process.
			l.broken = fmt.Errorf("storage: fsync %s: %w", l.path, err)
		}
	}
	return l.broken
}

// SyncNow fsyncs regardless of the Sync setting (audit group-sync, shutdown).
func (l *Log) SyncNow() error {
	l.mu.Lock()
	broken := l.broken
	l.mu.Unlock()
	if broken != nil {
		return broken
	}
	if err := l.f.Sync(); err != nil {
		l.mu.Lock()
		if l.broken == nil {
			l.broken = fmt.Errorf("storage: fsync %s: %w", l.path, err)
		}
		broken = l.broken
		l.mu.Unlock()
		return broken
	}
	return nil
}

// WriteRaw appends pre-framed bytes (audit interval-mode buffering). Same
// poisoning rules as Append.
func (l *Log) WriteRaw(frames []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return l.broken
	}
	n, err := l.f.Write(frames)
	l.size += int64(n)
	if err != nil || n != len(frames) {
		l.broken = fmt.Errorf("storage: append %s: %v", l.path, err)
		return l.broken
	}
	return nil
}

// Size is the current file size in bytes.
func (l *Log) Size() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.size
}

// Close syncs and closes.
func (l *Log) Close() error {
	if err := l.f.Sync(); err != nil {
		l.f.Close()
		return fmt.Errorf("storage: fsync %s: %w", l.path, err)
	}
	return l.f.Close()
}

// SyncDir fsyncs a directory so a creation or rename inside it survives a
// crash. Skipping this is the classic "file was synced, name was not" loss.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("storage: open dir %s: %w", dir, err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("storage: fsync dir %s: %w", dir, err)
	}
	return nil
}

// WriteFileAtomic replaces path with data via tmp file + fsync + rename +
// dir fsync. A crash leaves the old file or the new one, never a mixture;
// the tmp file may linger and is ignored by readers.
func WriteFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("storage: create %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("storage: write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("storage: fsync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("storage: close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("storage: rename %s -> %s: %w", tmp, path, err)
	}
	return SyncDir(filepath.Dir(path))
}
