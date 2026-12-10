// Package wire is the PostgreSQL v3 frontend/backend protocol: startup
// negotiation (GSS, SSL, cancel), SCRAM-SHA-256 or explicit trust, simple
// and extended query, COPY, portals with row limits, and exact
// CommandComplete tags and SQLSTATEs. It owns bytes and connection state
// only — every semantic decision is the engine's.
package wire

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

const (
	maxStartupPacket = 10000
	maxMessage       = 64 << 20
	protocolV3       = 196608
	codeCancel       = 80877102
	codeSSL          = 80877103
	codeGSS          = 80877104
)

// buffer is a message payload reader with sticky errors.
type buffer struct {
	data []byte
	pos  int
	err  error
}

func (b *buffer) remaining() int { return len(b.data) - b.pos }

func (b *buffer) byte() byte {
	if b.err != nil || b.remaining() < 1 {
		b.err = fmt.Errorf("wire: short message")
		return 0
	}
	c := b.data[b.pos]
	b.pos++
	return c
}

func (b *buffer) int16() int16 {
	if b.err != nil || b.remaining() < 2 {
		b.err = fmt.Errorf("wire: short message")
		return 0
	}
	v := int16(binary.BigEndian.Uint16(b.data[b.pos:]))
	b.pos += 2
	return v
}

func (b *buffer) int32() int32 {
	if b.err != nil || b.remaining() < 4 {
		b.err = fmt.Errorf("wire: short message")
		return 0
	}
	v := int32(binary.BigEndian.Uint32(b.data[b.pos:]))
	b.pos += 4
	return v
}

func (b *buffer) cstring() string {
	if b.err != nil {
		return ""
	}
	start := b.pos
	for b.pos < len(b.data) && b.data[b.pos] != 0 {
		b.pos++
	}
	if b.pos >= len(b.data) {
		b.err = fmt.Errorf("wire: unterminated string")
		return ""
	}
	s := string(b.data[start:b.pos])
	b.pos++
	return s
}

func (b *buffer) bytes(n int) []byte {
	if b.err != nil || n < 0 || b.remaining() < n {
		b.err = fmt.Errorf("wire: short message")
		return nil
	}
	out := b.data[b.pos : b.pos+n]
	b.pos += n
	return out
}

// writer builds backend messages into a buffered connection.
type writer struct {
	w   *bufio.Writer
	buf []byte
	typ byte
}

func (w *writer) begin(typ byte) *writer {
	w.typ = typ
	w.buf = w.buf[:0]
	return w
}

func (w *writer) byte(c byte) *writer { w.buf = append(w.buf, c); return w }
func (w *writer) int16(v int16) *writer {
	w.buf = binary.BigEndian.AppendUint16(w.buf, uint16(v))
	return w
}
func (w *writer) int32(v int32) *writer {
	w.buf = binary.BigEndian.AppendUint32(w.buf, uint32(v))
	return w
}
func (w *writer) cstring(s string) *writer {
	w.buf = append(w.buf, s...)
	w.buf = append(w.buf, 0)
	return w
}
func (w *writer) bytes(b []byte) *writer { w.buf = append(w.buf, b...); return w }

func (w *writer) send() {
	var header [5]byte
	header[0] = w.typ
	binary.BigEndian.PutUint32(header[1:], uint32(len(w.buf)+4))
	w.w.Write(header[:])
	w.w.Write(w.buf)
}

func (w *writer) flush() error { return w.w.Flush() }

// readMessage reads one frontend message. Framing violations are fatal to
// the connection (there is no resync); the caller closes.
func readMessage(r *bufio.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	length := int32(binary.BigEndian.Uint32(header[1:]))
	if length < 4 || length > maxMessage {
		return 0, nil, fmt.Errorf("wire: invalid message length %d", length)
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return header[0], payload, nil
}

// decodeParam converts a Bind parameter. Text and binary for the core
// types; binary ints accept 2/4/8 bytes and floats 4/8, because declared
// OIDs collapse widths onto bigint/double.
func decodeParam(data []byte, format int16, typ types.Type) (types.Value, error) {
	if typ == types.TypeText || typ == types.TypeUnknown || format == 0 {
		if !utf8.Valid(data) || strings.ContainsRune(string(data), 0) {
			return types.Null, pgerr.New("22021", "invalid byte sequence for encoding UTF8")
		}
	}
	if format == 0 {
		if typ == types.TypeUnknown {
			typ = types.TypeText
		}
		return types.ParseText(string(data), typ)
	}
	if format != 1 {
		return types.Null, pgerr.New(pgerr.ProtocolViolation, "unknown format code %d", format)
	}
	switch typ {
	case types.TypeBool:
		if len(data) != 1 {
			return types.Null, pgerr.New(pgerr.ProtocolViolation, "binary boolean must be 1 byte")
		}
		return types.Bool(data[0] != 0), nil
	case types.TypeInt:
		switch len(data) {
		case 2:
			return types.Int(int64(int16(binary.BigEndian.Uint16(data)))), nil
		case 4:
			return types.Int(int64(int32(binary.BigEndian.Uint32(data)))), nil
		case 8:
			return types.Int(int64(binary.BigEndian.Uint64(data))), nil
		}
		return types.Null, pgerr.New(pgerr.ProtocolViolation, "binary integer must be 2, 4, or 8 bytes")
	case types.TypeFloat:
		var f float64
		switch len(data) {
		case 4:
			f = float64(math.Float32frombits(binary.BigEndian.Uint32(data)))
		case 8:
			f = math.Float64frombits(binary.BigEndian.Uint64(data))
		default:
			return types.Null, pgerr.New(pgerr.ProtocolViolation, "binary float must be 4 or 8 bytes")
		}
		return types.CheckFinite(f)
	case types.TypeTimestamp:
		if len(data) != 8 {
			return types.Null, pgerr.New(pgerr.ProtocolViolation, "binary timestamp must be 8 bytes")
		}
		return types.Timestamp(int64(binary.BigEndian.Uint64(data)) + types.PGEpochMicros), nil
	case types.TypeInterval:
		if len(data) != 16 {
			return types.Null, pgerr.New(pgerr.ProtocolViolation, "binary interval must be 16 bytes")
		}
		micros := int64(binary.BigEndian.Uint64(data))
		days := int64(int32(binary.BigEndian.Uint32(data[8:])))
		months := int32(binary.BigEndian.Uint32(data[12:]))
		return types.Value{Kind: types.KindInterval, I: micros + days*86400e6, Months: months}, nil
	default:
		return types.Text(string(data)), nil
	}
}

// encodeValue renders a result value in text or binary format.
func encodeValue(v types.Value, format int16) []byte {
	if format == 0 {
		return []byte(v.Text())
	}
	switch v.Kind {
	case types.KindBool:
		if v.B {
			return []byte{1}
		}
		return []byte{0}
	case types.KindInt:
		return binary.BigEndian.AppendUint64(nil, uint64(v.I))
	case types.KindFloat:
		return binary.BigEndian.AppendUint64(nil, math.Float64bits(v.F))
	case types.KindTimestamp:
		return binary.BigEndian.AppendUint64(nil, uint64(v.I-types.PGEpochMicros))
	case types.KindInterval:
		out := binary.BigEndian.AppendUint64(nil, uint64(v.I%(86400e6)))
		out = binary.BigEndian.AppendUint32(out, uint32(int32(v.I/(86400e6))))
		return binary.BigEndian.AppendUint32(out, uint32(v.Months))
	default:
		return []byte(v.S)
	}
}

// errorFields writes an ErrorResponse/NoticeResponse body.
func (w *writer) errorFields(severity string, e *pgerr.Error) {
	w.byte('S').cstring(severity)
	w.byte('V').cstring(severity)
	w.byte('C').cstring(e.Code)
	w.byte('M').cstring(e.Message)
	if e.Detail != "" {
		w.byte('D').cstring(e.Detail)
	}
	if e.Hint != "" {
		w.byte('H').cstring(e.Hint)
	}
	if e.Pos > 0 {
		w.byte('P').cstring(fmt.Sprint(e.Pos))
	}
	w.byte(0)
}

func (w *writer) sendError(severity string, err error) {
	e := pgerr.As(err)
	if e == nil {
		e = pgerr.New(pgerr.InternalError, "%s", err)
	}
	w.begin('E')
	w.errorFields(severity, e)
	w.send()
}

func (w *writer) sendNotice(severity, code, message string) {
	w.begin('N')
	w.errorFields(severity, &pgerr.Error{Code: code, Message: message})
	w.send()
}
