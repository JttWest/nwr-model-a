package wire

import (
	"bytes"
	"context"
	"encoding/binary"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// COPY text format. CopyData boundaries are arbitrary — the stream is
// buffered and split on newlines, never assumed line-aligned.

func (c *conn) copyHeader(typ byte, format *engine.CopyFormat) {
	overall := byte(0)
	if format.Binary {
		overall = 1
	}
	c.w.begin(typ).byte(overall).int16(int16(format.Columns))
	for range format.Columns {
		c.w.int16(int16(overall))
	}
	c.w.send()
}

func (c *conn) sendCopyOut(res *engine.Result) {
	c.copyHeader('H', res.CopyOut)
	if res.CopyOut.Binary {
		c.w.begin('d').bytes(encodeCopyBinary(res.Rows)).send()
		c.w.begin('c').send()
		c.w.begin('C').cstring(res.Tag).send()
		return
	}
	for _, row := range res.Rows {
		c.w.begin('d').bytes(encodeCopyLine(row, res.CopyOut)).send()
	}
	c.w.begin('c').send()
	c.w.begin('C').cstring(res.Tag).send()
}

func encodeCopyLine(row []types.Value, format *engine.CopyFormat) []byte {
	parts := make([]string, len(row))
	for i, v := range row {
		if v.IsNull() {
			parts[i] = format.NullText
			continue
		}
		var b strings.Builder
		for _, ch := range []byte(v.Text()) {
			switch ch {
			case '\b':
				b.WriteString(`\b`)
			case '\f':
				b.WriteString(`\f`)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			case '\v':
				b.WriteString(`\v`)
			case '\\':
				b.WriteString(`\\`)
			default:
				if ch == format.Delimiter {
					b.WriteByte('\\')
				}
				b.WriteByte(ch)
			}
		}
		parts[i] = b.String()
	}
	return []byte(strings.Join(parts, string(format.Delimiter)) + "\n")
}

// decodeCopyLine splits one line into fields (nil = NULL).
func decodeCopyLine(line string, format *engine.CopyFormat) []*string {
	var fields []*string
	var raw strings.Builder
	flush := func() {
		s := raw.String()
		raw.Reset()
		if s == format.NullText {
			fields = append(fields, nil)
			return
		}
		unescaped := copyUnescape(s)
		fields = append(fields, &unescaped)
	}
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' && i+1 < len(line) {
			raw.WriteString(line[i : i+2])
			i++
			continue
		}
		if line[i] == format.Delimiter {
			flush()
			continue
		}
		raw.WriteByte(line[i])
	}
	flush()
	return fields
}

func copyUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'x':
			if i+2 < len(s) {
				if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(n))
					i += 2
					continue
				}
			}
			b.WriteByte(c)
		default:
			if c >= '0' && c <= '7' {
				j := i
				for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
					j++
				}
				n, _ := strconv.ParseUint(s[i:j], 8, 16)
				b.WriteByte(byte(n))
				i = j - 1
				continue
			}
			b.WriteByte(c)
		}
	}
	return b.String()
}

// copyIn runs COPY FROM STDIN. On any row error the stream is drained to
// CopyDone/CopyFAIL before the error is returned, so the connection never
// desyncs, and zero rows are staged.
func (c *conn) copyIn(ctx context.Context, st *sql.Copy) (*engine.Result, error) {
	copyIn, err := c.session.BeginCopyIn(ctx, st)
	if err != nil {
		return nil, err
	}
	c.copyHeader('G', copyIn.Format)
	if err := c.w.flush(); err != nil {
		return nil, err
	}
	var pending []byte
	var rowErr error
	totalBytes := 0
	if deadline, ok := ctx.Deadline(); ok {
		c.raw.SetReadDeadline(deadline)
		defer c.raw.SetReadDeadline(time.Time{})
	}
	ended := false // saw \. terminator
	process := func(line string) {
		if rowErr != nil || ended {
			return
		}
		if line == `\.` {
			ended = true
			return
		}
		fields := decodeCopyLine(line, copyIn.Format)
		for _, f := range fields {
			if f != nil && (!utf8.ValidString(*f) || strings.ContainsRune(*f, 0)) {
				rowErr = pgerr.New("22021", "invalid byte sequence for encoding UTF8")
				return
			}
		}
		rowErr = copyIn.AddRow(fields)
	}
	for {
		typ, payload, err := readMessage(c.r)
		if err != nil {
			if ctx.Err() != nil {
				err = pgerr.New(pgerr.QueryCanceled, "canceling statement due to statement timeout")
			}
			copyIn.Fail(err)
			return nil, err
		}
		switch typ {
		case 'd':
			totalBytes += len(payload)
			if totalBytes > 256<<20 {
				rowErr = pgerr.New("54000", "COPY input exceeds 256MB")
			}
			if ctx.Err() != nil {
				rowErr = pgerr.New(pgerr.QueryCanceled, "canceling statement due to statement timeout")
			}
			if rowErr == nil {
				pending = append(pending, payload...)
			} // past the cap/error: drain without buffering
			if copyIn.Format.Binary {
				break // parsed whole at CopyDone (byte-capped above)
			}
			for {
				i := bytes.IndexByte(pending, '\n')
				if i < 0 {
					break
				}
				process(strings.TrimSuffix(string(pending[:i]), "\r"))
				pending = pending[i+1:]
			}
			if len(pending) > 16<<20 {
				rowErr = pgerr.New("54000", "COPY line too long")
				pending = nil
			}
		case 'c':
			if copyIn.Format.Binary && rowErr == nil {
				rowErr = finishBinaryCopy(copyIn, pending)
				pending = nil
			}
			if len(pending) > 0 {
				process(strings.TrimSuffix(string(pending), "\r"))
			}
			if rowErr != nil {
				copyIn.Fail(rowErr)
				return nil, rowErr
			}
			return copyIn.Finish()
		case 'f':
			b := &buffer{data: payload}
			msg := b.cstring()
			err := pgerr.New(pgerr.QueryCanceled, "COPY from stdin failed: %s", msg)
			copyIn.Fail(err)
			return nil, err
		default:
			err := pgerr.New(pgerr.ProtocolViolation, "unexpected message %q during COPY", typ)
			copyIn.Fail(err)
			return nil, err
		}
	}
}

// Binary COPY (pgx CopyFrom speaks only this): PGCOPY header, then tuples
// of int16 field count + int32 length + binary value, -1 terminator.
var copyBinaryHeader = []byte("PGCOPY\n\xff\r\n\x00")

func encodeCopyBinary(rows [][]types.Value) []byte {
	out := append([]byte(nil), copyBinaryHeader...)
	out = binary.BigEndian.AppendUint32(out, 0) // flags
	out = binary.BigEndian.AppendUint32(out, 0) // header extension
	for _, row := range rows {
		out = binary.BigEndian.AppendUint16(out, uint16(len(row)))
		for _, v := range row {
			if v.IsNull() {
				out = binary.BigEndian.AppendUint32(out, 0xffffffff)
				continue
			}
			data := encodeValue(v, 1)
			out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
			out = append(out, data...)
		}
	}
	return binary.BigEndian.AppendUint16(out, 0xffff)
}

// decodeCopyBinary parses complete tuples from buf, returning rows and the
// unconsumed remainder. Header must be consumed by the caller first.
func decodeCopyBinary(buf []byte, format *engine.CopyFormat) ([][]types.Value, []byte, bool, error) {
	var rows [][]types.Value
	for {
		if len(buf) < 2 {
			return rows, buf, false, nil
		}
		n := int(int16(binary.BigEndian.Uint16(buf)))
		if n == -1 {
			return rows, buf[2:], true, nil
		}
		if n < 0 || n != format.Columns {
			return rows, buf, false, pgerr.New("22P04", "binary COPY field count %d, want %d", n, format.Columns)
		}
		pos := 2
		row := make([]types.Value, n)
		complete := true
		for i := range n {
			if len(buf) < pos+4 {
				complete = false
				break
			}
			length := int32(binary.BigEndian.Uint32(buf[pos:]))
			pos += 4
			if length == -1 {
				row[i] = types.Null
				continue
			}
			if length < 0 {
				return rows, buf, false, pgerr.New("22P04", "binary COPY field length %d", length)
			}
			if len(buf) < pos+int(length) {
				complete = false
				break
			}
			v, err := decodeParam(buf[pos:pos+int(length)], 1, format.Types[i])
			if err != nil {
				return rows, buf, false, err
			}
			row[i] = v
			pos += int(length)
		}
		if !complete {
			return rows, buf, false, nil
		}
		rows = append(rows, row)
		buf = buf[pos:]
	}
}

func finishBinaryCopy(copyIn *engine.CopyIn, buf []byte) error {
	if len(buf) < len(copyBinaryHeader)+8 || string(buf[:len(copyBinaryHeader)]) != string(copyBinaryHeader) {
		return pgerr.New("22P04", "binary COPY header missing")
	}
	buf = buf[len(copyBinaryHeader):]
	ext := int(binary.BigEndian.Uint32(buf[4:]))
	if len(buf) < 8+ext {
		return pgerr.New("22P04", "binary COPY header truncated")
	}
	if flags := binary.BigEndian.Uint32(buf); flags != 0 {
		return pgerr.New("22P04", "binary COPY flags %d not supported", flags)
	}
	rows, rest, done, err := decodeCopyBinary(buf[8+ext:], copyIn.Format)
	if err != nil {
		return err
	}
	if !done || len(rest) > 0 {
		return pgerr.New("22P04", "binary COPY stream truncated or trailing garbage")
	}
	for _, row := range rows {
		if err := copyIn.AddValues(row); err != nil {
			return err
		}
	}
	return nil
}
