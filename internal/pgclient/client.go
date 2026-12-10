// Package pgclient is a small PostgreSQL v3 client for privdb's tests,
// benchmarks, and CLI shell. It is not a driver and not evidence of libpq
// compatibility — the golden-bytes wire tests, hand-encoded from the
// protocol spec, are that evidence. This client exists so everything else
// can talk to a real server over a real socket.
package pgclient

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"github.com/JttWest/nwr-model-a/internal/auth"
)

type Field struct {
	Name   string
	OID    uint32
	Format int16
}

// Result is one statement outcome. Rows are raw column bytes (nil = NULL);
// Text renders them for assertions.
type Result struct {
	Fields    []Field
	Rows      [][][]byte
	Tag       string
	Notices   []string
	CopyData  []byte
	Suspended bool
	Empty     bool
}

func (r *Result) Text() []string {
	var out []string
	for _, row := range r.Rows {
		line := ""
		for i, col := range row {
			if i > 0 {
				line += "|"
			}
			if col == nil {
				line += "<null>"
			} else {
				line += string(col)
			}
		}
		out = append(out, line)
	}
	return out
}

// Error is an ErrorResponse.
type Error struct {
	Severity, Code, Message, Detail string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

type Client struct {
	conn   net.Conn
	r      *bufio.Reader
	w      *bufio.Writer
	Params map[string]string
	PID    int32
	Secret int32
	Status byte
	// Raw, when set, records every byte received (canary-leak tests check
	// raw wire bytes, not parsed rows).
	Raw *[]byte
}

type message struct {
	typ     byte
	payload []byte
}

func (c *Client) readMessage() (message, error) {
	var header [5]byte
	if _, err := io.ReadFull(c.r, header[:]); err != nil {
		return message{}, err
	}
	length := int32(binary.BigEndian.Uint32(header[1:]))
	if length < 4 || length > 256<<20 {
		return message{}, fmt.Errorf("pgclient: bad message length %d", length)
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(c.r, payload); err != nil {
		return message{}, err
	}
	if c.Raw != nil {
		*c.Raw = append(*c.Raw, header[:]...)
		*c.Raw = append(*c.Raw, payload...)
	}
	return message{header[0], payload}, nil
}

type buf struct {
	data []byte
	pos  int
}

func (b *buf) byte() byte { c := b.data[b.pos]; b.pos++; return c }
func (b *buf) int16() int16 {
	v := int16(binary.BigEndian.Uint16(b.data[b.pos:]))
	b.pos += 2
	return v
}
func (b *buf) int32() int32 {
	v := int32(binary.BigEndian.Uint32(b.data[b.pos:]))
	b.pos += 4
	return v
}
func (b *buf) cstring() string {
	start := b.pos
	for b.pos < len(b.data) && b.data[b.pos] != 0 {
		b.pos++
	}
	s := string(b.data[start:b.pos])
	b.pos++
	return s
}

func (c *Client) send(typ byte, payload []byte) {
	var header [5]byte
	header[0] = typ
	binary.BigEndian.PutUint32(header[1:], uint32(len(payload)+4))
	c.w.Write(header[:])
	c.w.Write(payload)
}

type builder struct{ data []byte }

func (b *builder) byte(c byte) *builder { b.data = append(b.data, c); return b }
func (b *builder) int16(v int16) *builder {
	b.data = binary.BigEndian.AppendUint16(b.data, uint16(v))
	return b
}
func (b *builder) int32(v int32) *builder {
	b.data = binary.BigEndian.AppendUint32(b.data, uint32(v))
	return b
}
func (b *builder) cstring(s string) *builder {
	b.data = append(b.data, s...)
	b.data = append(b.data, 0)
	return b
}
func (b *builder) bytes(p []byte) *builder { b.data = append(b.data, p...); return b }

// Dial connects and authenticates (SCRAM when password is set, trust when
// the server offers no SASL).
func Dial(addr, user, password, database string) (*Client, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
	}
	c := &Client{conn: conn, r: bufio.NewReader(conn), w: bufio.NewWriter(conn),
		Params: map[string]string{}, Status: 'I'}
	// Startup message (no type byte).
	body := &builder{}
	body.int32(196608).cstring("user").cstring(user).cstring("database").cstring(database).
		cstring("client_encoding").cstring("UTF8").cstring("application_name").cstring("privdb").byte(0)
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body.data)+4))
	c.w.Write(header[:])
	c.w.Write(body.data)
	c.w.Flush()

	scram := auth.NewClient(password)
	for {
		msg, err := c.readMessage()
		if err != nil {
			conn.Close()
			return nil, err
		}
		b := &buf{data: msg.payload}
		switch msg.typ {
		case 'R':
			switch b.int32() {
			case 0: // ok
			case 10: // SASL
				first, err := scram.First()
				if err != nil {
					return nil, err
				}
				p := &builder{}
				p.cstring("SCRAM-SHA-256").int32(int32(len(first))).bytes(first)
				c.send('p', p.data)
				c.w.Flush()
			case 11: // SASLContinue
				final, err := scram.Final(msg.payload[4:])
				if err != nil {
					return nil, err
				}
				c.send('p', final)
				c.w.Flush()
			case 12: // SASLFinal
				if err := scram.VerifyServer(msg.payload[4:]); err != nil {
					return nil, err
				}
			default:
				return nil, fmt.Errorf("pgclient: unsupported auth method")
			}
		case 'S':
			c.Params[b.cstring()] = b.cstring()
		case 'K':
			c.PID, c.Secret = b.int32(), b.int32()
		case 'E':
			conn.Close()
			return nil, parseError(msg.payload)
		case 'N':
		case 'Z':
			c.Status = b.byte()
			return c, nil
		}
	}
}

func parseError(payload []byte) *Error {
	e := &Error{}
	b := &buf{data: payload}
	for {
		code := b.byte()
		if code == 0 {
			return e
		}
		v := b.cstring()
		switch code {
		case 'S':
			e.Severity = v
		case 'C':
			e.Code = v
		case 'M':
			e.Message = v
		case 'D':
			e.Detail = v
		}
	}
}

func (c *Client) Close() error {
	c.send('X', nil)
	c.w.Flush()
	return c.conn.Close()
}

// readUntilReady collects results until ReadyForQuery.
func (c *Client) readUntilReady() ([]*Result, error) {
	var results []*Result
	current := &Result{}
	var firstErr error
	flush := func() {
		results = append(results, current)
		current = &Result{}
	}
	for {
		msg, err := c.readMessage()
		if err != nil {
			return results, err
		}
		b := &buf{data: msg.payload}
		switch msg.typ {
		case 'T':
			n := int(b.int16())
			current.Fields = nil
			for range n {
				name := b.cstring()
				b.int32()
				b.int16()
				oid := uint32(b.int32())
				b.int16()
				b.int32()
				format := b.int16()
				current.Fields = append(current.Fields, Field{name, oid, format})
			}
		case 'D':
			n := int(b.int16())
			row := make([][]byte, n)
			for i := range n {
				if length := b.int32(); length >= 0 {
					row[i] = append([]byte(nil), b.data[b.pos:b.pos+int(length)]...)
					b.pos += int(length)
				}
			}
			current.Rows = append(current.Rows, row)
		case 'C':
			current.Tag = b.cstring()
			flush()
		case 'I':
			current.Empty = true
			flush()
		case 's':
			current.Suspended = true
			flush()
		case 'H', 'G':
			// Copy header; data follows for H.
		case 'd':
			current.CopyData = append(current.CopyData, msg.payload...)
		case 'c':
		case 'N':
			current.Notices = append(current.Notices, parseError(msg.payload).Message)
		case 'S':
			c.Params[b.cstring()] = b.cstring()
		case 'E':
			if firstErr == nil {
				firstErr = parseError(msg.payload)
			}
		case '1', '2', '3', 'n', 't':
			// Handled by specific callers via readRaw; ignore here.
			current.Notices = append(current.Notices, string(msg.typ))
		case 'Z':
			c.Status = b.byte()
			return results, firstErr
		}
	}
}

// Simple runs a simple-query string (possibly several statements).
func (c *Client) Simple(src string) ([]*Result, error) {
	c.send('Q', (&builder{}).cstring(src).data)
	c.w.Flush()
	return c.readUntilReady()
}

// Query runs SQL and returns the last result.
func (c *Client) Query(src string) (*Result, error) {
	results, err := c.Simple(src)
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return &Result{}, nil
	}
	return results[len(results)-1], nil
}

func (c *Client) Sync() error {
	c.send('S', nil)
	c.w.Flush()
	_, err := c.readUntilReady()
	return err
}

// Prepare parses a named (or unnamed) statement and syncs.
func (c *Client) Prepare(name, query string, oids []uint32) error {
	p := &builder{}
	p.cstring(name).cstring(query).int16(int16(len(oids)))
	for _, oid := range oids {
		p.int32(int32(oid))
	}
	c.send('P', p.data)
	c.send('S', nil)
	c.w.Flush()
	_, err := c.readUntilReady()
	return err
}

// DescribeStatement returns parameter OIDs and result fields (nil = NoData).
func (c *Client) DescribeStatement(name string) ([]uint32, []Field, error) {
	c.send('D', (&builder{}).byte('S').cstring(name).data)
	c.send('S', nil)
	c.w.Flush()
	var oids []uint32
	var fields []Field
	for {
		msg, err := c.readMessage()
		if err != nil {
			return nil, nil, err
		}
		b := &buf{data: msg.payload}
		switch msg.typ {
		case 't':
			for range int(b.int16()) {
				oids = append(oids, uint32(b.int32()))
			}
		case 'T':
			for range int(b.int16()) {
				name := b.cstring()
				b.int32()
				b.int16()
				oid := uint32(b.int32())
				b.int16()
				b.int32()
				fields = append(fields, Field{name, oid, b.int16()})
			}
		case 'E':
			err := parseError(msg.payload)
			c.readUntilReady()
			return nil, nil, err
		case 'Z':
			c.Status = b.byte()
			return oids, fields, nil
		}
	}
}

// BindRaw binds parameters without syncing; Execute syncs.
func (c *Client) BindRaw(portal, stmt string, params [][]byte, formats, resultFormats []int16) {
	p := &builder{}
	p.cstring(portal).cstring(stmt).int16(int16(len(formats)))
	for _, f := range formats {
		p.int16(f)
	}
	p.int16(int16(len(params)))
	for _, param := range params {
		if param == nil {
			p.int32(-1)
		} else {
			p.int32(int32(len(param))).bytes(param)
		}
	}
	p.int16(int16(len(resultFormats)))
	for _, f := range resultFormats {
		p.int16(f)
	}
	c.send('B', p.data)
}

// Bind binds text parameters (nil = NULL).
func (c *Client) Bind(portal, stmt string, params []*string) {
	raw := make([][]byte, len(params))
	for i, p := range params {
		if p != nil {
			raw[i] = []byte(*p)
		}
	}
	c.BindRaw(portal, stmt, raw, nil, nil)
}

// Execute runs a portal with an optional row limit, then syncs.
func (c *Client) Execute(portal string, maxRows int32) (*Result, error) {
	c.send('E', (&builder{}).cstring(portal).int32(maxRows).data)
	c.send('S', nil)
	c.w.Flush()
	results, err := c.readUntilReady()
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return &Result{}, nil
	}
	return results[len(results)-1], nil
}

// QueryParams prepares (unnamed), binds, and executes in one cycle.
func (c *Client) QueryParams(query string, params []*string) (*Result, error) {
	p := &builder{}
	p.cstring("").cstring(query).int16(0)
	c.send('P', p.data)
	c.Bind("", "", params)
	return c.Execute("", 0)
}

// CopyIn runs COPY FROM STDIN with the given text-format data.
func (c *Client) CopyIn(src string, data []byte) (*Result, error) {
	c.send('Q', (&builder{}).cstring(src).data)
	c.w.Flush()
	msg, err := c.readMessage()
	if err != nil {
		return nil, err
	}
	if msg.typ == 'E' {
		err := parseError(msg.payload)
		c.readUntilReady()
		return nil, err
	}
	if msg.typ != 'G' {
		return nil, fmt.Errorf("pgclient: expected CopyInResponse, got %q", msg.typ)
	}
	// Send in odd-sized chunks: boundaries must not matter.
	for len(data) > 0 {
		n := min(len(data), 7)
		c.send('d', data[:n])
		data = data[n:]
	}
	c.send('c', nil)
	c.w.Flush()
	results, err := c.readUntilReady()
	if err != nil {
		return nil, err
	}
	if len(results) == 0 {
		return &Result{}, nil
	}
	return results[len(results)-1], nil
}

// Str is a text parameter helper.
func Str(s string) *string { return &s }
