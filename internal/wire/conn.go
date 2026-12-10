package wire

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"

	"github.com/JttWest/nwr-model-a/internal/auth"
	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

type portal struct {
	prep          *engine.Prepared
	params        []types.Value
	resultFormats []int16
	result        *engine.Result
	offset        int
	done          bool
	policyVersion uint64
	txnGen        uint64
	spStack       []uint64
	spStamped     bool
}

type conn struct {
	server   *Server
	raw      net.Conn
	r        *bufio.Reader
	w        *writer
	session  *engine.Session
	cancel   *cancelEntry
	portals  map[string]*portal
	skipSync bool
	reported map[string]string
}

func (s *Server) serveConn(raw net.Conn) {
	defer raw.Close()
	defer func() {
		// Backstop: a panic on client input kills this connection, never
		// the server. (Depth caps handle what recover cannot.)
		if r := recover(); r != nil {
			s.log.Error("connection panic recovered", "panic", r)
		}
	}()
	c := &conn{
		server: s, raw: raw, r: bufio.NewReader(raw),
		w: &writer{w: bufio.NewWriter(raw)}, portals: map[string]*portal{},
		reported: map[string]string{},
	}
	raw.SetDeadline(time.Now().Add(60 * time.Second)) // auth timeout
	params, ok := c.startup()
	if !ok {
		return
	}
	if !c.authenticate(params) {
		return
	}
	raw.SetDeadline(time.Time{})
	defer s.unregisterCancel(c.session.BackendPID())
	c.messageLoop()
	// Connection loss rolls back any open transaction.
	c.session.RollbackAll()
}

func (c *conn) fatal(err error) {
	c.w.sendError("FATAL", err)
	c.w.flush()
}

// startup runs the pre-auth negotiation loop: GSS and SSL requests may both
// arrive (libpq prefer mode), cancel is a whole connection, then the
// startup message itself.
func (c *conn) startup() (map[string]string, bool) {
	sslDone := false
	for {
		var header [8]byte
		if _, err := io.ReadFull(c.r, header[:]); err != nil {
			return nil, false
		}
		length := int32(binary.BigEndian.Uint32(header[:]))
		code := int32(binary.BigEndian.Uint32(header[4:]))
		if length < 8 || length > maxStartupPacket {
			c.fatal(pgerr.New(pgerr.ProtocolViolation, "invalid startup packet length"))
			return nil, false
		}
		body := make([]byte, length-8)
		if _, err := io.ReadFull(c.r, body); err != nil {
			return nil, false
		}
		switch code {
		case codeGSS:
			c.raw.Write([]byte{'N'})
		case codeSSL:
			if sslDone {
				c.fatal(pgerr.New(pgerr.ProtocolViolation, "second SSLRequest"))
				return nil, false
			}
			sslDone = true
			if c.server.opts.TLSConfig == nil {
				c.raw.Write([]byte{'N'})
				continue
			}
			c.raw.Write([]byte{'S'})
			tlsConn := tls.Server(c.raw, c.server.opts.TLSConfig)
			if err := tlsConn.Handshake(); err != nil {
				return nil, false
			}
			c.raw = tlsConn
			c.r = bufio.NewReader(tlsConn)
			c.w = &writer{w: bufio.NewWriter(tlsConn)}
		case codeCancel:
			if len(body) == 8 {
				pid := int32(binary.BigEndian.Uint32(body))
				secret := int32(binary.BigEndian.Uint32(body[4:]))
				c.server.cancelRequest(pid, secret)
			}
			return nil, false // no response, ever
		default:
			if code>>16 != 3 {
				c.fatal(pgerr.New(pgerr.FeatureNotSupported,
					"unsupported frontend protocol %d.%d", code>>16, code&0xffff))
				return nil, false
			}
			params := map[string]string{}
			b := &buffer{data: body}
			for b.remaining() > 0 {
				key := b.cstring()
				if key == "" {
					break
				}
				params[key] = b.cstring()
			}
			if b.err != nil {
				c.fatal(pgerr.New(pgerr.ProtocolViolation, "malformed startup message"))
				return nil, false
			}
			if code&0xffff > 0 || hasPQKeys(params) {
				// NegotiateProtocolVersion: continue as 3.0.
				var unknown []string
				for k := range params {
					if strings.HasPrefix(k, "_pq_.") {
						unknown = append(unknown, k)
						delete(params, k)
					}
				}
				c.w.begin('v').int32(0).int32(int32(len(unknown)))
				for _, k := range unknown {
					c.w.cstring(k)
				}
				c.w.send()
				c.w.flush()
			}
			return params, true
		}
	}
}

func hasPQKeys(params map[string]string) bool {
	for k := range params {
		if strings.HasPrefix(k, "_pq_.") {
			return true
		}
	}
	return false
}

func (c *conn) authenticate(params map[string]string) bool {
	db := c.server.db
	if err := engine.ValidateStartup(params); err != nil {
		c.fatal(err)
		return false
	}
	user := params["user"]
	if user == "" {
		c.fatal(pgerr.New(pgerr.InvalidAuthorization, "no PostgreSQL user name specified in startup packet"))
		return false
	}
	if params["replication"] != "" && params["replication"] != "false" {
		c.fatal(pgerr.Unsupported("replication protocol connections"))
		return false
	}
	database := params["database"]
	if database == "" {
		database = user
	}
	if database != db.DBName() {
		c.fatal(pgerr.New("3D000", "database %q does not exist", database))
		return false
	}
	if enc := params["client_encoding"]; enc != "" &&
		!strings.EqualFold(enc, "UTF8") && !strings.EqualFold(enc, "UTF-8") {
		c.fatal(pgerr.Unsupported("client encoding " + enc + " (UTF8 only)"))
		return false
	}
	var principalID uint64
	if c.server.opts.Auth == "trust" {
		id, login, _, ok := db.PrincipalByName(user)
		if !ok {
			db.AuditAuth(user, 0, false)
			c.fatal(pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", user))
			return false
		}
		if !login {
			db.AuditAuth(user, id, false)
			c.fatal(pgerr.New(pgerr.InvalidAuthorization, "role %q is not permitted to log in", user))
			return false
		}
		principalID = id
	} else {
		id, ok := c.scramAuth(user)
		if !ok {
			return false
		}
		principalID = id
	}
	db.AuditAuth(user, principalID, true)
	c.session = db.NewSession(principalID, params)
	c.cancel = c.server.registerCancel(c.session.BackendPID())

	c.w.begin('R').int32(0).send() // AuthenticationOk
	c.sendParameterStatus(true)
	c.w.begin('K').int32(c.session.BackendPID()).int32(c.cancel.secret).send()
	c.ready()
	return c.w.flush() == nil
}

// scramAuth runs SASL SCRAM-SHA-256. Unknown and password-less users get a
// mock verifier: same messages, same failure, no enumeration oracle.
func (c *conn) scramAuth(user string) (uint64, bool) {
	db := c.server.db
	principalID, verifierText, real := db.Authenticate(user)
	var verifier *auth.Verifier
	if real {
		v, err := auth.ParseVerifier(verifierText)
		if err != nil {
			real = false
		} else {
			verifier = v
		}
	}
	if verifier == nil {
		verifier = auth.MockVerifier(db.Secret(), user)
	}
	fail := func() (uint64, bool) {
		db.AuditAuth(user, principalID, false)
		c.fatal(pgerr.New(pgerr.InvalidPassword, "password authentication failed for user %q", user))
		return 0, false
	}
	c.w.begin('R').int32(10).cstring("SCRAM-SHA-256").byte(0).send()
	if c.w.flush() != nil {
		return 0, false
	}
	server := auth.NewServer(verifier)
	typ, payload, err := readMessage(c.r)
	if err != nil || typ != 'p' {
		return fail()
	}
	b := &buffer{data: payload}
	if mech := b.cstring(); mech != "SCRAM-SHA-256" {
		return fail()
	}
	n := b.int32()
	var clientFirst []byte
	if n >= 0 {
		clientFirst = b.bytes(int(n))
	}
	if b.err != nil || len(clientFirst) == 0 {
		return fail()
	}
	serverFirst, err := server.ClientFirst(clientFirst)
	if err != nil {
		return fail()
	}
	c.w.begin('R').int32(11).bytes(serverFirst).send()
	if c.w.flush() != nil {
		return 0, false
	}
	typ, payload, err = readMessage(c.r)
	if err != nil || typ != 'p' {
		return fail()
	}
	serverFinal, ok, err := server.ClientFinal(payload)
	if err != nil || !ok || !real {
		return fail()
	}
	if _, login, _, _ := db.PrincipalByName(user); !login {
		db.AuditAuth(user, principalID, false)
		c.fatal(pgerr.New(pgerr.InvalidAuthorization, "role %q is not permitted to log in", user))
		return 0, false
	}
	c.w.begin('R').int32(12).bytes(serverFinal).send()
	return principalID, true
}

func (c *conn) sendParameterStatus(all bool) {
	for _, kv := range c.session.ParameterStatus() {
		if all || c.reported[kv[0]] != kv[1] {
			c.w.begin('S').cstring(kv[0]).cstring(kv[1]).send()
			c.reported[kv[0]] = kv[1]
		}
	}
}

func (c *conn) ready() {
	c.w.begin('Z').byte(c.session.TxnStatus()).send()
}
