package wire

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"log/slog"
	"net"
	"sync"

	"github.com/JttWest/nwr-model-a/internal/engine"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

// Options for a Server. Auth is "scram" (default) or "trust" — trust must
// be asked for by name and the CLI restricts it to loopback unless forced.
type Options struct {
	Addr      string
	Auth      string
	TLSConfig *tls.Config
	MaxConns  int
	Logger    *slog.Logger
}

type cancelEntry struct {
	secret int32
	mu     sync.Mutex
	cancel context.CancelFunc
	gen    uint64
}

// Server serves one DB over TCP.
type Server struct {
	db   *engine.DB
	opts Options
	log  *slog.Logger
	ln   net.Listener
	sem  chan struct{}
	wg   sync.WaitGroup

	connsMu  sync.Mutex
	conns    map[net.Conn]bool
	cancelMu sync.Mutex
	cancels  map[int32]*cancelEntry
}

func NewServer(db *engine.DB, opts Options) *Server {
	if opts.Auth == "" {
		opts.Auth = "scram"
	}
	if opts.MaxConns == 0 {
		opts.MaxConns = 100
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Server{
		db: db, opts: opts, log: opts.Logger,
		sem: make(chan struct{}, opts.MaxConns), cancels: map[int32]*cancelEntry{}, conns: map[net.Conn]bool{},
	}
}

// Listen binds the address (use 127.0.0.1:0 in tests, then Addr()).
func (s *Server) Listen() error {
	ln, err := net.Listen("tcp", s.opts.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	return nil
}

func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve accepts until Close. Each connection is one goroutine; the engine's
// locks are the concurrency control.
func (s *Server) Serve() error {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return err
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			tcp.SetNoDelay(true)
		}
		select {
		case s.sem <- struct{}{}:
		default:
			// FATAL 53300, then close: clients understand this, a silent
			// hangup they retry forever.
			w := &writer{w: bufio.NewWriter(conn)}
			w.sendError("FATAL", errTooManyConnections())
			w.flush()
			conn.Close()
			continue
		}
		s.connsMu.Lock()
		s.conns[conn] = true
		s.connsMu.Unlock()
		s.wg.Go(func() {
			defer func() {
				<-s.sem
				s.connsMu.Lock()
				delete(s.conns, conn)
				s.connsMu.Unlock()
			}()
			s.serveConn(conn)
		})
	}
}

func (s *Server) Close() error {
	err := s.ln.Close()
	s.connsMu.Lock()
	for conn := range s.conns {
		conn.Close() // idle connections must not hang shutdown
	}
	s.connsMu.Unlock()
	s.wg.Wait()
	return err
}

func errTooManyConnections() error {
	return pgerr.New(pgerr.TooManyConnections, "sorry, too many clients already")
}

func (s *Server) registerCancel(pid int32) *cancelEntry {
	var b [4]byte
	rand.Read(b[:])
	entry := &cancelEntry{secret: int32(binary.BigEndian.Uint32(b[:]))}
	s.cancelMu.Lock()
	s.cancels[pid] = entry
	s.cancelMu.Unlock()
	return entry
}

func (s *Server) unregisterCancel(pid int32) {
	s.cancelMu.Lock()
	delete(s.cancels, pid)
	s.cancelMu.Unlock()
}

// cancelRequest is silent on unknown pid/secret: no oracle.
func (s *Server) cancelRequest(pid, secret int32) {
	s.cancelMu.Lock()
	entry := s.cancels[pid]
	s.cancelMu.Unlock()
	if entry == nil || entry.secret != secret {
		return
	}
	entry.mu.Lock()
	if entry.cancel != nil {
		entry.cancel()
	}
	entry.mu.Unlock()
}

// stmtContext builds a statement context with timeout and cancel
// registration. The generation guard keeps a cancel that arrives while idle
// from killing the next statement.
func (s *Server) stmtContext(c *conn) (context.Context, func()) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout := c.session.StatementTimeout(); timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	entry := c.cancel
	entry.mu.Lock()
	entry.gen++
	gen := entry.gen
	entry.cancel = cancel
	entry.mu.Unlock()
	return ctx, func() {
		entry.mu.Lock()
		if entry.gen == gen {
			entry.cancel = nil
		}
		entry.mu.Unlock()
		cancel()
	}
}
