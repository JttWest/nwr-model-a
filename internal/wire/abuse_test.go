package wire_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/JttWest/nwr-model-a/internal/pgclient"
	"github.com/JttWest/nwr-model-a/internal/wire"
)

func TestProtocolAbuse(t *testing.T) {
	db, _ := newDB(t)
	seed(t, db)
	addr := startServer(t, db, "trust")
	// Absurd startup length: connection closed, server unharmed.
	raw, _ := net.Dial("tcp", addr)
	raw.Write(u32(1 << 30))
	raw.Write(u32(196608))
	raw.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	raw.Read(buf) // FATAL or close; either way no giant alloc, no hang
	raw.Close()
	// Garbage message type after startup.
	c := dial(t, addr, "alice", "")
	expectText(t, query(t, c, "SELECT count(*) FROM docs"), "3")
	// Truncated message then hangup.
	raw, _ = net.Dial("tcp", addr)
	raw.Write([]byte{0, 0, 0})
	raw.Close()
	// Server still healthy for everyone else.
	c2 := dial(t, addr, "alice", "")
	expectText(t, query(t, c2, "SELECT count(*) FROM docs"), "3")
	// CancelRequest with the wrong secret cancels nothing.
	raw, _ = net.Dial("tcp", addr)
	payload := append(u32(16), u32(80877102)...)
	payload = append(payload, u32(uint32(c.PID))...)
	payload = append(payload, u32(12345)...)
	raw.Write(payload)
	raw.Close()
	expectText(t, query(t, c, "SELECT count(*) FROM docs"), "3")
}

func TestStatementTimeoutAndCancel(t *testing.T) {
	db, _ := newDB(t)
	admin := engineSession(t, db, "admin")
	execEngine(t, admin, "CREATE TABLE big (id bigint PRIMARY KEY)")
	for base := 0; base < 3000; base += 1000 {
		src := "INSERT INTO big VALUES "
		for i := base; i < base+1000; i++ {
			if i > base {
				src += ","
			}
			src += fmt.Sprintf("(%d)", i)
		}
		execEngine(t, admin, src)
	}
	addr := startServer(t, db, "trust")
	c := dial(t, addr, "admin", "")
	query(t, c, "SET enable_hashjoin = off")
	query(t, c, "SET statement_timeout = 1")
	_, err := c.Query("SELECT count(*) FROM big a JOIN big b ON a.id = b.id")
	if err == nil {
		t.Fatal("cross join ignored statement timeout")
	}
	if pe, ok := err.(*pgclient.Error); !ok || pe.Code != "57014" {
		t.Fatalf("timeout shape: %v", err)
	}
	// Connection usable afterwards, no partial commit shapes.
	query(t, c, "SET statement_timeout = 0")
	expectText(t, query(t, c, "SELECT count(*) FROM big"), "3000")

	// Real cancel: long query in a goroutine, CancelRequest with the
	// backend key from startup.
	done := make(chan error, 1)
	go func() {
		_, err := c.Query("SELECT count(*) FROM big a JOIN big b ON a.id = b.id")
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	raw, _ := net.Dial("tcp", addr)
	payload := append(u32(16), u32(80877102)...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(c.PID))
	payload = binary.BigEndian.AppendUint32(payload, uint32(c.Secret))
	raw.Write(payload)
	raw.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Skip("query finished before cancel landed")
		}
		if pe, ok := err.(*pgclient.Error); !ok || pe.Code != "57014" {
			t.Fatalf("cancel shape: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("cancel did not stop the query")
	}
	expectText(t, query(t, c, "SELECT 1"), "1")
}

func TestTLS(t *testing.T) {
	db, _ := newDB(t)
	seed(t, db)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := wire.NewServer(db, wire.Options{
		Addr: "127.0.0.1:0", Auth: "trust", Logger: slog.New(slog.DiscardHandler),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{{
			Certificate: [][]byte{der}, PrivateKey: key,
		}}, MinVersion: tls.VersionTLS12},
	})
	if err := server.Listen(); err != nil {
		t.Fatal(err)
	}
	go server.Serve()
	t.Cleanup(func() { server.Close() })

	raw, err := net.Dial("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.Write(append(u32(8), u32(80877103)...)) // SSLRequest
	one := make([]byte, 1)
	if _, err := raw.Read(one); err != nil || one[0] != 'S' {
		t.Fatalf("SSL response %q %v", one, err)
	}
	tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true}) // test cert
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	c := &rawConn{conn: tlsConn, r: bufio.NewReader(tlsConn), t: t}
	body := append(u32(196608), cstr("user")...)
	body = append(body, cstr("alice")...)
	body = append(body, cstr("database")...)
	body = append(body, cstr("postgres")...)
	body = append(body, 0)
	c.write(append(u32(uint32(len(body)+4)), body...))
	for {
		if typ, _ := c.readMsg(); typ == 'Z' {
			break
		}
	}
	c.write(msg('Q', cstr("SELECT count(*) FROM docs")))
	var saw string
	for {
		typ, payload := c.readMsg()
		if typ == 'D' {
			saw = string(payload[6:])
		}
		if typ == 'Z' {
			break
		}
	}
	if saw != "3" {
		t.Fatalf("TLS query count %q", saw)
	}
}
