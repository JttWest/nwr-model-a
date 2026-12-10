package auth

import (
	"encoding/base64"
	"strings"
	"testing"
)

// RFC 7677 section 3 test vector — the independent oracle. Our own client
// agreeing with our own server would prove nothing.
func TestRFC7677Vector(t *testing.T) {
	salt, _ := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	v, err := derive("pencil", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(v)
	if _, err := s.ClientFirst([]byte("n,,n=user,r=rOprNGfwEbeRWgbNEkqO")); err != nil {
		t.Fatal(err)
	}
	// Pin the server nonce to the RFC's.
	s.nonce = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	s.serverFirst = "r=" + s.nonce + ",s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
	final, ok, err := s.ClientFinal([]byte(
		"c=biws,r=" + s.nonce + ",p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="))
	if err != nil || !ok {
		t.Fatalf("RFC proof rejected: ok=%v err=%v", ok, err)
	}
	if want := "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="; string(final) != want {
		t.Fatalf("server-final = %s, want %s", final, want)
	}

	// Client side against the same vector.
	c := NewClient("pencil")
	c.nonce = "rOprNGfwEbeRWgbNEkqO"
	c.clientFirst = "n=user,r=rOprNGfwEbeRWgbNEkqO"
	got, err := c.Final([]byte(s.serverFirst))
	if err != nil {
		t.Fatal(err)
	}
	if want := "c=biws,r=" + s.nonce + ",p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="; string(got) != want {
		t.Fatalf("client-final = %s, want %s", got, want)
	}
	if err := c.VerifyServer(final); err != nil {
		t.Fatal(err)
	}
}

func TestExchangeAndFailures(t *testing.T) {
	v, err := NewVerifier("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	run := func(password string, verifier *Verifier) bool {
		s := NewServer(verifier)
		c := NewClient(password)
		first, _ := c.First()
		serverFirst, err := s.ClientFirst(first)
		if err != nil {
			t.Fatal(err)
		}
		final, err := c.Final(serverFirst)
		if err != nil {
			t.Fatal(err)
		}
		serverFinal, ok, err := s.ClientFinal(final)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			if err := c.VerifyServer(serverFinal); err != nil {
				t.Fatal(err)
			}
		}
		return ok
	}
	if !run("correct horse", v) {
		t.Fatal("correct password rejected")
	}
	if run("wrong", v) {
		t.Fatal("wrong password accepted")
	}
	mock := MockVerifier([]byte("server-secret"), "ghost")
	if run("correct horse", mock) {
		t.Fatal("mock verifier accepted a password")
	}
	if MockVerifier([]byte("server-secret"), "ghost").String() != mock.String() {
		t.Fatal("mock verifier not deterministic (salt would oracle unknown users)")
	}
}

func TestVerifierRoundTripAndPolicy(t *testing.T) {
	v, _ := NewVerifier("hunter2")
	back, err := ParseVerifier(v.String())
	if err != nil || back.String() != v.String() {
		t.Fatalf("%v %v", back, err)
	}
	if strings.Contains(v.String(), "hunter2") {
		t.Fatal("password in verifier")
	}
	if _, err := NewVerifier("pässword"); err == nil {
		t.Fatal("non-ASCII password accepted (SASLprep lockout)")
	}
	s := NewServer(v)
	if _, err := s.ClientFirst([]byte("p=tls-server-end-point,,n=,r=abc")); err == nil {
		t.Fatal("channel binding accepted but never advertised")
	}
	if _, err := s.ClientFirst([]byte("n,a=admin,n=,r=abc")); err == nil {
		t.Fatal("authzid accepted")
	}
	// y,, (client supports CB, server did not offer PLUS) must work: libpq.
	if _, err := s.ClientFirst([]byte("y,,n=,r=abcdefghij")); err != nil {
		t.Fatalf("y,, rejected: %v", err)
	}
}
