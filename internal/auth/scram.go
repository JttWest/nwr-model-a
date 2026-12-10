// Package auth implements SCRAM-SHA-256 (RFC 5802/7677 with PostgreSQL's
// specifics) — the only password mechanism privdb offers. There is no
// cleartext path to fall back to: a SCRAM verifier cannot check a cleartext
// password, and pretending otherwise would be the vulnerability.
//
// PostgreSQL specifics honored here:
//   - the SCRAM username (n=) is ignored; the startup user wins, and libpq
//     sends n= empty;
//   - gs2 "n,," and "y,," are accepted, channel binding "p=" is not
//     (SCRAM-SHA-256-PLUS is never advertised), authzid is rejected;
//   - unknown or password-less users get a deterministic mock verifier so
//     the exchange is indistinguishable from a wrong password;
//   - failure is an ErrorResponse from the wire layer, never e= in
//     server-final.
package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

const (
	// Iterations matches PostgreSQL's default; libpq refuses fewer.
	Iterations = 4096
	saltLen    = 16
	keyLen     = sha256.Size
)

var b64 = base64.StdEncoding

// Verifier is everything stored about a password: never the password, never
// the salted password.
type Verifier struct {
	Iterations int
	Salt       []byte
	StoredKey  []byte
	ServerKey  []byte
}

// NewVerifier derives a verifier with a fresh random salt.
func NewVerifier(password string) (*Verifier, error) {
	if err := CheckPassword(password); err != nil {
		return nil, err
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return derive(password, salt, Iterations)
}

// CheckPassword enforces the ASCII-printable restriction. Clients SASLprep
// (NFKC) passwords before SCRAM; Go's stdlib has no SASLprep, so a
// decomposed non-ASCII password would derive a verifier no client can ever
// match. Rejecting is honest; accepting would be a lockout bug.
func CheckPassword(password string) error {
	if password == "" {
		return fmt.Errorf("auth: empty password")
	}
	for i := 0; i < len(password); i++ {
		if password[i] < 0x20 || password[i] > 0x7e {
			return fmt.Errorf("auth: passwords must be ASCII printable (no SASLprep in stdlib Go)")
		}
	}
	return nil
}

func derive(password string, salt []byte, iterations int) (*Verifier, error) {
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, keyLen)
	if err != nil {
		return nil, err
	}
	clientKey := hmacSHA256(salted, []byte("Client Key"))
	stored := sha256.Sum256(clientKey)
	return &Verifier{
		Iterations: iterations, Salt: salt,
		StoredKey: stored[:], ServerKey: hmacSHA256(salted, []byte("Server Key")),
	}, nil
}

func hmacSHA256(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

// String is PostgreSQL's verifier format:
// SCRAM-SHA-256$<iters>:<b64 salt>$<b64 StoredKey>:<b64 ServerKey>
func (v *Verifier) String() string {
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", v.Iterations,
		b64.EncodeToString(v.Salt), b64.EncodeToString(v.StoredKey), b64.EncodeToString(v.ServerKey))
}

func ParseVerifier(s string) (*Verifier, error) {
	rest, ok := strings.CutPrefix(s, "SCRAM-SHA-256$")
	if !ok {
		return nil, fmt.Errorf("auth: not a SCRAM-SHA-256 verifier")
	}
	left, right, ok := strings.Cut(rest, "$")
	if !ok {
		return nil, fmt.Errorf("auth: malformed verifier")
	}
	iterStr, saltB64, ok := strings.Cut(left, ":")
	if !ok {
		return nil, fmt.Errorf("auth: malformed verifier")
	}
	storedB64, serverB64, ok := strings.Cut(right, ":")
	if !ok {
		return nil, fmt.Errorf("auth: malformed verifier")
	}
	iterations, err := strconv.Atoi(iterStr)
	if err != nil || iterations < 1 {
		return nil, fmt.Errorf("auth: malformed verifier iterations")
	}
	v := &Verifier{Iterations: iterations}
	for _, f := range []struct {
		dst *[]byte
		src string
	}{{&v.Salt, saltB64}, {&v.StoredKey, storedB64}, {&v.ServerKey, serverB64}} {
		b, err := b64.DecodeString(f.src)
		if err != nil {
			return nil, fmt.Errorf("auth: malformed verifier encoding")
		}
		*f.dst = b
	}
	if len(v.StoredKey) != keyLen || len(v.ServerKey) != keyLen || len(v.Salt) == 0 {
		return nil, fmt.Errorf("auth: malformed verifier key lengths")
	}
	return v, nil
}

// MockVerifier is deterministic per (server secret, user): an unknown user
// sees a stable salt and the full exchange runs, then always fails. The
// caller must still force failure even if a proof somehow verified.
func MockVerifier(secret []byte, user string) *Verifier {
	salt := hmacSHA256(secret, []byte("privdb mock salt:"+user))[:saltLen]
	return &Verifier{
		Iterations: Iterations, Salt: salt,
		StoredKey: hmacSHA256(secret, []byte("privdb mock stored:"+user)),
		ServerKey: hmacSHA256(secret, []byte("privdb mock server:"+user)),
	}
}

// Server is one SCRAM exchange.
type Server struct {
	verifier    *Verifier
	gs2         string
	clientFirst string // bare, without gs2 header
	serverFirst string
	nonce       string // client nonce + server nonce
}

// NewServer starts an exchange against a verifier (real or mock).
func NewServer(v *Verifier) *Server { return &Server{verifier: v} }

// ClientFirst consumes the client's first message and returns server-first.
func (s *Server) ClientFirst(msg []byte) ([]byte, error) {
	text := string(msg)
	var bare string
	switch {
	case strings.HasPrefix(text, "n,,"):
		s.gs2, bare = "n,,", text[3:]
	case strings.HasPrefix(text, "y,,"):
		s.gs2, bare = "y,,", text[3:]
	case strings.HasPrefix(text, "p="):
		return nil, fmt.Errorf("auth: channel binding not offered")
	default:
		return nil, fmt.Errorf("auth: malformed gs2 header or authzid not permitted")
	}
	attrs, err := parseAttrs(bare)
	if err != nil {
		return nil, err
	}
	cnonce := attrs["r"]
	if cnonce == "" || len(cnonce) > 512 || !printableNonce(cnonce) {
		return nil, fmt.Errorf("auth: bad client nonce")
	}
	if _, hasM := attrs["m"]; hasM {
		return nil, fmt.Errorf("auth: mandatory SCRAM extensions not supported")
	}
	// n= (username) deliberately ignored: startup user wins, as PostgreSQL.
	snonce := make([]byte, 18)
	if _, err := rand.Read(snonce); err != nil {
		return nil, err
	}
	s.nonce = cnonce + b64.EncodeToString(snonce)
	s.clientFirst = bare
	s.serverFirst = fmt.Sprintf("r=%s,s=%s,i=%d", s.nonce,
		b64.EncodeToString(s.verifier.Salt), s.verifier.Iterations)
	return []byte(s.serverFirst), nil
}

// ClientFinal verifies the proof. ok=false is a clean authentication
// failure (wrong password); err is a protocol violation. On success it
// returns server-final (v=...), which the wire sends before AuthenticationOk.
func (s *Server) ClientFinal(msg []byte) (serverFinal []byte, ok bool, err error) {
	text := string(msg)
	withoutProof, proofB64, found := strings.Cut(text, ",p=")
	if !found {
		return nil, false, fmt.Errorf("auth: client-final without proof")
	}
	attrs, err := parseAttrs(withoutProof)
	if err != nil {
		return nil, false, err
	}
	if attrs["r"] != s.nonce {
		return nil, false, fmt.Errorf("auth: nonce mismatch")
	}
	gs2, err := b64.DecodeString(attrs["c"])
	if err != nil || string(gs2) != s.gs2 {
		return nil, false, fmt.Errorf("auth: channel-binding data mismatch")
	}
	proof, err := b64.DecodeString(proofB64)
	if err != nil || len(proof) != keyLen {
		return nil, false, fmt.Errorf("auth: bad proof")
	}
	authMessage := s.clientFirst + "," + s.serverFirst + "," + withoutProof
	signature := hmacSHA256(s.verifier.StoredKey, []byte(authMessage))
	clientKey := make([]byte, keyLen)
	for i := range clientKey {
		clientKey[i] = proof[i] ^ signature[i]
	}
	stored := sha256.Sum256(clientKey)
	if subtle.ConstantTimeCompare(stored[:], s.verifier.StoredKey) != 1 {
		return nil, false, nil
	}
	serverSig := hmacSHA256(s.verifier.ServerKey, []byte(authMessage))
	return []byte("v=" + b64.EncodeToString(serverSig)), true, nil
}

func printableNonce(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e || s[i] == ',' {
			return false
		}
	}
	return len(s) > 0
}

func parseAttrs(s string) (map[string]string, error) {
	out := map[string]string{}
	for part := range strings.SplitSeq(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok || len(k) != 1 {
			return nil, fmt.Errorf("auth: malformed SCRAM attribute")
		}
		if _, dup := out[k]; dup {
			return nil, fmt.Errorf("auth: duplicate SCRAM attribute")
		}
		out[k] = v
	}
	return out, nil
}

// Client is the client side, for privdb's own test/bench client. It is not
// evidence of libpq compatibility — the RFC 7677 test vectors are.
type Client struct {
	password    string
	clientFirst string
	nonce       string
	authMessage string
	serverKey   []byte
}

func NewClient(password string) *Client { return &Client{password: password} }

// First returns client-first (n,,n=,r=... — empty username, as libpq).
func (c *Client) First() ([]byte, error) {
	nonce := make([]byte, 18)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	c.nonce = b64.EncodeToString(nonce)
	c.clientFirst = "n=,r=" + c.nonce
	return []byte("n,," + c.clientFirst), nil
}

// Final consumes server-first and returns client-final.
func (c *Client) Final(serverFirst []byte) ([]byte, error) {
	attrs, err := parseAttrs(string(serverFirst))
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(attrs["r"], c.nonce) {
		return nil, fmt.Errorf("auth: server nonce does not extend client nonce")
	}
	salt, err := b64.DecodeString(attrs["s"])
	if err != nil {
		return nil, fmt.Errorf("auth: bad salt")
	}
	iterations, err := strconv.Atoi(attrs["i"])
	if err != nil || iterations < 1 {
		return nil, fmt.Errorf("auth: bad iteration count")
	}
	v, err := derive(c.password, salt, iterations)
	if err != nil {
		return nil, err
	}
	c.serverKey = v.ServerKey
	salted, err := pbkdf2.Key(sha256.New, c.password, salt, iterations, keyLen)
	if err != nil {
		return nil, err
	}
	clientKey := hmacSHA256(salted, []byte("Client Key"))
	withoutProof := "c=" + b64.EncodeToString([]byte("n,,")) + ",r=" + attrs["r"]
	c.authMessage = c.clientFirst + "," + string(serverFirst) + "," + withoutProof
	signature := hmacSHA256(v.StoredKey, []byte(c.authMessage))
	proof := make([]byte, keyLen)
	for i := range proof {
		proof[i] = clientKey[i] ^ signature[i]
	}
	return []byte(withoutProof + ",p=" + b64.EncodeToString(proof)), nil
}

// VerifyServer checks server-final's v= against the derived ServerKey.
func (c *Client) VerifyServer(serverFinal []byte) error {
	attrs, err := parseAttrs(string(serverFinal))
	if err != nil {
		return err
	}
	got, err := b64.DecodeString(attrs["v"])
	if err != nil {
		return fmt.Errorf("auth: bad server signature")
	}
	want := hmacSHA256(c.serverKey, []byte(c.authMessage))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return fmt.Errorf("auth: server signature mismatch")
	}
	return nil
}
