// Package sql is privdb's SQL front end: lexer, AST, and a recursive
// descent parser for the documented subset. It has no engine dependencies —
// a parsed statement means nothing until the engine resolves names against
// a catalog snapshot and authorizes it against a policy snapshot.
//
// Two rules hold everywhere in this package:
//   - Unsupported constructs are a clear 0A000, never silently ignored.
//     A parser that drops a clause it does not understand is a privacy
//     hole, not a compatibility feature.
//   - Errors never echo string literal contents. A syntax error must not
//     become a channel that copies caller data into logs.
package sql

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

type tokenKind uint8

const (
	tokEOF    tokenKind = iota
	tokIdent            // case-folded unless quoted; keywords are idents, matched contextually
	tokString           // decoded string literal
	tokInt
	tokFloat
	tokParam // $n
	tokOp    // operator or punctuation, in text
)

type token struct {
	kind   tokenKind
	text   string // ident / string value / operator
	i      int64  // tokInt, tokParam
	f      float64
	quoted bool // ident was "quoted": never a keyword
	minInt bool // literal 9223372036854775808: valid only under unary minus
	pos    int  // 1-based byte position, for ErrorResponse 'P'
}

func (t token) describe() string {
	switch t.kind {
	case tokEOF:
		return "end of input"
	case tokString:
		return "string literal" // never the contents
	case tokParam:
		return fmt.Sprintf("$%d", t.i)
	case tokInt, tokFloat:
		return "number"
	default:
		return fmt.Sprintf("%q", t.text)
	}
}

type lexer struct {
	src string
	pos int // byte offset
}

func lex(src string) ([]token, error) {
	if !utf8.ValidString(src) {
		return nil, pgerr.New(pgerr.InvalidTextRepr, "invalid UTF-8 in query")
	}
	l := &lexer{src: src}
	var out []token
	for {
		t, err := l.next()
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		if t.kind == tokEOF {
			return out, nil
		}
	}
}

func (l *lexer) errf(pos int, format string, args ...any) error {
	return pgerr.New(pgerr.SyntaxError, format, args...).WithPos(pos + 1)
}

// skipSpaceAndComments consumes whitespace, -- line comments, and /* */
// block comments (nested, as PostgreSQL).
func (l *lexer) skipSpaceAndComments() error {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
			l.pos++
		case c == '-' && l.peek(1) == '-':
			for l.pos < len(l.src) && l.src[l.pos] != '\n' {
				l.pos++
			}
		case c == '/' && l.peek(1) == '*':
			start := l.pos
			depth := 0
			for l.pos < len(l.src) {
				if l.src[l.pos] == '/' && l.peek(1) == '*' {
					depth++
					l.pos += 2
				} else if l.src[l.pos] == '*' && l.peek(1) == '/' {
					depth--
					l.pos += 2
					if depth == 0 {
						break
					}
				} else {
					l.pos++
				}
			}
			if depth != 0 {
				return l.errf(start, "unterminated /* comment")
			}
		default:
			return nil
		}
	}
	return nil
}

func (l *lexer) peek(n int) byte {
	if l.pos+n < len(l.src) {
		return l.src[l.pos+n]
	}
	return 0
}

func isIdentStart(r rune) bool { return r == '_' || unicode.IsLetter(r) || r >= 0x80 }
func isIdentPart(r rune) bool  { return isIdentStart(r) || unicode.IsDigit(r) || r == '$' }

func (l *lexer) next() (token, error) {
	if err := l.skipSpaceAndComments(); err != nil {
		return token{}, err
	}
	start := l.pos
	if l.pos >= len(l.src) {
		return token{kind: tokEOF, pos: start + 1}, nil
	}
	c := l.src[l.pos]
	switch {
	case c == '"':
		return l.quotedIdent()
	case c == '\'':
		return l.stringLiteral(false)
	case (c == 'e' || c == 'E') && l.peek(1) == '\'':
		l.pos++
		return l.stringLiteral(true)
	case c == '$':
		if l.peek(1) >= '0' && l.peek(1) <= '9' {
			return l.param()
		}
		return l.dollarQuoted()
	case c >= '0' && c <= '9' || (c == '.' && l.peek(1) >= '0' && l.peek(1) <= '9'):
		return l.number()
	case strings.ContainsRune("(),;.*%+-[]", rune(c)):
		l.pos++
		return token{kind: tokOp, text: string(c), pos: start + 1}, nil
	case c == '/':
		l.pos++
		return token{kind: tokOp, text: "/", pos: start + 1}, nil
	}
	// Multi-character operators first.
	for _, op := range []string{"<=", ">=", "<>", "!=", "::", "||", ":=", "=", "<", ">"} {
		if strings.HasPrefix(l.src[l.pos:], op) {
			l.pos += len(op)
			if op == "!=" {
				op = "<>"
			}
			return token{kind: tokOp, text: op, pos: start + 1}, nil
		}
	}
	r, _ := utf8.DecodeRuneInString(l.src[l.pos:])
	if isIdentStart(r) {
		for l.pos < len(l.src) {
			r, size := utf8.DecodeRuneInString(l.src[l.pos:])
			if !isIdentPart(r) {
				break
			}
			l.pos += size
		}
		// Unquoted identifiers fold to lower case, as PostgreSQL. This is
		// load-bearing for privacy: "Amount" and amount must be one column
		// to the privilege checker, not two.
		return token{kind: tokIdent, text: truncateIdent(strings.ToLower(l.src[start:l.pos])), pos: start + 1}, nil
	}
	return token{}, l.errf(start, "unexpected character %q", string(c))
}

func (l *lexer) quotedIdent() (token, error) {
	start := l.pos
	l.pos++ // opening quote
	var b strings.Builder
	for l.pos < len(l.src) {
		if l.src[l.pos] == '"' {
			if l.peek(1) == '"' {
				b.WriteByte('"')
				l.pos += 2
				continue
			}
			l.pos++
			if b.Len() == 0 {
				return token{}, l.errf(start, "zero-length delimited identifier")
			}
			return token{kind: tokIdent, text: truncateIdent(b.String()), quoted: true, pos: start + 1}, nil
		}
		b.WriteByte(l.src[l.pos])
		l.pos++
	}
	return token{}, l.errf(start, "unterminated quoted identifier")
}

// stringLiteral decodes '...' (” escape) or E'...' (backslash escapes).
// standard_conforming_strings=on semantics: a backslash in a plain literal
// is a backslash.
func (l *lexer) stringLiteral(escapes bool) (token, error) {
	start := l.pos
	l.pos++ // opening quote
	var b strings.Builder
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == '\'' && l.peek(1) == '\'':
			b.WriteByte('\'')
			l.pos += 2
		case c == '\'':
			l.pos++
			if !utf8.ValidString(b.String()) || strings.ContainsRune(b.String(), 0) {
				return token{}, pgerr.New("22021", "invalid byte sequence for encoding UTF8").WithPos(start + 1)
			}
			return token{kind: tokString, text: b.String(), pos: start + 1}, nil
		case c == '\\' && escapes && l.pos+1 < len(l.src):
			l.pos++
			switch e := l.src[l.pos]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'x':
				// \xNN hex byte
				if l.pos+2 < len(l.src) {
					if n, err := strconv.ParseUint(l.src[l.pos+1:l.pos+3], 16, 8); err == nil {
						b.WriteByte(byte(n))
						l.pos += 2
						break
					}
				}
				b.WriteByte(e)
			case 'u':
				if l.pos+4 < len(l.src) {
					if n, err := strconv.ParseUint(l.src[l.pos+1:l.pos+5], 16, 32); err == nil {
						b.WriteRune(rune(n))
						l.pos += 4
						break
					}
				}
				b.WriteByte(e)
			default:
				if e >= '0' && e <= '7' {
					j := l.pos
					for j < len(l.src) && j < l.pos+3 && l.src[j] >= '0' && l.src[j] <= '7' {
						j++
					}
					n, _ := strconv.ParseUint(l.src[l.pos:j], 8, 16)
					b.WriteByte(byte(n))
					l.pos = j - 1
				} else {
					b.WriteByte(e) // \\, \', and any other char stand for themselves
				}
			}
			l.pos++
		default:
			b.WriteByte(c)
			l.pos++
		}
	}
	return token{}, l.errf(start, "unterminated string literal")
}

func (l *lexer) param() (token, error) {
	start := l.pos
	l.pos++
	digits := l.pos
	for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
		l.pos++
	}
	_ = digits
	n, err := strconv.ParseInt(l.src[digits:l.pos], 10, 64)
	if err != nil || n < 1 || n > 10000 {
		return token{}, l.errf(start, "parameter number out of range")
	}
	return token{kind: tokParam, i: n, pos: start + 1}, nil
}

func (l *lexer) number() (token, error) {
	start := l.pos
	isFloat := false
	for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
		l.pos++
	}
	if l.pos < len(l.src) && l.src[l.pos] == '.' && l.peek(1) != '.' {
		isFloat = true
		l.pos++
		for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			l.pos++
		}
	}
	if l.pos < len(l.src) && (l.src[l.pos] == 'e' || l.src[l.pos] == 'E') {
		save := l.pos
		l.pos++
		if l.pos < len(l.src) && (l.src[l.pos] == '+' || l.src[l.pos] == '-') {
			l.pos++
		}
		if l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
			isFloat = true
			for l.pos < len(l.src) && l.src[l.pos] >= '0' && l.src[l.pos] <= '9' {
				l.pos++
			}
		} else {
			l.pos = save // "1e" is 1 followed by ident e: a syntax error upstream
		}
	}
	text := l.src[start:l.pos]
	if isFloat {
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return token{}, pgerr.New(pgerr.NumericOutOfRange, "double precision out of range").WithPos(start + 1)
		}
		return token{kind: tokFloat, f: f, pos: start + 1}, nil
	}
	if text == "9223372036854775808" {
		return token{kind: tokInt, minInt: true, pos: start + 1}, nil
	}
	i, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		// PostgreSQL promotes an overflowing integer literal to numeric;
		// privdb has no numeric, so say so instead of wrapping.
		return token{}, pgerr.New(pgerr.NumericOutOfRange, "bigint literal out of range").WithPos(start + 1)
	}
	return token{kind: tokInt, i: i, pos: start + 1}, nil
}

// truncateIdent applies PostgreSQL's 63-byte identifier limit on a rune
// boundary, so two over-long names collide exactly as they would there.
func truncateIdent(s string) string {
	if len(s) <= 63 {
		return s
	}
	s = s[:63]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// dollarQuoted decodes $$...$$ and $tag$...$tag$.
func (l *lexer) dollarQuoted() (token, error) {
	start := l.pos
	rest := l.src[l.pos:]
	end := strings.Index(rest[1:], "$")
	if end < 0 {
		return token{}, l.errf(start, "unterminated dollar-quoted string")
	}
	tag := rest[:end+2] // includes both dollars
	for _, r := range tag[1 : len(tag)-1] {
		if !isIdentPart(r) {
			return token{}, l.errf(start, "invalid dollar-quoting tag")
		}
	}
	body := rest[len(tag):]
	close := strings.Index(body, tag)
	if close < 0 {
		return token{}, l.errf(start, "unterminated dollar-quoted string")
	}
	l.pos += len(tag) + close + len(tag)
	return token{kind: tokString, text: body[:close], pos: start + 1}, nil
}
