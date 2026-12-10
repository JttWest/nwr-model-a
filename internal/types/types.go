// Package types holds privdb's value system: column types, runtime values,
// their total order, canonical map keys, text encoding, and the coercions
// SQL is allowed to perform implicitly.
//
// The type set is deliberately small — boolean, bigint, double precision,
// text — and every other PostgreSQL type name either maps onto one of these
// at parse time (int, varchar, ...) or is rejected as unsupported. A small
// closed set is what makes comparison, indexing, and coercion auditable.
package types

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

// Type is a column / expression type.
type Type uint8

const (
	TypeUnknown Type = iota // untyped literal or parameter, resolved by context
	TypeBool
	TypeInt // int64; PostgreSQL bigint
	TypeFloat
	TypeText
	TypeTimestamp // timestamptz, int64 microseconds since Unix epoch (UTC)
	TypeInterval  // months + microseconds
)

// String is the PostgreSQL type name.
func (t Type) String() string {
	switch t {
	case TypeBool:
		return "boolean"
	case TypeInt:
		return "bigint"
	case TypeFloat:
		return "double precision"
	case TypeText:
		return "text"
	case TypeTimestamp:
		return "timestamp with time zone"
	case TypeInterval:
		return "interval"
	default:
		return "unknown"
	}
}

// OID is the PostgreSQL type OID reported in RowDescription.
func (t Type) OID() uint32 {
	switch t {
	case TypeBool:
		return 16
	case TypeInt:
		return 20
	case TypeFloat:
		return 701
	case TypeText:
		return 25
	case TypeTimestamp:
		return 1184
	case TypeInterval:
		return 1186
	default:
		return 705 // unknown
	}
}

// Size is the fixed wire size, -1 for variable.
func (t Type) Size() int16 {
	switch t {
	case TypeBool:
		return 1
	case TypeInt, TypeFloat, TypeTimestamp:
		return 8
	default:
		return -1
	}
}

// FromOID maps a client-supplied parameter OID onto a Type. OIDs privdb does
// not model return TypeUnknown so the value is treated as untyped text and
// resolved (or rejected) by context, instead of failing the Parse.
func FromOID(oid uint32) Type {
	switch oid {
	case 16:
		return TypeBool
	case 20, 21, 23, 26: // int8, int2, int4, oid
		return TypeInt
	case 700, 701, 1700: // float4, float8, numeric
		return TypeFloat
	case 25, 1042, 1043, 19, 18: // text, bpchar, varchar, name, char
		return TypeText
	case 1184, 1114: // timestamptz, timestamp (both stored UTC)
		return TypeTimestamp
	case 1186:
		return TypeInterval
	default:
		return TypeUnknown
	}
}

// ParseTypeName resolves a SQL type name (already case-folded, words joined
// by single spaces). ok=false means the name is not a type privdb models.
func ParseTypeName(name string) (Type, bool) {
	switch name {
	case "boolean", "bool":
		return TypeBool, true
	case "bigint", "int8", "integer", "int", "int4", "smallint", "int2", "oid":
		// Widths collapse to int64: privdb never overflows earlier than
		// PostgreSQL bigint, and says so in docs/COMPATIBILITY.md.
		return TypeInt, true
	case "double precision", "float8", "float", "real", "float4", "numeric", "decimal":
		return TypeFloat, true
	case "text", "varchar", "character varying", "character", "char", "name":
		return TypeText, true
	case "timestamptz", "timestamp with time zone", "timestamp", "timestamp without time zone":
		return TypeTimestamp, true
	case "interval":
		return TypeInterval, true
	}
	return TypeUnknown, false
}

// Kind is a Value's runtime kind. Null is a kind, not a type: a NULL bigint
// and a NULL text behave identically in three-valued logic.
type Kind uint8

const (
	KindNull Kind = iota
	KindBool
	KindInt
	KindFloat
	KindText
	KindTimestamp
	KindInterval
)

// Value is one SQL value. It is a plain struct (no pointers, no any) so rows
// are flat slices and values copy freely between snapshots.
type Value struct {
	Kind   Kind
	B      bool
	I      int64
	F      float64
	S      string
	Months int32 // interval only
}

var Null = Value{Kind: KindNull}

func Bool(b bool) Value            { return Value{Kind: KindBool, B: b} }
func Int(i int64) Value            { return Value{Kind: KindInt, I: i} }
func Float(f float64) Value        { return Value{Kind: KindFloat, F: f} }
func Text(s string) Value          { return Value{Kind: KindText, S: s} }
func Timestamp(micros int64) Value { return Value{Kind: KindTimestamp, I: micros} }

func (v Value) IsNull() bool { return v.Kind == KindNull }

// Type of the value; Null is TypeUnknown.
func (v Value) Type() Type {
	switch v.Kind {
	case KindBool:
		return TypeBool
	case KindInt:
		return TypeInt
	case KindFloat:
		return TypeFloat
	case KindText:
		return TypeText
	case KindTimestamp:
		return TypeTimestamp
	case KindInterval:
		return TypeInterval
	}
	return TypeUnknown
}

// Compare orders two non-null values of comparable kinds. Int and float
// compare numerically (exactly for |int| <= 2^53, as in PostgreSQL's
// int8/float8 path). Other cross-kind pairs are a datatype mismatch: SQL
// coercion must happen before comparison, never inside it.
func Compare(a, b Value) (int, error) {
	switch {
	case a.Kind == KindInt && b.Kind == KindInt:
		return cmp.Compare(a.I, b.I), nil
	case isNumeric(a) && isNumeric(b):
		return cmp.Compare(a.AsFloat(), b.AsFloat()), nil
	case a.Kind == KindText && b.Kind == KindText:
		return strings.Compare(a.S, b.S), nil
	case a.Kind == KindBool && b.Kind == KindBool:
		return cmp.Compare(boolInt(a.B), boolInt(b.B)), nil
	case a.Kind == KindTimestamp && b.Kind == KindTimestamp:
		return cmp.Compare(a.I, b.I), nil
	case a.Kind == KindInterval && b.Kind == KindInterval:
		// PostgreSQL interval order: months as 30 days, then micros.
		am := int64(a.Months)*30*86400e6 + a.I
		bm := int64(b.Months)*30*86400e6 + b.I
		return cmp.Compare(am, bm), nil
	}
	return 0, pgerr.New(pgerr.DatatypeMismatch,
		"cannot compare %s with %s", a.Type(), b.Type())
}

func isNumeric(v Value) bool { return v.Kind == KindInt || v.Kind == KindFloat }
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// AsFloat widens a numeric value. Callers check the kind first.
func (v Value) AsFloat() float64 {
	if v.Kind == KindInt {
		return float64(v.I)
	}
	return v.F
}

// TotalOrder compares any two values for ORDER BY / DISTINCT / index keys:
// NULLs sort last (PostgreSQL default for ASC), numerics interleave, and
// distinct kinds never compare equal. Within one column only NULL plus one
// kind occur, so the cross-kind rank only matters for expressions.
func TotalOrder(a, b Value) int {
	if a.Kind == b.Kind {
		switch a.Kind {
		case KindInt:
			return cmp.Compare(a.I, b.I)
		case KindText:
			return strings.Compare(a.S, b.S)
		case KindFloat:
			return cmp.Compare(a.F, b.F)
		case KindBool:
			return cmp.Compare(boolInt(a.B), boolInt(b.B))
		case KindTimestamp:
			return cmp.Compare(a.I, b.I)
		case KindInterval:
			c, _ := Compare(a, b)
			return c
		case KindNull:
			return 0
		}
	}
	if a.IsNull() || b.IsNull() {
		return cmp.Compare(boolInt(a.IsNull()), boolInt(b.IsNull()))
	}
	if c, err := Compare(a, b); err == nil {
		return c
	}
	return cmp.Compare(kindRank(a.Kind), kindRank(b.Kind))
}

func kindRank(k Kind) int {
	switch k {
	case KindBool:
		return 0
	case KindInt, KindFloat:
		return 1
	case KindText:
		return 2
	case KindTimestamp:
		return 3
	}
	return 4
}

// Equal reports SQL equality for non-null values after coercion by callers.
func Equal(a, b Value) bool {
	c, err := Compare(a, b)
	return err == nil && c == 0
}

// Key is a canonical map key: two values share a key iff DISTINCT / GROUP BY
// / hash join must treat them as one. NULLs group together here (grouping
// semantics), unlike `=`; int 1 and float 1.0 deliberately differ, because
// grouping keys come from one typed column or expression.
func (v Value) Key() string {
	switch v.Kind {
	case KindNull:
		return "n"
	case KindBool:
		if v.B {
			return "b1"
		}
		return "b0"
	case KindInt:
		var buf [9]byte
		buf[0] = 'i'
		binary.BigEndian.PutUint64(buf[1:], uint64(v.I))
		return string(buf[:])
	case KindFloat:
		f := v.F
		if f == 0 {
			f = 0 // fold -0.0
		}
		var buf [9]byte
		buf[0] = 'f'
		binary.BigEndian.PutUint64(buf[1:], math.Float64bits(f))
		return string(buf[:])
	case KindTimestamp:
		var buf [9]byte
		buf[0] = 'z'
		binary.BigEndian.PutUint64(buf[1:], uint64(v.I))
		return string(buf[:])
	case KindInterval:
		return fmt.Sprintf("v%d", int64(v.Months)*30*86400e6+v.I)
	default:
		return "t" + v.S
	}
}

// RowKey joins value keys unambiguously (length-prefixed, so text containing
// separators cannot collide).
func RowKey(vals []Value) string {
	var b strings.Builder
	for _, v := range vals {
		k := v.Key()
		fmt.Fprintf(&b, "%d:", len(k))
		b.WriteString(k)
	}
	return b.String()
}

// Text is the PostgreSQL text-format encoding used on the wire and in COPY.
func (v Value) Text() string {
	switch v.Kind {
	case KindBool:
		if v.B {
			return "t"
		}
		return "f"
	case KindInt:
		return strconv.FormatInt(v.I, 10)
	case KindFloat:
		return strconv.FormatFloat(v.F, 'g', -1, 64)
	case KindText:
		return v.S
	case KindTimestamp:
		return FormatTimestamp(v.I)
	case KindInterval:
		return FormatInterval(v)
	}
	return ""
}

// ParseText parses PostgreSQL text-format input as t. The input is echoed in
// errors only for the caller's own literal/parameter — never call this on
// stored row values the caller may not see.
func ParseText(s string, t Type) (Value, error) {
	switch t {
	case TypeTimestamp:
		return ParseTimestamp(s)
	case TypeInterval:
		return ParseInterval(s)
	case TypeText, TypeUnknown:
		return Text(s), nil
	case TypeInt:
		i, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return Null, pgerr.New(pgerr.InvalidTextRepr,
				"invalid input syntax for type bigint: %q", s)
		}
		return Int(i), nil
	case TypeFloat:
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
			// Non-finite doubles are rejected outright: they have no total
			// order, no index key, and no JSON form. Documented deviation.
			return Null, pgerr.New(pgerr.InvalidTextRepr,
				"invalid input syntax for type double precision: %q", s)
		}
		return Float(f), nil
	case TypeBool:
		v := strings.ToLower(strings.TrimSpace(s))
		if v == "o" {
			return Null, pgerr.New(pgerr.InvalidTextRepr, "invalid input syntax for type boolean: %q", s)
		}
		for _, word := range []string{"true", "yes", "on"} {
			if v != "" && strings.HasPrefix(word, v) {
				return Bool(true), nil
			}
		}
		for _, word := range []string{"false", "no", "off"} {
			if v != "" && strings.HasPrefix(word, v) {
				return Bool(false), nil
			}
		}
		if v == "1" || v == "t" || v == "y" {
			return Bool(true), nil
		}
		if v == "0" || v == "f" || v == "n" {
			return Bool(false), nil
		}
		return Null, pgerr.New(pgerr.InvalidTextRepr,
			"invalid input syntax for type boolean: %q", s)
	}
	return Null, pgerr.New(pgerr.DatatypeMismatch, "cannot parse %s", t)
}

// Coerce performs an assignment cast to a column type: identity, int→float,
// float→int (round-half-even, range-checked, as PostgreSQL), untyped text parsed as
// the target, anything→text. Everything else is a datatype mismatch.
func Coerce(v Value, t Type) (Value, error) {
	if v.IsNull() || t == TypeUnknown || v.Type() == t {
		return v, nil
	}
	switch {
	case t == TypeText:
		if v.Kind == KindBool {
			if v.B {
				return Text("true"), nil
			}
			return Text("false"), nil
		}
		return Text(v.Text()), nil
	case v.Kind == KindText:
		return ParseText(v.S, t)
	case v.Kind == KindInt && t == TypeFloat:
		return Float(float64(v.I)), nil
	case v.Kind == KindFloat && t == TypeInt:
		r := math.RoundToEven(v.F) // PostgreSQL rounds half to even
		if r < -9223372036854775808.0 || r >= 9223372036854775808.0 {
			return Null, pgerr.New(pgerr.NumericOutOfRange, "bigint out of range")
		}
		return Int(int64(r)), nil
	}
	return Null, pgerr.New(pgerr.DatatypeMismatch,
		"column is of type %s but expression is of type %s", t, v.Type())
}

// Cast is an explicit CAST(x AS t) / x::t — same conversions as Coerce,
// which is already the explicit-cast set for these four types.
func Cast(v Value, t Type) (Value, error) { return Coerce(v, t) }

// CheckFinite rejects arithmetic results that left the finite doubles.
func CheckFinite(f float64) (Value, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return Null, pgerr.New(pgerr.NumericOutOfRange, "double precision out of range")
	}
	return Float(f), nil
}
