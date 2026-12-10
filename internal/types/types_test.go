package types

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
)

func TestValueJSONRoundTripDistinguishesKinds(t *testing.T) {
	for _, v := range []Value{Null, Bool(true), Bool(false), Int(1), Int(-9223372036854775808), Float(1), Float(-0.5), Text("1"), Text("")} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var back Value
		if err := json.Unmarshal(data, &back); err != nil {
			t.Fatal(err)
		}
		if back != v {
			t.Fatalf("%v -> %s -> %v", v, data, back)
		}
	}
	var v Value
	if err := json.Unmarshal([]byte(`["x",1]`), &v); err == nil {
		t.Fatal("unknown tag accepted")
	}
	if err := json.Unmarshal([]byte(`1`), &v); err == nil {
		t.Fatal("untagged number accepted")
	}
}

func TestCompareAndTotalOrder(t *testing.T) {
	if c, _ := Compare(Int(2), Float(1.5)); c != 1 {
		t.Fatal("int/float compare")
	}
	if _, err := Compare(Int(1), Text("1")); pgerr.CodeOf(err) != pgerr.DatatypeMismatch {
		t.Fatalf("cross-kind compare err = %v", err)
	}
	// NULLs last; distinct kinds never equal.
	if TotalOrder(Null, Int(1<<60)) != 1 || TotalOrder(Text("a"), Null) != -1 {
		t.Fatal("NULL ordering")
	}
	if TotalOrder(Int(1), Text("1")) == 0 || TotalOrder(Bool(true), Int(1)) == 0 {
		t.Fatal("distinct kinds compared equal")
	}
}

func TestKeys(t *testing.T) {
	if Float(0).Key() != Float(math.Copysign(0, -1)).Key() {
		t.Fatal("-0.0 must group with 0.0")
	}
	if Int(1).Key() == Float(1).Key() || Text("1").Key() == Int(1).Key() {
		t.Fatal("key collision across kinds")
	}
	a := RowKey([]Value{Text("a:1"), Text("b")})
	b := RowKey([]Value{Text("a"), Text("1:b")})
	if a == b {
		t.Fatal("row key separator collision")
	}
}

func TestParseAndCoerce(t *testing.T) {
	if v, _ := ParseText("yes", TypeBool); v != Bool(true) {
		t.Fatal(v)
	}
	if _, err := ParseText("NaN", TypeFloat); err == nil {
		t.Fatal("NaN accepted")
	}
	if _, err := ParseText("1e999", TypeFloat); err == nil {
		t.Fatal("Inf accepted")
	}
	if _, err := ParseText("12x", TypeInt); pgerr.CodeOf(err) != pgerr.InvalidTextRepr {
		t.Fatalf("err = %v", err)
	}
	if v, _ := Coerce(Float(2.6), TypeInt); v != Int(3) {
		t.Fatalf("float->int rounds like PostgreSQL, got %v", v)
	}
	if _, err := Coerce(Float(1e30), TypeInt); pgerr.CodeOf(err) != pgerr.NumericOutOfRange {
		t.Fatalf("err = %v", err)
	}
	if _, err := Coerce(Bool(true), TypeInt); err == nil {
		t.Fatal("bool->int coercion invented")
	}
	if v, _ := Coerce(Null, TypeInt); !v.IsNull() {
		t.Fatal("NULL coercion")
	}
}
