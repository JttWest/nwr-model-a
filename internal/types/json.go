package types

import (
	"encoding/json"
	"fmt"
	"math"
)

// On-disk value form (WAL, checkpoint, policy log): a tagged pair so int 1,
// float 1, text "1", and true can never be confused by a JSON decoder.
//
//	null | ["b",true] | ["i",123] | ["f",1.5] | ["t","text"]
//
// The tag set is closed; unknown tags are corruption, not extensibility.
func (v Value) MarshalJSON() ([]byte, error) {
	switch v.Kind {
	case KindNull:
		return []byte("null"), nil
	case KindBool:
		return json.Marshal([]any{"b", v.B})
	case KindInt:
		return json.Marshal([]any{"i", v.I})
	case KindFloat:
		if math.IsNaN(v.F) || math.IsInf(v.F, 0) {
			return nil, fmt.Errorf("types: non-finite float cannot be stored")
		}
		return json.Marshal([]any{"f", v.F})
	case KindText:
		return json.Marshal([]any{"t", v.S})
	case KindTimestamp:
		return json.Marshal([]any{"z", v.I})
	case KindInterval:
		return json.Marshal([]any{"v", []int64{int64(v.Months), v.I}})
	}
	return nil, fmt.Errorf("types: unknown kind %d", v.Kind)
}

func (v *Value) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*v = Null
		return nil
	}
	var pair [2]json.RawMessage
	if err := json.Unmarshal(data, &pair); err != nil {
		return fmt.Errorf("types: malformed stored value: %w", err)
	}
	var tag string
	if err := json.Unmarshal(pair[0], &tag); err != nil {
		return fmt.Errorf("types: malformed stored value tag: %w", err)
	}
	switch tag {
	case "b":
		var b bool
		if err := json.Unmarshal(pair[1], &b); err != nil {
			return err
		}
		*v = Bool(b)
	case "i":
		var i int64
		if err := json.Unmarshal(pair[1], &i); err != nil {
			return err
		}
		*v = Int(i)
	case "f":
		var f float64
		if err := json.Unmarshal(pair[1], &f); err != nil {
			return err
		}
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("types: stored non-finite float")
		}
		*v = Float(f)
	case "t":
		var s string
		if err := json.Unmarshal(pair[1], &s); err != nil {
			return err
		}
		*v = Text(s)
	case "z":
		var i int64
		if err := json.Unmarshal(pair[1], &i); err != nil {
			return err
		}
		*v = Timestamp(i)
	case "v":
		var pair2 [2]int64
		if err := json.Unmarshal(pair[1], &pair2); err != nil {
			return err
		}
		*v = Value{Kind: KindInterval, Months: int32(pair2[0]), I: pair2[1]}
	default:
		return fmt.Errorf("types: unknown stored value tag %q", tag)
	}
	return nil
}

// Type marshals as its PostgreSQL name so stored schemas stay readable and a
// renumbered enum can never silently reinterpret a checkpoint.
func (t Type) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

func (t *Type) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	if s == "unknown" {
		*t = TypeUnknown
		return nil
	}
	typ, ok := ParseTypeName(s)
	if !ok {
		return fmt.Errorf("types: unknown stored type %q", s)
	}
	*t = typ
	return nil
}
