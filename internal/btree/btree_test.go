package btree

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/JttWest/nwr-model-a/internal/types"
)

// checkInvariants walks the tree asserting B-tree shape: key counts,
// ordering within and across nodes, uniform leaf depth.
func checkInvariants(t *testing.T, tr *Tree) {
	t.Helper()
	var leafDepth = -1
	var walk func(n *node, depth int, lo, hi *Key, root bool)
	walk = func(n *node, depth int, lo, hi *Key, root bool) {
		if !root && (len(n.keys) < tr.t-1 || len(n.keys) > 2*tr.t-1) {
			t.Fatalf("node with %d keys, t=%d", len(n.keys), tr.t)
		}
		for i := 1; i < len(n.keys); i++ {
			if compareKey(n.keys[i-1], n.keys[i]) >= 0 {
				t.Fatalf("keys out of order: %v", n.keys)
			}
		}
		for _, k := range n.keys {
			if lo != nil && compareKey(k, *lo) <= 0 {
				t.Fatalf("key %v <= lower separator %v", k, *lo)
			}
			if hi != nil && compareKey(k, *hi) >= 0 {
				t.Fatalf("key %v >= upper separator %v", k, *hi)
			}
		}
		if n.leaf {
			if leafDepth == -1 {
				leafDepth = depth
			} else if depth != leafDepth {
				t.Fatalf("leaf depth %d != %d", depth, leafDepth)
			}
			return
		}
		if len(n.children) != len(n.keys)+1 {
			t.Fatalf("%d keys but %d children", len(n.keys), len(n.children))
		}
		for i, c := range n.children {
			clo, chi := lo, hi
			if i > 0 {
				clo = &n.keys[i-1]
			}
			if i < len(n.keys) {
				chi = &n.keys[i]
			}
			walk(c, depth+1, clo, chi, false)
		}
	}
	walk(tr.root, 0, nil, nil, true)
}

// TestAgainstOracle drives random inserts/deletes/scans at tiny degree
// (constant splitting/merging/borrowing) against a sorted-map oracle.
// Duplicate values with distinct rows are common on purpose: they are the
// case separator pruning gets wrong.
func TestAgainstOracle(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3} {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 0x9e3779b9))
			tr := newWithDegree(2)
			oracle := map[Key]bool{}
			randomKey := func() Key {
				return Key{V: types.Int(int64(rng.IntN(40))), Row: uint64(rng.IntN(200))}
			}
			for op := range 6000 {
				k := randomKey()
				if rng.IntN(100) < 60 {
					if got, want := tr.Insert(k), !oracle[k]; got != want {
						t.Fatalf("op %d Insert(%v)=%v want %v", op, k, got, want)
					}
					oracle[k] = true
				} else {
					if got, want := tr.Delete(k), oracle[k]; got != want {
						t.Fatalf("op %d Delete(%v)=%v want %v", op, k, got, want)
					}
					delete(oracle, k)
				}
				if op%500 == 499 {
					checkInvariants(t, tr)
					want := make([]Key, 0, len(oracle))
					for k := range oracle {
						want = append(want, k)
					}
					slices.SortFunc(want, compareKey)
					if got := tr.All(); !slices.Equal(got, want) {
						t.Fatalf("op %d: All() diverges from oracle (%d vs %d keys)", op, len(got), len(want))
					}
					if tr.Len() != len(oracle) {
						t.Fatalf("op %d: Len %d != %d", op, tr.Len(), len(oracle))
					}
				}
			}
			checkInvariants(t, tr)
			// Every bound combination over a few ranges, vs oracle filter.
			for _, loV := range []int64{-1, 0, 7, 20, 39, 40} {
				for _, hiV := range []int64{0, 7, 20, 39, 100} {
					for _, incl := range []bool{true, false} {
						lo := &Bound{V: types.Int(loV), Inclusive: incl}
						hi := &Bound{V: types.Int(hiV), Inclusive: incl}
						var got []Key
						tr.Scan(lo, hi, func(k Key) bool { got = append(got, k); return true })
						var want []Key
						for k := range oracle {
							if lo.admitsLow(k.V) && hi.admitsHigh(k.V) {
								want = append(want, k)
							}
						}
						slices.SortFunc(want, compareKey)
						if !slices.Equal(got, want) {
							t.Fatalf("Scan(%d,%d,incl=%v): %d keys, want %d", loV, hiV, incl, len(got), len(want))
						}
					}
				}
			}
		})
	}
}

func TestTextAndNullKeys(t *testing.T) {
	tr := newWithDegree(2)
	keys := []Key{
		{V: types.Text("b"), Row: 1}, {V: types.Null, Row: 2},
		{V: types.Text("a"), Row: 3}, {V: types.Text("b"), Row: 4},
		{V: types.Null, Row: 5},
	}
	for _, k := range keys {
		tr.Insert(k)
	}
	got := tr.All()
	// NULLs last, rows break ties.
	wantRows := []uint64{3, 1, 4, 2, 5}
	for i, r := range wantRows {
		if got[i].Row != r {
			t.Fatalf("All()[%d].Row=%d want %d (%v)", i, got[i].Row, r, got)
		}
	}
	var eq []uint64
	b := &Bound{V: types.Text("b"), Inclusive: true}
	tr.Scan(b, b, func(k Key) bool { eq = append(eq, k.Row); return true })
	if !slices.Equal(eq, []uint64{1, 4}) {
		t.Fatalf("equality scan = %v", eq)
	}
}

func TestDeleteToEmptyAndReuse(t *testing.T) {
	tr := newWithDegree(3)
	for i := range 500 {
		tr.Insert(Key{V: types.Int(int64(i)), Row: uint64(i)})
	}
	for i := range 500 {
		if !tr.Delete(Key{V: types.Int(int64(i)), Row: uint64(i)}) {
			t.Fatalf("Delete(%d) = false", i)
		}
	}
	if tr.Len() != 0 || len(tr.All()) != 0 {
		t.Fatalf("not empty: %d", tr.Len())
	}
	tr.Insert(Key{V: types.Int(1), Row: 1})
	if tr.Len() != 1 || !tr.Contains(Key{V: types.Int(1), Row: 1}) {
		t.Fatal("reuse after empty failed")
	}
	checkInvariants(t, tr)
}
