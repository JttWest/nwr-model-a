// Package btree is an in-memory B-tree mapping (column value, row ID) keys
// to nothing: the key is the entry. It backs privdb's secondary indexes.
//
// Index entries in privdb are a candidate superset across MVCC versions —
// an entry is added when a version commits and removed only when VACUUM
// proves no live snapshot can need it — so the tree optimizes insert and
// range scan, and delete exists for vacuum, not for the update path.
//
// Classic CLRS B-tree, minimum degree t: every non-root node holds
// t-1..2t-1 keys. Not safe for concurrent use; the engine's state lock is
// the synchronization (readers under RLock, commits under Lock).
package btree

import (
	"cmp"
	"slices"

	"github.com/JttWest/nwr-model-a/internal/types"
)

// Key is one index entry. Row breaks value ties so keys are unique.
type Key struct {
	V   types.Value
	Row uint64
}

func compareKey(a, b Key) int {
	if c := types.TotalOrder(a.V, b.V); c != 0 {
		return c
	}
	return cmp.Compare(a.Row, b.Row)
}

type node struct {
	keys     []Key
	children []*node // len(keys)+1 when internal, nil when leaf
	leaf     bool
}

// Tree is a B-tree of Keys.
type Tree struct {
	t    int // minimum degree
	root *node
	n    int
}

// New returns an empty tree. Degree 32 keeps nodes cache-friendly without
// making insert-time memmoves visible at privdb's scale.
func New() *Tree { return newWithDegree(32) }

func newWithDegree(t int) *Tree {
	return &Tree{t: t, root: &node{leaf: true}}
}

// Len is the number of entries.
func (tr *Tree) Len() int { return tr.n }

// Contains reports whether the exact key is present.
func (tr *Tree) Contains(k Key) bool {
	n := tr.root
	for {
		i, found := slices.BinarySearchFunc(n.keys, k, compareKey)
		if found {
			return true
		}
		if n.leaf {
			return false
		}
		n = n.children[i]
	}
}

// Insert adds k, reporting whether it was new. Re-inserting an existing key
// is a no-op, which is what makes WAL replay and replica apply idempotent
// at the index layer.
func (tr *Tree) Insert(k Key) bool {
	if tr.Contains(k) {
		return false
	}
	if len(tr.root.keys) == 2*tr.t-1 {
		old := tr.root
		tr.root = &node{children: []*node{old}}
		tr.splitChild(tr.root, 0)
	}
	tr.insertNonFull(tr.root, k)
	tr.n++
	return true
}

// splitChild splits parent's full child i, promoting its median key.
func (tr *Tree) splitChild(parent *node, i int) {
	t := tr.t
	child := parent.children[i]
	sibling := &node{leaf: child.leaf}
	median := child.keys[t-1]
	sibling.keys = slices.Clone(child.keys[t:])
	child.keys = child.keys[:t-1]
	if !child.leaf {
		sibling.children = slices.Clone(child.children[t:])
		child.children = child.children[:t]
	}
	parent.keys = slices.Insert(parent.keys, i, median)
	parent.children = slices.Insert(parent.children, i+1, sibling)
}

func (tr *Tree) insertNonFull(n *node, k Key) {
	i, _ := slices.BinarySearchFunc(n.keys, k, compareKey)
	if n.leaf {
		n.keys = slices.Insert(n.keys, i, k)
		return
	}
	if len(n.children[i].keys) == 2*tr.t-1 {
		tr.splitChild(n, i)
		if compareKey(k, n.keys[i]) > 0 {
			i++
		}
	}
	tr.insertNonFull(n.children[i], k)
}

// Delete removes k if present, reporting whether it was.
func (tr *Tree) Delete(k Key) bool {
	deleted := tr.delete(tr.root, k)
	if deleted {
		tr.n--
	}
	// Even an unsuccessful delete merges minimal nodes on the way down and
	// can leave the root empty; shrink either way.
	if len(tr.root.keys) == 0 && !tr.root.leaf {
		tr.root = tr.root.children[0]
	}
	return deleted
}

func (tr *Tree) delete(n *node, k Key) bool {
	i, found := slices.BinarySearchFunc(n.keys, k, compareKey)
	if found {
		if n.leaf {
			n.keys = slices.Delete(n.keys, i, i+1)
			return true
		}
		left, right := n.children[i], n.children[i+1]
		switch {
		case len(left.keys) >= tr.t:
			pred := maxKey(left)
			n.keys[i] = pred
			return tr.delete(left, pred)
		case len(right.keys) >= tr.t:
			succ := minKey(right)
			n.keys[i] = succ
			return tr.delete(right, succ)
		default:
			tr.merge(n, i)
			return tr.delete(n.children[i], k)
		}
	}
	if n.leaf {
		return false
	}
	if len(n.children[i].keys) == tr.t-1 {
		i = tr.fill(n, i)
	}
	return tr.delete(n.children[i], k)
}

// fill gives parent's minimal child i at least t keys (borrow or merge) and
// returns the index of the child to descend into, which a merge can shift.
func (tr *Tree) fill(parent *node, i int) int {
	child := parent.children[i]
	if i > 0 && len(parent.children[i-1].keys) >= tr.t {
		prev := parent.children[i-1]
		child.keys = slices.Insert(child.keys, 0, parent.keys[i-1])
		parent.keys[i-1] = prev.keys[len(prev.keys)-1]
		prev.keys = prev.keys[:len(prev.keys)-1]
		if !child.leaf {
			child.children = slices.Insert(child.children, 0, prev.children[len(prev.children)-1])
			prev.children = prev.children[:len(prev.children)-1]
		}
		return i
	}
	if i < len(parent.keys) && len(parent.children[i+1].keys) >= tr.t {
		next := parent.children[i+1]
		child.keys = append(child.keys, parent.keys[i])
		parent.keys[i] = next.keys[0]
		next.keys = slices.Delete(next.keys, 0, 1)
		if !child.leaf {
			child.children = append(child.children, next.children[0])
			next.children = slices.Delete(next.children, 0, 1)
		}
		return i
	}
	if i < len(parent.keys) {
		tr.merge(parent, i)
		return i
	}
	tr.merge(parent, i-1)
	return i - 1
}

// merge folds children[i], keys[i], and children[i+1] into children[i].
func (tr *Tree) merge(parent *node, i int) {
	left, right := parent.children[i], parent.children[i+1]
	left.keys = append(left.keys, parent.keys[i])
	left.keys = append(left.keys, right.keys...)
	left.children = append(left.children, right.children...)
	parent.keys = slices.Delete(parent.keys, i, i+1)
	parent.children = slices.Delete(parent.children, i+1, i+2)
}

func minKey(n *node) Key {
	for !n.leaf {
		n = n.children[0]
	}
	return n.keys[0]
}

func maxKey(n *node) Key {
	for !n.leaf {
		n = n.children[len(n.children)-1]
	}
	return n.keys[len(n.keys)-1]
}

// Bound is one end of a value range.
type Bound struct {
	V         types.Value
	Inclusive bool
}

func (b *Bound) admitsLow(v types.Value) bool {
	if b == nil {
		return true
	}
	c := types.TotalOrder(v, b.V)
	return c > 0 || (c == 0 && b.Inclusive)
}

func (b *Bound) admitsHigh(v types.Value) bool {
	if b == nil {
		return true
	}
	c := types.TotalOrder(v, b.V)
	return c < 0 || (c == 0 && b.Inclusive)
}

// Scan visits entries whose value lies in [lo, hi] (nil = unbounded) in key
// order, stopping early when visit returns false. Subtrees provably outside
// the range are pruned; tie values with different rows are never pruned,
// because a separator's value can equal values on both sides of it.
func (tr *Tree) Scan(lo, hi *Bound, visit func(Key) bool) {
	tr.scan(tr.root, lo, hi, visit)
}

// scan returns false when the caller must stop (visit said so, or the
// in-order walk has passed hi for good).
func (tr *Tree) scan(n *node, lo, hi *Bound, visit func(Key) bool) bool {
	start := 0
	if lo != nil {
		// First key >= (lo.V, 0); children before it hold only values
		// strictly below lo.V, so descent is logarithmic, not a walk
		// over every key in every node on the path.
		start, _ = slices.BinarySearchFunc(n.keys, Key{V: lo.V}, compareKey)
	}
	for i := start; i <= len(n.keys); i++ {
		if !n.leaf && childMayMatch(n, i, lo, hi) {
			if !tr.scan(n.children[i], lo, hi, visit) {
				return false
			}
		}
		if i == len(n.keys) {
			break
		}
		k := n.keys[i]
		if hi != nil && types.TotalOrder(k.V, hi.V) > 0 {
			return false
		}
		if lo.admitsLow(k.V) && hi.admitsHigh(k.V) && !visit(k) {
			return false
		}
	}
	return true
}

func childMayMatch(n *node, i int, lo, hi *Bound) bool {
	// Child i holds keys < keys[i] and > keys[i-1] in key order, so its
	// values are <= keys[i].V and >= keys[i-1].V. Prune only on strict
	// value separation.
	if lo != nil && i < len(n.keys) && types.TotalOrder(n.keys[i].V, lo.V) < 0 {
		return false
	}
	if hi != nil && i > 0 && types.TotalOrder(n.keys[i-1].V, hi.V) > 0 {
		return false
	}
	return true
}

// All returns every entry in key order. For tests, vacuum, and stats.
func (tr *Tree) All() []Key {
	out := make([]Key, 0, tr.n)
	tr.Scan(nil, nil, func(k Key) bool { out = append(out, k); return true })
	return out
}
