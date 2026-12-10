// Package engine is privdb itself: catalog, MVCC heap, WAL recovery, the
// policy plane, audit, planner, executor, sessions, backup and replicas.
//
// The one idea everything else serves: data and permissions have separate
// histories. Data moves through snapshots, checkpoints, PITR and replicas;
// policy only ever moves forward. A statement reads data as of its snapshot
// under the policy of *now*, so there is no code path — cached plan,
// historical snapshot, restored backup, promoted replica — that can
// resurrect an old permission, because old permissions are never stored
// anywhere a read can reach.
package engine

import (
	"slices"

	"github.com/JttWest/nwr-model-a/internal/btree"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Counters are the monotonic ID allocators. Explicit and persisted in every
// commit record and checkpoint, never derived from a live maximum: deriving
// them is how a dropped table's ID gets reused and inherits its grants.
type Counters struct {
	NextTableID  uint64 `json:"next_table_id"`
	NextColumnID uint64 `json:"next_column_id"`
	NextIndexID  uint64 `json:"next_index_id"`
	NextRowID    uint64 `json:"next_row_id"`
	NextSeqID    uint64 `json:"next_seq_id,omitempty"`
}

func initialCounters() Counters {
	return Counters{NextTableID: 1, NextColumnID: 1, NextIndexID: 1, NextRowID: 1, NextSeqID: 1}
}

// maxCounters is the component-wise maximum (PITR bumps counters past
// everything the source ever allocated).
func maxCounters(a, b Counters) Counters {
	return Counters{
		NextTableID:  max(a.NextTableID, b.NextTableID),
		NextColumnID: max(a.NextColumnID, b.NextColumnID),
		NextIndexID:  max(a.NextIndexID, b.NextIndexID),
		NextRowID:    max(a.NextRowID, b.NextRowID), NextSeqID: max(a.NextSeqID, b.NextSeqID),
	}
}

// Column is one logical column. Phys is its slot in stored rows; slots and
// IDs are never reused, so ADD/DROP COLUMN never rewrite a row and a
// dropped-then-readded name is a different column to every grant and policy.
type Column struct {
	ID         uint64     `json:"id"`
	Name       string     `json:"name"`
	Type       types.Type `json:"type"`
	VarcharLen int        `json:"varchar_len,omitempty"`
	Phys       int        `json:"phys"`
	NotNull    bool       `json:"not_null,omitempty"`
	Default    string     `json:"default,omitempty"` // SQL text, "" = none
	// Fill is the value rows written before this column existed read as:
	// the ADD COLUMN default evaluated once at DDL time (nil = NULL).
	// New rows are always written full-width, so Fill only answers for
	// short rows.
	Fill *types.Value `json:"fill,omitempty"`
}

type IndexDef struct {
	ID       uint64 `json:"id"`
	Name     string `json:"name"`
	ColumnID uint64 `json:"column_id"`
	Unique   bool   `json:"unique,omitempty"`
	// Constraint marks PK/UNIQUE-constraint indexes (not droppable);
	// OwnsUnique marks a CREATE UNIQUE INDEX that added the constraint.
	Constraint bool `json:"constraint,omitempty"`
	OwnsUnique bool `json:"owns_unique,omitempty"`
}

// TableSchema is immutable once published in a catalog version. It holds
// shape and owner only — no grants, no RLS flags, nothing a data-plane
// restore could use to widen access.
type TableSchema struct {
	ID          uint64       `json:"id"`
	Name        string       `json:"name"`
	OwnerID     uint64       `json:"owner_id"`
	Columns     []Column     `json:"columns"`
	NextPhys    int          `json:"next_phys"`
	PrimaryKey  []uint64     `json:"primary_key,omitempty"` // column IDs
	Uniques     [][]uint64   `json:"uniques,omitempty"`
	Indexes     []IndexDef   `json:"indexes,omitempty"`
	Virtual     string       `json:"-"` // pg_catalog virtual table name
	Checks      []string     `json:"checks,omitempty"`
	ForeignKeys []ForeignKey `json:"foreign_keys,omitempty"`
}

type ForeignKey struct {
	ColumnID    uint64 `json:"column_id"`
	RefTableID  uint64 `json:"ref_table_id"`
	RefColumnID uint64 `json:"ref_column_id"`
}

func (t *TableSchema) clone() *TableSchema {
	c := *t
	c.Columns = slices.Clone(t.Columns)
	c.PrimaryKey = slices.Clone(t.PrimaryKey)
	c.Indexes = slices.Clone(t.Indexes)
	c.Uniques = make([][]uint64, len(t.Uniques))
	for i, u := range t.Uniques {
		c.Uniques[i] = slices.Clone(u)
	}
	return &c
}

func (t *TableSchema) columnByName(name string) *Column {
	for i := range t.Columns {
		if t.Columns[i].Name == name {
			return &t.Columns[i]
		}
	}
	return nil
}

func (t *TableSchema) columnByID(id uint64) *Column {
	for i := range t.Columns {
		if t.Columns[i].ID == id {
			return &t.Columns[i]
		}
	}
	return nil
}

func (t *TableSchema) indexOn(columnID uint64) *IndexDef {
	for i := range t.Indexes {
		if t.Indexes[i].ColumnID == columnID {
			return &t.Indexes[i]
		}
	}
	return nil
}

// uniqueConstraints is PK (if any) plus UNIQUEs, as column-ID sets.
func (t *TableSchema) uniqueConstraints() [][]uint64 {
	var out [][]uint64
	if len(t.PrimaryKey) > 0 {
		out = append(out, t.PrimaryKey)
	}
	return append(out, t.Uniques...)
}

// colValue reads a column from a stored row, answering Fill for rows that
// predate the column.
func colValue(values []types.Value, col *Column) types.Value {
	if col.Phys < len(values) {
		return values[col.Phys]
	}
	if col.Fill != nil {
		return *col.Fill
	}
	return types.Null
}

// Catalog is one immutable catalog version, effective from Seq until the
// next DDL commit. A snapshot resolves names, schemas, and which indexes
// exist against exactly one of these.
type SequenceDef struct {
	ID           uint64 `json:"id"`
	Name         string `json:"name"`
	OwnerID      uint64 `json:"owner_id"`
	OwnerTableID uint64 `json:"owner_table_id,omitempty"`
	Start        int64  `json:"start"`
	Increment    int64  `json:"increment"`
}

type Catalog struct {
	Seq       uint64                  `json:"seq"`
	Tables    map[string]*TableSchema `json:"-"`
	byID      map[uint64]*TableSchema
	Sequences []SequenceDef
}

func (c *Catalog) sequenceByName(name string) *SequenceDef {
	for i := range c.Sequences {
		if c.Sequences[i].Name == name {
			return &c.Sequences[i]
		}
	}
	return nil
}

// catalogJSON is the stored form: tables as a sorted slice, because map
// iteration order must never reach disk (hash chains compare bytes).
type catalogJSON struct {
	Seq       uint64         `json:"seq"`
	Tables    []*TableSchema `json:"tables"`
	Sequences []SequenceDef  `json:"sequences,omitempty"`
}

func newCatalog(seq uint64, tables []*TableSchema) *Catalog {
	c := &Catalog{Seq: seq, Tables: map[string]*TableSchema{}, byID: map[uint64]*TableSchema{}}
	for _, t := range tables {
		c.Tables[t.Name] = t
		c.byID[t.ID] = t
	}
	return c
}

func (c *Catalog) toJSON() catalogJSON {
	tables := make([]*TableSchema, 0, len(c.byID))
	for _, t := range c.byID {
		tables = append(tables, t)
	}
	slices.SortFunc(tables, func(a, b *TableSchema) int {
		if a.ID < b.ID {
			return -1
		}
		return 1
	})
	return catalogJSON{Seq: c.Seq, Tables: tables, Sequences: c.Sequences}
}

func catalogFromJSON(j catalogJSON) *Catalog {
	c := newCatalog(j.Seq, j.Tables)
	c.Sequences = j.Sequences
	return c
}

// withTables returns the next catalog version from a mutated table list.
func (c *Catalog) tableList() []*TableSchema {
	out := make([]*TableSchema, 0, len(c.byID))
	for _, t := range c.byID {
		out = append(out, t)
	}
	return out
}

func (c *Catalog) indexByName(name string) (*TableSchema, *IndexDef) {
	for _, t := range c.byID {
		for i := range t.Indexes {
			if t.Indexes[i].Name == name {
				return t, &t.Indexes[i]
			}
		}
	}
	return nil, nil
}

// version is one committed row version.
type version struct {
	Seq     uint64
	Values  []types.Value // nil when Deleted
	Deleted bool
}

// heapTable is a table's physical storage across all its schemas: row
// version chains plus insert-only B-tree indexes by index ID. Dropped
// tables and indexes stay here while any snapshot or PITR source might
// need them; v1 never garbage-collects versions (VACUUM reports, it does
// not reclaim — stated in docs, because a wrong horizon is data loss).
type heapTable struct {
	rows    map[uint64][]version
	order   []uint64 // row IDs in first-insert order: deterministic scans
	indexes map[uint64]*btree.Tree
	live    int // live rows at latest seq, for the planner
}

func newHeapTable() *heapTable {
	return &heapTable{rows: map[uint64][]version{}, indexes: map[uint64]*btree.Tree{}}
}

// visibleAt returns the version a snapshot sees, or nil.
func visibleAt(chain []version, snapshot uint64) *version {
	// Chains are append-only in seq order; the common case is the tail.
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i].Seq <= snapshot {
			if chain[i].Deleted {
				return nil
			}
			return &chain[i]
		}
	}
	return nil
}

func latestVersion(chain []version) *version {
	if len(chain) == 0 {
		return nil
	}
	return &chain[len(chain)-1]
}
