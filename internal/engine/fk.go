package engine

import (
	"github.com/JttWest/nwr-model-a/internal/btree"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Foreign keys are single-column RESTRICT, checked bypassing RLS as
// PostgreSQL does (the check itself must not become a policy bypass for
// reading rows — it answers existence only, which FK errors inherently do).

func resolveForeignKeys(sc *stmtCtx, schema *TableSchema, defs []struct{ Column, RefTable, RefColumn string }) error {
	for _, def := range defs {
		col := schema.columnByName(def.Column)
		if col == nil {
			return pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", def.Column)
		}
		ref := schema
		if def.RefTable != schema.Name {
			var err error
			if ref, err = resolveTable(sc.catalog, def.RefTable); err != nil {
				return err
			}
		}
		if !sc.actor.isSuper() && ref.OwnerID != sc.actor.principal.ID {
			return pgerr.New(pgerr.InsufficientPrivilege,
				"permission denied for table %s (foreign keys require owning the referenced table)", ref.Name)
		}
		refColName := def.RefColumn
		if refColName == "" {
			if len(ref.PrimaryKey) != 1 {
				return pgerr.New(pgerr.InvalidTableDefinition, "there is no primary key for referenced table %q", ref.Name)
			}
			refColName = ref.columnByID(ref.PrimaryKey[0]).Name
		}
		refCol := ref.columnByName(refColName)
		if refCol == nil {
			return pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", refColName)
		}
		if col.Type != refCol.Type {
			return pgerr.New(pgerr.DatatypeMismatch, "foreign key constraint cannot be implemented: key columns are of incompatible types")
		}
		unique := len(ref.PrimaryKey) == 1 && ref.PrimaryKey[0] == refCol.ID
		for _, u := range ref.Uniques {
			if len(u) == 1 && u[0] == refCol.ID {
				unique = true
			}
		}
		if !unique {
			return pgerr.New(pgerr.InvalidTableDefinition,
				"there is no unique constraint matching given keys for referenced table %q", ref.Name)
		}
		schema.ForeignKeys = append(schema.ForeignKeys, ForeignKey{
			ColumnID: col.ID, RefTableID: ref.ID, RefColumnID: refCol.ID,
		})
	}
	return nil
}

// parentExists checks committed visibility plus the txn overlay.
func (sc *stmtCtx) parentExists(fk ForeignKey, v types.Value, snapshot uint64) bool {
	ref := sc.catalog.byID[fk.RefTableID]
	if ref == nil {
		return false
	}
	col := ref.columnByID(fk.RefColumnID)
	h := sc.db.heaps[fk.RefTableID]
	if h == nil || col == nil {
		return false
	}
	var overlay map[uint64]*pendingRow
	if sc.session.txn != nil {
		overlay = sc.session.txn.writes[fk.RefTableID]
	}
	for _, p := range overlay {
		if !p.deleted && types.Equal(colValue(p.values, col), v) {
			return true
		}
	}
	if idx := ref.indexOn(col.ID); idx != nil && h.indexes[idx.ID] != nil {
		found := false
		b := &btree.Bound{V: v, Inclusive: true}
		h.indexes[idx.ID].Scan(b, b, func(k btree.Key) bool {
			if p, ok := overlay[k.Row]; ok {
				found = !p.deleted && types.Equal(colValue(p.values, col), v)
				return !found
			}
			if ver := visibleAt(h.rows[k.Row], snapshot); ver != nil &&
				types.Equal(colValue(ver.Values, col), v) {
				found = true
				return false
			}
			return true
		})
		return found
	}
	for _, rowID := range h.order {
		if _, ok := overlay[rowID]; ok {
			continue
		}
		if ver := visibleAt(h.rows[rowID], snapshot); ver != nil &&
			types.Equal(colValue(ver.Values, col), v) {
			return true
		}
	}
	return false
}

func (sc *stmtCtx) checkForeignKeys(schema *TableSchema, values []types.Value, extra ...[]types.Value) error {
	for _, fk := range schema.ForeignKeys {
		col := schema.columnByID(fk.ColumnID)
		if col == nil {
			continue
		}
		v := colValue(values, col)
		if v.IsNull() {
			continue
		}
		found := sc.parentExists(fk, v, sc.snapshot)
		if !found && fk.RefTableID == schema.ID {
			refCol := schema.columnByID(fk.RefColumnID)
			for _, row := range extra {
				if types.Equal(colValue(row, refCol), v) {
					found = true
				}
			}
		}
		if !found {
			return pgerr.New("23503",
				"insert or update on table %q violates foreign key constraint", schema.Name)
		}
	}
	return nil
}

// checkParentRestrict refuses deleting/changing a referenced key that
// children still point at.
func (sc *stmtCtx) checkParentRestrict(schema *TableSchema, oldValues, newValues []types.Value) error {
	for _, child := range sc.catalog.byID {
		for _, fk := range child.ForeignKeys {
			if fk.RefTableID != schema.ID {
				continue
			}
			refCol := schema.columnByID(fk.RefColumnID)
			old := colValue(oldValues, refCol)
			if old.IsNull() {
				continue
			}
			if newValues != nil && types.Equal(colValue(newValues, refCol), old) {
				continue
			}
			childCol := child.columnByID(fk.ColumnID)
			h := sc.db.heaps[child.ID]
			if h == nil || childCol == nil {
				continue
			}
			var overlay map[uint64]*pendingRow
			if sc.session.txn != nil {
				overlay = sc.session.txn.writes[child.ID]
			}
			for _, p := range overlay {
				if !p.deleted && types.Equal(colValue(p.values, childCol), old) {
					return fkRestrictError(schema)
				}
			}
			for _, rowID := range h.order {
				if _, ok := overlay[rowID]; ok {
					continue
				}
				if ver := visibleAt(h.rows[rowID], sc.snapshot); ver != nil &&
					types.Equal(colValue(ver.Values, childCol), old) {
					return fkRestrictError(schema)
				}
			}
		}
	}
	return nil
}

func fkRestrictError(schema *TableSchema) error {
	return pgerr.New("23503",
		"update or delete on table %q violates foreign key constraint on another table", schema.Name)
}
