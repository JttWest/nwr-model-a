package engine

import (
	"fmt"

	"github.com/JttWest/nwr-model-a/internal/btree"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// ON CONFLICT: DO NOTHING (any unique violation skips the row) and
// DO UPDATE on a single-column unique target, with EXCLUDED. The conflict
// check itself is the same unique machinery; RLS WITH CHECK already ran on
// the proposed row, and the updated row is checked again.

type conflictPlan struct {
	target    *Column
	doNothing bool
	setCols   []*Column
	setExprs  []*bound
	refs      map[uint64]map[uint64]bool
}

// findByUnique locates a live row by unique column value (overlay first).
func (sc *stmtCtx) findByUnique(schema *TableSchema, col *Column, v types.Value) (rowData, bool) {
	h := sc.db.heaps[schema.ID]
	if h == nil {
		return rowData{}, false
	}
	var overlay map[uint64]*pendingRow
	if sc.session.txn != nil {
		overlay = sc.session.txn.writes[schema.ID]
	}
	for rowID, p := range overlay {
		if !p.deleted && types.Equal(colValue(p.values, col), v) {
			return rowData{values: p.values, rowID: rowID, seq: p.baseSeq, present: true}, true
		}
	}
	if idx := schema.indexOn(col.ID); idx != nil && h.indexes[idx.ID] != nil {
		var found rowData
		ok := false
		b := &btree.Bound{V: v, Inclusive: true}
		h.indexes[idx.ID].Scan(b, b, func(k btree.Key) bool {
			if _, staged := overlay[k.Row]; staged {
				return true
			}
			if ver := visibleAt(h.rows[k.Row], sc.snapshot); ver != nil &&
				types.Equal(colValue(ver.Values, col), v) {
				found = rowData{values: ver.Values, rowID: k.Row, seq: ver.Seq, present: true}
				ok = true
				return false
			}
			return true
		})
		return found, ok
	}
	for _, rowID := range h.order {
		if _, staged := overlay[rowID]; staged {
			continue
		}
		if ver := visibleAt(h.rows[rowID], sc.snapshot); ver != nil &&
			types.Equal(colValue(ver.Values, col), v) {
			return rowData{values: ver.Values, rowID: rowID, seq: ver.Seq, present: true}, true
		}
	}
	return rowData{}, false
}

func (sc *stmtCtx) runInsertConflict(plan *insertPlan, built [][]types.Value, info *auditInfo) (*Result, *auditInfo, error) {
	txn := sc.session.txn
	h := sc.db.heaps[plan.schema.ID]
	if h == nil {
		h = newHeapTable()
	}
	var inserted [][]types.Value
	var returningRows [][]types.Value
	count := 0
	updatedIDs := map[uint64]bool{}
	var updatedRows []uniqueCandidate
	for _, row := range built {
		if plan.conflict.doNothing && plan.conflict.target == nil {
			// Any unique violation skips.
			cand := []uniqueCandidate{{0, row}}
			if err := checkUnique(plan.schema, h, sc.snapshot, txn.writes[plan.schema.ID], cand, false); err != nil {
				if pgerr.CodeOf(err) == pgerr.UniqueViolation {
					continue
				}
				return nil, info, err
			}
			// Also against rows inserted earlier in this statement.
			dup := false
			for _, prior := range inserted {
				if err := checkUnique(plan.schema, h, sc.snapshot,
					map[uint64]*pendingRow{1: {values: prior}}, cand, false); err != nil {
					dup = true
				}
			}
			if dup {
				continue
			}
			inserted = append(inserted, row)
			count++
			continue
		}
		target := plan.conflict.target
		v := colValue(row, target)
		var existing rowData
		found := false
		if !v.IsNull() {
			existing, found = sc.findByUnique(plan.schema, target, v)
			if !found {
				for _, prior := range inserted {
					if types.Equal(colValue(prior, target), v) {
						found = true
						existing = rowData{values: prior, present: true}
					}
				}
			}
		}
		if !found {
			inserted = append(inserted, row)
			count++
			continue
		}
		if plan.conflict.doNothing {
			continue
		}
		if existing.rowID == 0 {
			return nil, info, pgerr.New(pgerr.UniqueViolation,
				"ON CONFLICT DO UPDATE cannot affect a row inserted in the same statement")
		}
		// The existing row must be UPDATE-visible: ON CONFLICT is not a
		// policy bypass for hidden rows.
		updFilter, err := sc.rls(plan.schema, 0, "UPDATE")
		if err != nil {
			return nil, info, err
		}
		if len(plan.conflict.refs[plan.schema.ID]) > 0 {
			selFilter, err := sc.rls(plan.schema, 0, "SELECT")
			if err != nil {
				return nil, info, err
			}
			if ok, err := selFilter.allows(sc.env([]rowData{existing}), selFilter.using); err != nil || !ok {
				if err != nil {
					return nil, info, err
				}
				return nil, info, rlsCheckError(plan.schema)
			}
		}
		if ok, err := updFilter.allows(sc.env([]rowData{existing}), updFilter.using); err != nil || !ok {
			if err != nil {
				return nil, info, err
			}
			return nil, info, rlsCheckError(plan.schema)
		}
		// DO UPDATE: EXCLUDED is scope 1, the existing row scope 0.
		values := fullWidth(plan.schema, existing.values)
		env := sc.env([]rowData{existing, {values: row, present: true}})
		for i, col := range plan.conflict.setCols {
			val, err := env.eval(plan.conflict.setExprs[i])
			if err != nil {
				return nil, info, err
			}
			if values[col.Phys], err = assignValue(val, plan.conflict.setExprs[i], col.Type); err != nil {
				return nil, info, err
			}
		}
		if err := checkRowShape(plan.schema, values); err != nil {
			return nil, info, err
		}
		if err := sc.checkConstraints(plan.schema, plan.checks, values); err != nil {
			return nil, info, err
		}
		if err := sc.checkForeignKeys(plan.schema, values); err != nil {
			return nil, info, err
		}
		if ok, err := updFilter.allows(sc.env([]rowData{{values: values, present: true}}), updFilter.check); err != nil || !ok {
			if err != nil {
				return nil, info, err
			}
			return nil, info, rlsCheckError(plan.schema)
		}
		base, ins := existing.seq, false
		if p := txn.writes[plan.schema.ID][existing.rowID]; p != nil {
			base, ins = p.baseSeq, p.inserted
		}
		if updatedIDs[existing.rowID] {
			return nil, info, pgerr.New("21000", "ON CONFLICT DO UPDATE command cannot affect row a second time")
		}
		updatedIDs[existing.rowID] = true
		updatedRows = append(updatedRows, uniqueCandidate{existing.rowID, values})
		txn.stage(plan.schema.ID, existing.rowID, &pendingRow{values: values, baseSeq: base, inserted: ins})
		returningRows = append(returningRows, values)
		count++
	}
	// Stage plain inserts through the normal path (unique recheck, RETURNING).
	if err := checkUnique(plan.schema, h, sc.snapshot, txn.writes[plan.schema.ID], updatedRows, true); err != nil {
		return nil, info, err
	}
	res, info2, err := sc.stageInserts(plan.schema, inserted, plan.returning, info, "INSERT 0 %d")
	if err != nil {
		return nil, info2, err
	}
	if plan.returning != nil && len(returningRows) > 0 {
		extra, err := sc.returningRows(plan.schema, returningRows, plan.returning)
		if err != nil {
			return nil, info, err
		}
		res.Rows = append(res.Rows, extra...)
	}
	info.rows = int64(count)
	res.Tag = fmt.Sprintf("INSERT 0 %d", count)
	return res, info, nil
}
