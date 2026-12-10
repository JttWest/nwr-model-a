package engine

import (
	"context"
	"fmt"

	"github.com/JttWest/nwr-model-a/internal/btree"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// DDL is autocommit-only and serialized by commitMu: plan against the latest
// catalog under the read lock, append one WAL record carrying the whole new
// catalog, apply under the write lock. Catalogs are small; whole-catalog
// records make recovery a fold, not a replay of DDL semantics.

type ddlPlan struct {
	tables    []*TableSchema
	sequences []SequenceDef
	counters  Counters
	prebuilt  map[uint64]*btree.Tree
	tag       string
	notices   []Notice
	tableID   uint64
	noop      bool // IF EXISTS / IF NOT EXISTS already satisfied
	changes   []rowChange
}

func (db *DB) execDDL(ctx context.Context, s *Session, stmt sql.Statement) (*Result, error) {
	if err := db.checkPoison(); err != nil {
		return nil, err
	}
	db.policyGate.RLock()
	defer db.policyGate.RUnlock()
	db.commitMu.Lock()
	defer db.commitMu.Unlock()
	if err := db.checkPoison(); err != nil {
		return nil, err
	}
	db.mu.RLock()
	policy := db.policy.Load()
	actor := policy.actor(s.principalID)
	if actor == nil {
		db.mu.RUnlock()
		return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
	}
	sc := &stmtCtx{
		ctx: ctx, db: db, session: s, actor: actor, policy: policy,
		snapshot: db.seq, catalog: db.latestCatalog(), policyCache: map[string]*rlsFilter{},
	}
	plan, err := db.planDDL(sc, stmt)
	seq, head := db.seq, db.walHead
	db.mu.RUnlock()
	if err != nil {
		s.auditDirect(sc, &auditInfo{kind: "ddl"}, err)
		return nil, err
	}
	res := &Result{Tag: plan.tag, Notices: plan.notices, PolicyVersion: policy.Version}
	info := &auditInfo{kind: "ddl"}
	if plan.tableID != 0 {
		info.tables = []uint64{plan.tableID}
	}
	if plan.noop {
		if err := db.audit.append(s.auditEntry(sc, info, nil), true); err != nil {
			return nil, db.poisonWith(err)
		}
		return res, nil
	}
	catalog := newCatalog(seq+1, plan.tables)
	catalog.Sequences = plan.sequences
	catalogJSON := catalog.toJSON()
	entry := s.auditEntry(sc, info, nil)
	entry.Source = fmt.Sprintf("data/%d/0", seq+1)
	entry.DataSeq = seq + 1
	rec := &walRecord{
		V: 1, Seq: seq + 1, Prev: head, PolicyVersion: policy.Version,
		PolicyHead: policy.Head, TimeMS: db.nowMS(), Catalog: &catalogJSON,
		Counters: plan.counters, Audit: []AuditEntry{entry}, Changes: plan.changes,
	}
	rec.Counters.NextRowID = max(rec.Counters.NextRowID, db.nextRowID.Load())
	newHead, err := db.appendWAL(rec)
	if err != nil {
		return nil, err
	}
	db.mu.Lock()
	db.applyRecord(rec, newHead, plan.prebuilt)
	db.mu.Unlock()
	if err := db.groupSyncWAL(rec.Seq); err != nil {
		return nil, err
	}
	if err := db.audit.append(entry, false); err != nil {
		return nil, db.poisonWith(err)
	}
	return res, nil
}

func requireOwner(sc *stmtCtx, schema *TableSchema) error {
	if schema.Virtual != "" {
		return pgerr.New(pgerr.InsufficientPrivilege, "permission denied for table %s", schema.Name)
	}
	if !sc.actor.isSuper() && schema.OwnerID != sc.actor.principal.ID {
		return pgerr.New(pgerr.InsufficientPrivilege, "must be owner of table %s", schema.Name)
	}
	return nil
}

func validateDefault(e sql.Expr) (string, error) {
	if e == nil {
		return "", nil
	}
	if hasParam(e) {
		return "", pgerr.New("42P02", "there is no parameter in a DEFAULT expression")
	}
	if containsAggregate(e) {
		return "", pgerr.New("42803", "aggregate functions are not allowed in DEFAULT")
	}
	b := &binder{params: newParamTypes(nil)}
	if _, err := b.bind(e, types.TypeUnknown); err != nil {
		return "", err
	}
	return sql.PrintExpr(e), nil
}

func (db *DB) planDDL(sc *stmtCtx, stmt sql.Statement) (*ddlPlan, error) {
	plan := &ddlPlan{counters: db.counters, tables: sc.catalog.tableList(), sequences: append([]SequenceDef(nil), sc.catalog.Sequences...)}
	switch st := stmt.(type) {
	case *sql.CreateTable:
		return db.planCreateTable(sc, plan, st)
	case *sql.DropTable:
		plan.tag = "DROP TABLE"
		for _, name := range st.Names {
			schema := sc.catalog.Tables[name]
			if schema == nil {
				if st.IfExists {
					plan.notices = append(plan.notices, Notice{"NOTICE", pgerr.UndefinedTable,
						fmt.Sprintf("table %q does not exist, skipping", name)})
					continue
				}
				return nil, pgerr.New(pgerr.UndefinedTable, "table %q does not exist", name)
			}
			if err := requireOwner(sc, schema); err != nil {
				return nil, err
			}
			for _, other := range plan.tables {
				for _, fk := range other.ForeignKeys {
					if fk.RefTableID == schema.ID && other.ID != schema.ID {
						return nil, pgerr.New(pgerr.DependentObjectsExist,
							"cannot drop table %q because other objects depend on it", schema.Name)
					}
				}
			}
			plan.tableID = schema.ID
			plan.tables = removeTable(plan.tables, schema.ID)
			kept := plan.sequences[:0]
			for _, seq := range plan.sequences {
				if seq.OwnerTableID != schema.ID {
					kept = append(kept, seq)
				}
			}
			plan.sequences = kept
			// Policy state for the ID is deliberately kept: PITR may bring
			// the table back, under its current policies.
		}
		plan.noop = len(plan.tables) == len(sc.catalog.byID)
		return plan, nil
	case *sql.CreateIndex:
		return db.planCreateIndex(sc, plan, st)
	case *sql.DropIndex:
		plan.tag = "DROP INDEX"
		for _, name := range st.Names {
			schema, idx := sc.catalog.indexByName(name)
			if idx == nil {
				if st.IfExists {
					plan.notices = append(plan.notices, Notice{"NOTICE", pgerr.UndefinedObject,
						fmt.Sprintf("index %q does not exist, skipping", name)})
					continue
				}
				return nil, pgerr.New(pgerr.UndefinedObject, "index %q does not exist", name)
			}
			if err := requireOwner(sc, schema); err != nil {
				return nil, err
			}
			current := schema
			for _, t := range plan.tables {
				if t.ID == schema.ID {
					current = t
				}
			}
			if idx.Constraint {
				return nil, pgerr.New(pgerr.DependentObjectsExist,
					"cannot drop index %q because constraint requires it", name)
			}
			for _, other := range sc.catalog.byID {
				for _, fk := range other.ForeignKeys {
					if fk.RefTableID == schema.ID && fk.RefColumnID == idx.ColumnID && idx.Unique {
						// Another unique index/constraint may still cover it.
						covered := len(current.PrimaryKey) == 1 && current.PrimaryKey[0] == idx.ColumnID
						for _, o := range current.Indexes {
							if o.ID != idx.ID && o.Unique && o.ColumnID == idx.ColumnID {
								covered = true
							}
						}
						if !covered {
							return nil, pgerr.New(pgerr.DependentObjectsExist,
								"cannot drop index %q because a foreign key requires it", name)
						}
					}
				}
			}
			// Mutate the plan's current schema, not the catalog's: dropping
			// several indexes in one statement must accumulate.
			updated := current.clone()
			updated.Indexes = removeIndex(updated.Indexes, idx.ID)
			if idx.Unique {
				// Drop the Uniques entry only when no unique index or
				// declared constraint still covers the column.
				covered := len(updated.PrimaryKey) == 1 && updated.PrimaryKey[0] == idx.ColumnID
				for _, other := range updated.Indexes {
					if other.Unique && other.ColumnID == idx.ColumnID {
						covered = true
					}
				}
				if !covered {
					updated.Uniques = removeUnique(updated.Uniques, idx.ColumnID)
				}
			}
			plan.tables = replaceTable(plan.tables, updated)
			plan.tableID = schema.ID
		}
		plan.noop = plan.tableID == 0
		return plan, nil
	case *sql.CreateSequence:
		plan.tag = "CREATE SEQUENCE"
		if sc.catalog.sequenceByName(st.Name) != nil || sc.catalog.Tables[st.Name] != nil {
			if st.IfNotExists {
				plan.noop = true
				plan.notices = []Notice{{"NOTICE", pgerr.DuplicateTable,
					fmt.Sprintf("relation %q already exists, skipping", st.Name)}}
				return plan, nil
			}
			return nil, pgerr.New(pgerr.DuplicateTable, "relation %q already exists", st.Name)
		}
		if st.Increment == 0 {
			return nil, pgerr.New(pgerr.InvalidParameterValue, "INCREMENT must not be zero")
		}
		if plan.counters.NextSeqID == 0 {
			plan.counters.NextSeqID = 1
		}
		plan.sequences = append(plan.sequences, SequenceDef{
			ID: plan.counters.NextSeqID, Name: st.Name, OwnerID: sc.actor.principal.ID,
			Start: st.Start, Increment: st.Increment,
		})
		plan.counters.NextSeqID++
		return plan, nil
	case *sql.DropSequence:
		plan.tag = "DROP SEQUENCE"
		for _, name := range st.Names {
			found := false
			kept := plan.sequences[:0]
			for _, seq := range plan.sequences {
				if seq.Name == name {
					found = true
					if !sc.actor.isSuper() && seq.OwnerID != sc.actor.principal.ID {
						return nil, pgerr.New(pgerr.InsufficientPrivilege, "must be owner of sequence %s", name)
					}
					if seq.OwnerTableID != 0 {
						return nil, pgerr.New(pgerr.DependentObjectsExist,
							"cannot drop sequence %q because a serial column depends on it", name)
					}
					continue
				}
				kept = append(kept, seq)
			}
			plan.sequences = kept
			if !found && !st.IfExists {
				return nil, pgerr.New(pgerr.UndefinedTable, "sequence %q does not exist", name)
			}
			plan.noop = len(plan.sequences) == len(sc.catalog.Sequences)
		}
		return plan, nil
	case *sql.AlterTable:
		return db.planAlterTable(sc, plan, st)
	}
	return nil, pgerr.New(pgerr.InternalError, "not DDL: %T", stmt)
}

func removeTable(tables []*TableSchema, id uint64) []*TableSchema {
	out := tables[:0]
	for _, t := range tables {
		if t.ID != id {
			out = append(out, t)
		}
	}
	return out
}

func replaceTable(tables []*TableSchema, updated *TableSchema) []*TableSchema {
	for i, t := range tables {
		if t.ID == updated.ID {
			tables[i] = updated
		}
	}
	return tables
}

func removeIndex(indexes []IndexDef, id uint64) []IndexDef {
	out := indexes[:0]
	for _, i := range indexes {
		if i.ID != id {
			out = append(out, i)
		}
	}
	return out
}

func removeUnique(uniques [][]uint64, columnID uint64) [][]uint64 {
	out := uniques[:0]
	for _, u := range uniques {
		if len(u) != 1 || u[0] != columnID {
			out = append(out, u)
		}
	}
	return out
}

func (db *DB) planCreateTable(sc *stmtCtx, plan *ddlPlan, st *sql.CreateTable) (*ddlPlan, error) {
	plan.tag = "CREATE TABLE"
	if existing := sc.catalog.Tables[st.Name]; existing != nil {
		if st.IfNotExists {
			plan.noop = true
			plan.tableID = existing.ID
			plan.notices = append(plan.notices, Notice{"NOTICE", pgerr.DuplicateTable,
				fmt.Sprintf("relation %q already exists, skipping", st.Name)})
			return plan, nil
		}
		return nil, pgerr.New(pgerr.DuplicateTable, "relation %q already exists", st.Name)
	}
	if virtualTable(st.Name) != nil || sc.catalog.sequenceByName(st.Name) != nil {
		return nil, pgerr.New(pgerr.DuplicateTable, "relation %q already exists", st.Name)
	}
	schema := &TableSchema{
		ID: plan.counters.NextTableID, Name: st.Name, OwnerID: sc.actor.principal.ID,
	}
	plan.counters.NextTableID++
	plan.tableID = schema.ID
	seen := map[string]bool{}
	var columnPK []string
	for _, def := range st.Columns {
		if seen[def.Name] {
			return nil, pgerr.New(pgerr.DuplicateColumn, "column %q specified more than once", def.Name)
		}
		seen[def.Name] = true
		defText, err := validateDefault(def.Default)
		if err != nil {
			return nil, err
		}
		col := Column{
			ID: plan.counters.NextColumnID, Name: def.Name, Type: def.Type,
			VarcharLen: def.VarcharLen, Phys: schema.NextPhys,
			NotNull: def.NotNull, Default: defText,
		}
		plan.counters.NextColumnID++
		schema.NextPhys++
		schema.Columns = append(schema.Columns, col)
		if def.PrimaryKey {
			columnPK = append(columnPK, def.Name)
		}
		if def.Unique {
			schema.Uniques = append(schema.Uniques, []uint64{col.ID})
		}
	}
	for i, def := range st.Columns {
		if !def.Serial {
			continue
		}
		seqName := fmt.Sprintf("%s_%s_seq", st.Name, def.Name)
		if sc.catalog.sequenceByName(seqName) != nil || sc.catalog.Tables[seqName] != nil {
			return nil, pgerr.New(pgerr.DuplicateTable, "relation %q already exists", seqName)
		}
		plan.sequences = append(plan.sequences, SequenceDef{
			ID: plan.counters.NextSeqID, Name: seqName, OwnerID: sc.actor.principal.ID,
			OwnerTableID: schema.ID, Start: 1, Increment: 1,
		})
		plan.counters.NextSeqID++
		schema.Columns[i].Default = fmt.Sprintf("nextval('%s')", seqName)
	}
	pkNames := st.PrimaryKey
	if len(columnPK) > 0 && len(pkNames) > 0 {
		return nil, pgerr.New(pgerr.InvalidTableDefinition, "multiple primary keys for table %q are not allowed", st.Name)
	}
	if len(columnPK) > 0 {
		pkNames = columnPK
	}
	for _, name := range pkNames {
		col := schema.columnByName(name)
		if col == nil {
			return nil, pgerr.New(pgerr.UndefinedColumn, "column %q named in key does not exist", name)
		}
		col.NotNull = true
		schema.PrimaryKey = append(schema.PrimaryKey, col.ID)
	}
	for _, unique := range st.Uniques {
		var ids []uint64
		for _, name := range unique {
			col := schema.columnByName(name)
			if col == nil {
				return nil, pgerr.New(pgerr.UndefinedColumn, "column %q named in key does not exist", name)
			}
			ids = append(ids, col.ID)
		}
		schema.Uniques = append(schema.Uniques, ids)
	}
	// Single-column PK/UNIQUE get B-tree indexes (unique checks and point
	// lookups both need them); composite constraints scan.
	indexed := map[uint64]bool{}
	addIndex := func(columnID uint64, name string) {
		if indexed[columnID] {
			return
		}
		indexed[columnID] = true
		schema.Indexes = append(schema.Indexes, IndexDef{
			ID: plan.counters.NextIndexID, Name: name, ColumnID: columnID, Unique: true, Constraint: true,
		})
		plan.counters.NextIndexID++
	}
	if len(schema.PrimaryKey) == 1 {
		addIndex(schema.PrimaryKey[0], st.Name+"_pkey")
	}
	for _, unique := range schema.Uniques {
		if len(unique) == 1 {
			col := schema.columnByID(unique[0])
			addIndex(unique[0], fmt.Sprintf("%s_%s_key", st.Name, col.Name))
		}
	}
	for _, idx := range schema.Indexes {
		if _, taken := sc.catalog.indexByName(idx.Name); taken != nil || sc.catalog.Tables[idx.Name] != nil {
			return nil, pgerr.New(pgerr.DuplicateTable, "relation %q already exists", idx.Name)
		}
	}
	for _, def := range st.Columns {
		st.Checks = append(st.Checks, def.Checks...)
	}
	for _, check := range st.Checks {
		if hasParam(check) || containsAggregate(check) {
			return nil, pgerr.New("42P02", "parameters and aggregates are not allowed in CHECK")
		}
		b := &binder{scope: []scopeEntry{{alias: schema.Name, schema: schema}}, params: newParamTypes(nil)}
		if _, err := b.bind(check, types.TypeBool); err != nil {
			return nil, err
		}
		schema.Checks = append(schema.Checks, sql.PrintExpr(check))
	}
	var fkDefs []struct{ Column, RefTable, RefColumn string }
	for _, def := range st.Columns {
		if def.RefTable != "" {
			fkDefs = append(fkDefs, struct{ Column, RefTable, RefColumn string }{def.Name, def.RefTable, def.RefColumn})
		}
	}
	for _, fk := range st.ForeignKeys {
		fkDefs = append(fkDefs, struct{ Column, RefTable, RefColumn string }{fk.Column, fk.RefTable, fk.RefColumn})
	}
	if err := resolveForeignKeys(sc, schema, fkDefs); err != nil {
		return nil, err
	}
	plan.tables = append(plan.tables, schema)
	return plan, nil
}

func (db *DB) planCreateIndex(sc *stmtCtx, plan *ddlPlan, st *sql.CreateIndex) (*ddlPlan, error) {
	plan.tag = "CREATE INDEX"
	schema, err := resolveTable(sc.catalog, st.Table)
	if err != nil {
		return nil, err
	}
	if err := requireOwner(sc, schema); err != nil {
		return nil, err
	}
	col := schema.columnByName(st.Column)
	if col == nil {
		return nil, pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", st.Column)
	}
	name := st.Name
	if name == "" {
		name = fmt.Sprintf("%s_%s_idx", schema.Name, col.Name)
		for n := 1; ; n++ {
			if _, taken := sc.catalog.indexByName(name); taken == nil {
				break
			}
			name = fmt.Sprintf("%s_%s_idx%d", schema.Name, col.Name, n)
		}
	}
	if _, taken := sc.catalog.indexByName(name); taken != nil || sc.catalog.Tables[name] != nil {
		if st.IfNotExists {
			plan.noop = true
			plan.tableID = schema.ID
			plan.notices = append(plan.notices, Notice{"NOTICE", pgerr.DuplicateTable,
				fmt.Sprintf("relation %q already exists, skipping", name)})
			return plan, nil
		}
		return nil, pgerr.New(pgerr.DuplicateTable, "relation %q already exists", name)
	}
	h := db.heaps[schema.ID]
	if h == nil {
		h = newHeapTable()
	}
	if st.Unique {
		seen := map[string]bool{}
		for _, rowID := range h.order {
			if v := visibleAt(h.rows[rowID], db.seq); v != nil {
				key := colValue(v.Values, col)
				if key.IsNull() {
					continue
				}
				if seen[key.Key()] {
					return nil, pgerr.New(pgerr.UniqueViolation,
						"could not create unique index %q: table contains duplicate values", name)
				}
				seen[key.Key()] = true
			}
		}
	}
	updated := schema.clone()
	idx := IndexDef{ID: plan.counters.NextIndexID, Name: name, ColumnID: col.ID, Unique: st.Unique}
	plan.counters.NextIndexID++
	if st.Unique {
		already := false
		for _, u := range updated.Uniques {
			if len(u) == 1 && u[0] == col.ID {
				already = true
			}
		}
		if len(updated.PrimaryKey) == 1 && updated.PrimaryKey[0] == col.ID {
			already = true
		}
		if !already {
			idx.OwnsUnique = true
			updated.Uniques = append(updated.Uniques, []uint64{col.ID})
		}
	}
	updated.Indexes = append(updated.Indexes, idx)
	plan.tables = replaceTable(plan.tables, updated)
	plan.tableID = schema.ID
	plan.prebuilt = map[uint64]*btree.Tree{idx.ID: buildIndex(h, updated, idx)}
	return plan, nil
}

func (db *DB) planAlterTable(sc *stmtCtx, plan *ddlPlan, st *sql.AlterTable) (*ddlPlan, error) {
	plan.tag = "ALTER TABLE"
	schema, err := resolveTable(sc.catalog, st.Table)
	if err != nil {
		return nil, err
	}
	if err := requireOwner(sc, schema); err != nil {
		return nil, err
	}
	plan.tableID = schema.ID
	updated := schema.clone()
	switch {
	case st.AddColumn != nil:
		def := st.AddColumn
		if schema.columnByName(def.Name) != nil {
			if st.AddIfNotEx {
				plan.noop = true
				plan.notices = append(plan.notices, Notice{"NOTICE", pgerr.DuplicateColumn,
					fmt.Sprintf("column %q of relation %q already exists, skipping", def.Name, schema.Name)})
				return plan, nil
			}
			return nil, pgerr.New(pgerr.DuplicateColumn,
				"column %q of relation %q already exists", def.Name, schema.Name)
		}
		if def.PrimaryKey || def.Unique {
			return nil, pgerr.Unsupported("PRIMARY KEY/UNIQUE in ADD COLUMN")
		}
		defText, err := validateDefault(def.Default)
		if err != nil {
			return nil, err
		}
		col := Column{
			ID: plan.counters.NextColumnID, Name: def.Name, Type: def.Type,
			VarcharLen: def.VarcharLen, Phys: updated.NextPhys,
			NotNull: def.NotNull, Default: defText,
		}
		plan.counters.NextColumnID++
		updated.NextPhys++
		if def.Default != nil {
			// Evaluate once at DDL time: existing rows read this value
			// without a rewrite (online schema change in the small).
			b := &binder{params: newParamTypes(nil)}
			n, err := b.bind(def.Default, def.Type)
			if err != nil {
				return nil, err
			}
			v, err := sc.env(nil).eval(n)
			if err != nil {
				return nil, err
			}
			if v, err = types.Coerce(v, def.Type); err != nil {
				return nil, err
			}
			if !v.IsNull() {
				col.Fill = &v
			}
		}
		if col.NotNull && col.Fill == nil && !def.Serial {
			if h := db.heaps[schema.ID]; h != nil && h.live > 0 {
				return nil, pgerr.New(pgerr.NotNullViolation,
					"column %q of relation %q contains null values", def.Name, schema.Name)
			}
		}
		updated.Columns = append(updated.Columns, col)
		if def.RefTable != "" {
			return nil, pgerr.Unsupported("ADD COLUMN with REFERENCES (create the table with the foreign key)")
		}
		if def.Serial {
			seqName := fmt.Sprintf("%s_%s_seq", schema.Name, def.Name)
			if sc.catalog.sequenceByName(seqName) != nil {
				return nil, pgerr.New(pgerr.DuplicateTable, "relation %q already exists", seqName)
			}
			if plan.counters.NextSeqID == 0 {
				plan.counters.NextSeqID = 1
			}
			plan.sequences = append(plan.sequences, SequenceDef{
				ID: plan.counters.NextSeqID, Name: seqName, OwnerID: sc.actor.principal.ID,
				OwnerTableID: schema.ID, Start: 1, Increment: 1,
			})
			plan.counters.NextSeqID++
			updated.Columns[len(updated.Columns)-1].Default = fmt.Sprintf("nextval('%s')", seqName)
			// Backfill existing rows in the same DDL record, as PostgreSQL.
			def := plan.sequences[len(plan.sequences)-1]
			if h := db.heaps[schema.ID]; h != nil {
				for _, rowID := range h.order {
					if v := visibleAt(h.rows[rowID], db.seq); v != nil {
						n, err := db.nextval(&def)
						if err != nil {
							return nil, err
						}
						values := fullWidth(updated, v.Values)
						values[col.Phys] = types.Int(n)
						plan.changes = append(plan.changes, rowChange{TableID: schema.ID, RowID: rowID, Values: values})
					}
				}
			}
		}
		for _, check := range def.Checks {
			if hasParam(check) || containsAggregate(check) {
				return nil, pgerr.New("42P02", "parameters and aggregates are not allowed in CHECK")
			}
			b := &binder{scope: []scopeEntry{{alias: schema.Name, schema: updated}}, params: newParamTypes(nil)}
			n, err := b.bind(check, types.TypeBool)
			if err != nil {
				return nil, err
			}
			if len(plan.changes) > 0 {
				for _, ch := range plan.changes {
					if err := sc.checkConstraints(updated, []*bound{n}, ch.Values); err != nil {
						return nil, err
					}
				}
			} else if h := db.heaps[schema.ID]; h != nil {
				for _, rowID := range h.order {
					if v := visibleAt(h.rows[rowID], db.seq); v != nil {
						if err := sc.checkConstraints(updated, []*bound{n}, fullWidth(updated, v.Values)); err != nil {
							return nil, err
						}
					}
				}
			}
			updated.Checks = append(updated.Checks, sql.PrintExpr(check))
		}
	case st.DropColumn != "":
		col := schema.columnByName(st.DropColumn)
		if col == nil {
			if st.DropIfExists {
				plan.noop = true
				plan.notices = append(plan.notices, Notice{"NOTICE", pgerr.UndefinedColumn,
					fmt.Sprintf("column %q of relation %q does not exist, skipping", st.DropColumn, schema.Name)})
				return plan, nil
			}
			return nil, pgerr.New(pgerr.UndefinedColumn,
				"column %q of relation %q does not exist", st.DropColumn, schema.Name)
		}
		if err := checkColumnDependencies(sc, schema, col); err != nil {
			return nil, err
		}
		if len(schema.Columns) == 1 {
			return nil, pgerr.New(pgerr.InvalidTableDefinition, "cannot drop the only column of table %q", schema.Name)
		}
		cols := updated.Columns[:0]
		for _, c := range schema.Columns {
			if c.ID != col.ID {
				cols = append(cols, c)
			}
		}
		updated.Columns = cols
		keptSeqs := plan.sequences[:0]
		for _, seq := range plan.sequences {
			if !(seq.OwnerTableID == schema.ID && seq.Name == schema.Name+"_"+col.Name+"_seq") {
				keptSeqs = append(keptSeqs, seq)
			}
		}
		plan.sequences = keptSeqs
	default:
		return nil, pgerr.New(pgerr.InternalError, "empty ALTER TABLE")
	}
	plan.tables = replaceTable(plan.tables, updated)
	return plan, nil
}

// checkColumnDependencies blocks DROP COLUMN under a policy, index, or
// constraint. Policies in the current policy plane count even if RLS is
// disabled — re-enabling must not find a dead slot.
func checkColumnDependencies(sc *stmtCtx, schema *TableSchema, col *Column) error {
	dependent := func(what string) error {
		return pgerr.New(pgerr.DependentObjectsExist,
			"cannot drop column %q because %s depends on it", col.Name, what)
	}
	for _, idx := range schema.Indexes {
		if idx.ColumnID == col.ID {
			return dependent("index " + idx.Name)
		}
	}
	for _, id := range schema.PrimaryKey {
		if id == col.ID {
			return dependent("the primary key")
		}
	}
	for _, u := range schema.Uniques {
		for _, id := range u {
			if id == col.ID {
				return dependent("a unique constraint")
			}
		}
	}
	for _, text := range schema.Checks {
		if expr, err := sql.ParseExprText(text); err == nil {
			for _, name := range columnNamesOf(expr) {
				if name == col.Name {
					return dependent("a check constraint")
				}
			}
		}
	}
	for _, fk := range schema.ForeignKeys {
		if fk.ColumnID == col.ID {
			return dependent("a foreign key constraint")
		}
	}
	for _, other := range sc.catalog.byID {
		for _, fk := range other.ForeignKeys {
			if fk.RefTableID == schema.ID && fk.RefColumnID == col.ID {
				return dependent("a foreign key constraint")
			}
		}
	}
	if tp := sc.policy.tables[schema.ID]; tp != nil {
		for _, pol := range tp.Policies {
			for _, cols := range []map[string]uint64{pol.UsingCols, pol.CheckCols} {
				for _, id := range cols {
					if id == col.ID {
						return dependent("policy " + pol.Name)
					}
				}
			}
		}
	}
	return nil
}
