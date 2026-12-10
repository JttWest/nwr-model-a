package engine

import (
	"slices"

	"github.com/JttWest/nwr-model-a/internal/types"
)

// The virtual pg_catalog set is deliberately small: pg_type, pg_namespace,
// pg_database, pg_range, pg_class, pg_attribute — the shapes pgx actually
// queries (verified against pgx v5.7.2 source: LoadType, composite fields).
// Rows are semantically true for the types and tables privdb models;
// everything else in pg_catalog is an honest 42P01, never pattern-matched
// fake catalog SQL. Catalog metadata is public, as PostgreSQL; psql \d
// still will not work (it needs far more), docs say so.

const virtualIDBase = ^uint64(0) - 1000

func virtualSchema(id uint64, name string, cols []struct {
	name string
	typ  types.Type
}) *TableSchema {
	schema := &TableSchema{ID: id, Name: name, Virtual: name, NextPhys: len(cols)}
	for i, c := range cols {
		schema.Columns = append(schema.Columns, Column{
			ID: id + uint64(i) + 1, Name: c.name, Type: c.typ, Phys: i,
		})
	}
	return schema
}

func virtualTable(name string) *TableSchema {
	type col = struct {
		name string
		typ  types.Type
	}
	switch name {
	case "pg_catalog.pg_type", "pg_type":
		return virtualSchema(virtualIDBase, "pg_type", []col{
			{"oid", types.TypeInt}, {"typname", types.TypeText},
			{"typnamespace", types.TypeInt}, {"typlen", types.TypeInt},
			{"typbyval", types.TypeBool}, {"typtype", types.TypeText},
			{"typcategory", types.TypeText}, {"typispreferred", types.TypeBool},
			{"typisdefined", types.TypeBool}, {"typdelim", types.TypeText},
			{"typarray", types.TypeInt}, {"typelem", types.TypeInt},
			{"typinput", types.TypeText}, {"typoutput", types.TypeText},
			{"typreceive", types.TypeText}, {"typsend", types.TypeText},
			{"typbasetype", types.TypeInt}, {"typrelid", types.TypeInt},
		})
	case "pg_catalog.pg_namespace", "pg_namespace":
		return virtualSchema(virtualIDBase+100, "pg_namespace", []col{
			{"oid", types.TypeInt}, {"nspname", types.TypeText}, {"nspowner", types.TypeInt},
		})
	case "pg_catalog.pg_database", "pg_database":
		return virtualSchema(virtualIDBase+200, "pg_database", []col{
			{"oid", types.TypeInt}, {"datname", types.TypeText}, {"datdba", types.TypeInt},
		})
	case "pg_catalog.pg_range", "pg_range":
		return virtualSchema(virtualIDBase+300, "pg_range", []col{
			{"rngtypid", types.TypeInt}, {"rngsubtype", types.TypeInt},
			{"rngmultitypid", types.TypeInt},
		})
	case "pg_catalog.pg_class", "pg_class":
		return virtualSchema(virtualIDBase+400, "pg_class", []col{
			{"oid", types.TypeInt}, {"relname", types.TypeText},
			{"relnamespace", types.TypeInt}, {"reltype", types.TypeInt},
			{"relkind", types.TypeText}, {"relowner", types.TypeInt},
			{"relrowsecurity", types.TypeBool}, {"relnatts", types.TypeInt},
		})
	case "pg_catalog.pg_attribute", "pg_attribute":
		return virtualSchema(virtualIDBase+500, "pg_attribute", []col{
			{"attrelid", types.TypeInt}, {"attname", types.TypeText},
			{"atttypid", types.TypeInt}, {"attnum", types.TypeInt},
			{"attnotnull", types.TypeBool}, {"attisdropped", types.TypeBool}, {"atttypmod", types.TypeInt},
		})
	case "information_schema.tables":
		return virtualSchema(virtualIDBase+600, "tables", []col{
			{"table_catalog", types.TypeText}, {"table_schema", types.TypeText},
			{"table_name", types.TypeText}, {"table_type", types.TypeText},
		})
	case "information_schema.columns":
		return virtualSchema(virtualIDBase+700, "columns", []col{
			{"table_catalog", types.TypeText}, {"table_schema", types.TypeText},
			{"table_name", types.TypeText}, {"column_name", types.TypeText},
			{"ordinal_position", types.TypeInt}, {"data_type", types.TypeText},
			{"is_nullable", types.TypeText}, {"column_default", types.TypeText},
			{"character_maximum_length", types.TypeInt},
		})
	case "pg_catalog.pg_roles", "pg_roles":
		return virtualSchema(virtualIDBase+800, "pg_roles", []col{
			{"oid", types.TypeInt}, {"rolname", types.TypeText},
			{"rolsuper", types.TypeBool}, {"rolcanlogin", types.TypeBool},
		})
	case "pg_catalog.pg_indexes", "pg_indexes":
		return virtualSchema(virtualIDBase+900, "pg_indexes", []col{
			{"schemaname", types.TypeText}, {"tablename", types.TypeText},
			{"indexname", types.TypeText}, {"indexdef", types.TypeText},
		})
	}
	return nil
}

// tableOID is the stable catalog OID for a real table.
func tableOID(id uint64) int64 { return int64(16384 + id) }

func (db *DB) virtualRows(schema *TableSchema, sc *stmtCtx) []rowData {
	catalog := sc.catalog
	var raw [][]types.Value
	switch schema.Virtual {
	case "pg_type":
		// oid, name, len, byval, category, preferred, array oid
		for _, t := range []struct {
			oid, length, array int64
			name, category     string
			byval, preferred   bool
		}{
			{16, 1, 1000, "bool", "B", true, true},
			{20, 8, 1016, "int8", "N", true, false},
			{21, 2, 1005, "int2", "N", true, false},
			{23, 4, 1007, "int4", "N", true, true},
			{25, -1, 1009, "text", "S", false, true},
			{700, 4, 1021, "float4", "N", true, false},
			{701, 8, 1022, "float8", "N", true, true},
			{705, -1, 0, "unknown", "X", false, false},
			{1042, -1, 1014, "bpchar", "S", false, false},
			{1043, -1, 1015, "varchar", "S", false, false},
			{18, 1, 1002, "char", "S", true, false},
			{19, 64, 1003, "name", "S", false, false},
			{26, 4, 1028, "oid", "N", true, false},
			{2205, 4, 0, "regclass", "N", true, false},
			{2206, 4, 0, "regtype", "N", true, false},
			{1184, 8, 1185, "timestamptz", "D", true, true},
			{1114, 8, 1115, "timestamp", "D", true, false},
		} {
			raw = append(raw, []types.Value{
				types.Int(t.oid), types.Text(t.name), types.Int(11), types.Int(t.length),
				types.Bool(t.byval), types.Text("b"), types.Text(t.category),
				types.Bool(t.preferred), types.Bool(true), types.Text(","),
				types.Int(t.array), types.Int(0),
				types.Text(t.name + "in"), types.Text(t.name + "out"),
				types.Text(t.name + "recv"), types.Text(t.name + "send"), types.Int(0), types.Int(0),
			})
		}
	case "pg_namespace":
		raw = [][]types.Value{
			{types.Int(11), types.Text("pg_catalog"), types.Int(10)},
			{types.Int(2200), types.Text("public"), types.Int(10)},
			{types.Int(13231), types.Text("information_schema"), types.Int(10)},
		}
	case "pg_database":
		raw = [][]types.Value{{types.Int(16384), types.Text(db.dbName), types.Int(10)}}
	case "pg_range":
		// No range types modeled: empty is the true answer.
	case "pg_class":
		policy := sc.policy
		for _, t := range catalog.tableList() {
			raw = append(raw, []types.Value{
				types.Int(tableOID(t.ID)), types.Text(t.Name), types.Int(2200),
				types.Int(0), types.Text("r"), types.Int(int64(t.OwnerID)),
				types.Bool(policy.rlsEnabled(t.ID)), types.Int(int64(t.NextPhys)),
			})
			for _, idx := range t.Indexes {
				raw = append(raw, []types.Value{
					types.Int(tableOID(100000 + idx.ID)), types.Text(idx.Name), types.Int(2200),
					types.Int(0), types.Text("i"), types.Int(int64(t.OwnerID)),
					types.Bool(false), types.Int(1),
				})
			}
		}
		slices.SortFunc(raw, func(a, b []types.Value) int { return int(a[0].I - b[0].I) })
	case "pg_attribute":
		for _, t := range catalog.tableList() {
			for _, col := range t.Columns {
				raw = append(raw, []types.Value{
					types.Int(tableOID(t.ID)), types.Text(col.Name),
					types.Int(int64(col.Type.OID())), types.Int(int64(col.Phys + 1)),
					types.Bool(col.NotNull), types.Bool(false), types.Int(-1),
				})
			}
		}
	case "tables":
		for _, t := range catalog.tableList() {
			if !sc.canSeeTable(t) {
				continue
			}
			raw = append(raw, []types.Value{
				types.Text(db.dbName), types.Text("public"), types.Text(t.Name), types.Text("BASE TABLE"),
			})
		}
	case "columns":
		for _, t := range catalog.tableList() {
			for i, col := range t.Columns {
				if !sc.policy.hasColumnPriv(sc.actor, t, col.ID, "SELECT") &&
					!sc.policy.hasColumnPriv(sc.actor, t, col.ID, "INSERT") &&
					!sc.policy.hasColumnPriv(sc.actor, t, col.ID, "UPDATE") {
					continue // information_schema is privilege-filtered, unlike pg_catalog
				}
				nullable := "YES"
				if col.NotNull {
					nullable = "NO"
				}
				def := types.Null
				if col.Default != "" {
					def = types.Text(col.Default)
				}
				maxLen := types.Null
				if col.VarcharLen > 0 {
					maxLen = types.Int(int64(col.VarcharLen))
				}
				raw = append(raw, []types.Value{
					types.Text(db.dbName), types.Text("public"), types.Text(t.Name),
					types.Text(col.Name), types.Int(int64(i + 1)), types.Text(col.Type.String()),
					types.Text(nullable), def, maxLen,
				})
			}
		}
	case "pg_roles":
		for _, p := range sc.policy.state.Principals {
			raw = append(raw, []types.Value{
				types.Int(int64(p.ID)), types.Text(p.Name), types.Bool(p.Super), types.Bool(p.Login),
			})
		}
	case "pg_indexes":
		for _, t := range catalog.tableList() {
			for _, idx := range t.Indexes {
				col := t.columnByID(idx.ColumnID)
				unique := ""
				if idx.Unique {
					unique = "UNIQUE "
				}
				raw = append(raw, []types.Value{
					types.Text("public"), types.Text(t.Name), types.Text(idx.Name),
					types.Text("CREATE " + unique + "INDEX " + idx.Name + " ON public." + t.Name + " USING btree (" + col.Name + ")"),
				})
			}
		}
	}
	out := make([]rowData, len(raw))
	for i, values := range raw {
		out[i] = rowData{values: values, rowID: uint64(i + 1), present: true}
	}
	return out
}

func (sc *stmtCtx) canSeeTable(t *TableSchema) bool {
	for _, priv := range []string{"SELECT", "INSERT", "UPDATE", "DELETE"} {
		if sc.policy.hasTablePriv(sc.actor, t, priv) {
			return true
		}
	}
	for _, col := range t.Columns {
		if sc.policy.hasColumnPriv(sc.actor, t, col.ID, "SELECT") {
			return true
		}
	}
	return false
}
