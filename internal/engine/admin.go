package engine

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/JttWest/nwr-model-a/internal/auth"
	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/sql"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Policy statements mutate a clone of the current state under policyMu,
// append one full-snapshot record, fsync, then publish through the atomic
// pointer. Holding the mutex across validate->append->publish is what keeps
// two concurrent revocations from losing each other.

type policyPlan struct {
	state   *policyState
	tag     string
	notices []Notice
	tableID uint64
	noop    bool
}

func (db *DB) execPolicyStatement(ctx context.Context, s *Session, stmt sql.Statement) (*Result, error) {
	if err := db.checkPoison(); err != nil {
		return nil, err
	}
	db.policyMu.Lock()
	defer db.policyMu.Unlock()
	// Gate across plan+append: DDL holding gate.R cannot interleave a
	// DROP COLUMN under a policy being created on it.
	db.policyGate.Lock()
	defer db.policyGate.Unlock()
	if err := db.checkPoison(); err != nil {
		return nil, err
	}
	db.mu.RLock()
	policy := db.policy.Load()
	if policy.actor(s.principalID) == nil {
		db.mu.RUnlock()
		return nil, pgerr.New(pgerr.InvalidAuthorization, "role %q does not exist", s.username)
	}
	sc := &stmtCtx{
		ctx: ctx, db: db, session: s, actor: policy.actor(s.principalID),
		policy: policy, snapshot: db.seq, catalog: db.latestCatalog(),
		policyCache: map[string]*rlsFilter{},
	}
	plan, err := db.planPolicy(sc, stmt)
	db.mu.RUnlock()
	if err != nil {
		s.auditDirect(sc, &auditInfo{kind: "policy"}, err)
		return nil, err
	}
	info := &auditInfo{kind: "policy"}
	if plan.tableID != 0 {
		info.tables = []uint64{plan.tableID}
	}
	if plan.noop {
		if err := db.audit.append(s.auditEntry(sc, info, nil), true); err != nil {
			return nil, db.poisonWith(err)
		}
		return &Result{Tag: plan.tag, Notices: plan.notices, PolicyVersion: policy.Version}, nil
	}
	plan.state.Version = policy.Version + 1
	entry := s.auditEntry(sc, info, nil)
	entry.PolicyVersion = plan.state.Version // the version this change created
	entry.Source = fmt.Sprintf("policy/%d", plan.state.Version)
	rec := &policyRecord{
		V: 1, Prev: policy.Head, TimeMS: db.nowMS(), State: plan.state, Audit: entry,
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err := db.policyLog.Append(plan.state.Version, payload); err != nil {
		return nil, db.poisonWith(err)
	}
	set, err := newPolicySet(plan.state, hashPayload(payload))
	if err != nil {
		return nil, db.poisonWith(err)
	}
	db.policy.Store(set)
	db.policyHeads[set.Version] = set.Head
	if err := db.audit.append(entry, false); err != nil {
		return nil, db.poisonWith(err)
	}
	return &Result{Tag: plan.tag, Notices: plan.notices, PolicyVersion: plan.state.Version}, nil
}

func requireSuper(sc *stmtCtx, what string) error {
	if !sc.actor.isSuper() {
		return pgerr.New(pgerr.InsufficientPrivilege, "must be superuser to %s", what)
	}
	return nil
}

func resolveGrantee(state *policyState, name string) (uint64, error) {
	if name == "public" {
		return PublicID, nil
	}
	if p := state.principalByName(name); p != nil {
		return p.ID, nil
	}
	return 0, pgerr.New(pgerr.UndefinedObject, "role %q does not exist", name)
}

func (db *DB) planPolicy(sc *stmtCtx, stmt sql.Statement) (*policyPlan, error) {
	plan := &policyPlan{state: sc.policy.state.clone()}
	switch st := stmt.(type) {
	case *sql.AlterTable: // RLS flags live here, never in the catalog
		schema, err := resolveTable(sc.catalog, st.Table)
		if err != nil {
			return nil, err
		}
		if err := requireOwner(sc, schema); err != nil {
			return nil, err
		}
		plan.tag, plan.tableID = "ALTER TABLE", schema.ID
		switch st.RLS {
		case "enable":
			plan.state.table(schema.ID, true).RLSEnabled = true
		case "disable":
			plan.state.table(schema.ID, true).RLSEnabled = false
		default: // force / no force: owners never bypass here
			plan.noop = true
			plan.notices = []Notice{{"NOTICE", "00000",
				"FORCE ROW LEVEL SECURITY is a no-op in privdb: table owners never bypass row policies"}}
		}
		return plan, nil
	case *sql.CreatePolicy:
		return db.planCreatePolicy(sc, plan, st)
	case *sql.DropPolicy:
		schema, err := resolveTable(sc.catalog, st.Table)
		if err != nil {
			return nil, err
		}
		if err := requireOwner(sc, schema); err != nil {
			return nil, err
		}
		plan.tag, plan.tableID = "DROP POLICY", schema.ID
		tp := plan.state.table(schema.ID, true)
		for i, pol := range tp.Policies {
			if pol.Name == st.Name {
				tp.Policies = append(tp.Policies[:i], tp.Policies[i+1:]...)
				return plan, nil
			}
		}
		if st.IfExists {
			plan.noop = true
			plan.notices = []Notice{{"NOTICE", pgerr.UndefinedObject,
				fmt.Sprintf("policy %q for table %q does not exist, skipping", st.Name, st.Table)}}
			return plan, nil
		}
		return nil, pgerr.New(pgerr.UndefinedObject, "policy %q for table %q does not exist", st.Name, st.Table)
	case *sql.Grant:
		return db.planGrant(sc, plan, st)
	case *sql.CreateRole:
		if err := requireSuper(sc, "create roles"); err != nil {
			return nil, err
		}
		if plan.state.principalByName(st.Name) != nil || st.Name == "public" {
			return nil, pgerr.New(pgerr.DuplicateObject, "role %q already exists", st.Name)
		}
		p := Principal{
			ID: plan.state.NextPrincipalID, Name: st.Name,
			Login: st.Login, Super: st.Super,
		}
		plan.state.NextPrincipalID++
		if st.Password != nil {
			v, err := auth.NewVerifier(*st.Password)
			if err != nil {
				return nil, pgerr.New(pgerr.InvalidParameterValue, "%s", err)
			}
			p.Verifier = v.String()
		}
		plan.state.Principals = append(plan.state.Principals, p)
		plan.tag = "CREATE ROLE"
		return plan, nil
	case *sql.AlterRole:
		return db.planAlterRole(sc, plan, st)
	case *sql.DropRole:
		return db.planDropRole(sc, plan, st)
	}
	return nil, pgerr.New(pgerr.InternalError, "not a policy statement: %T", stmt)
}

// policyFuncs is the whitelist for policy expressions: deterministic,
// row-local, no session mutation, no admin functions.
var policyFuncs = map[string]bool{
	"lower": true, "upper": true, "length": true, "abs": true,
	"coalesce": true, "nullif": true, "trim": true, "btrim": true,
	"starts_with": true, "concat": true, "greatest": true, "least": true,
}

func validatePolicyExpr(schema *TableSchema, e sql.Expr) (string, map[string]uint64, error) {
	if e == nil {
		return "", nil, nil
	}
	if hasParam(e) {
		return "", nil, pgerr.New("42P02", "parameters are not allowed in policy expressions")
	}
	if containsAggregate(e) {
		return "", nil, pgerr.New("42803", "aggregate functions are not allowed in policy expressions")
	}
	var bad error
	cols := map[string]uint64{}
	walkExpr(e, func(x sql.Expr) {
		switch x := x.(type) {
		case *sql.FuncCall:
			if !policyFuncs[x.Name] {
				bad = pgerr.Unsupported("function " + x.Name + " in a policy expression")
			}
		case *sql.ColumnRef:
			if x.Qualifier != "" && x.Qualifier != schema.Name {
				bad = pgerr.New(pgerr.UndefinedTable, "missing FROM-clause entry for table %q", x.Qualifier)
				return
			}
			col := schema.columnByName(x.Name)
			if col == nil {
				bad = pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", x.Name)
				return
			}
			cols[x.Name] = col.ID
		case *sql.Default:
			bad = pgerr.New(pgerr.SyntaxError, "DEFAULT is not allowed in a policy expression")
		}
	})
	if bad != nil {
		return "", nil, bad
	}
	// Bind once now so type/function errors surface at CREATE, not per row.
	b := &binder{
		scope:  []scopeEntry{{alias: schema.Name, schema: schema}},
		params: newParamTypes(nil), policyCols: cols,
	}
	if _, err := b.bind(e, types.TypeBool); err != nil {
		return "", nil, err
	}
	return sql.PrintExpr(e), cols, nil
}

func (db *DB) planCreatePolicy(sc *stmtCtx, plan *policyPlan, st *sql.CreatePolicy) (*policyPlan, error) {
	schema, err := resolveTable(sc.catalog, st.Table)
	if err != nil {
		return nil, err
	}
	if err := requireOwner(sc, schema); err != nil {
		return nil, err
	}
	plan.tag, plan.tableID = "CREATE POLICY", schema.ID
	tp := plan.state.table(schema.ID, true)
	for _, pol := range tp.Policies {
		if pol.Name == st.Name {
			return nil, pgerr.New(pgerr.DuplicateObject,
				"policy %q for table %q already exists", st.Name, st.Table)
		}
	}
	using, check := st.Using, st.WithCheck
	switch st.Command {
	case "INSERT":
		if using != nil {
			return nil, pgerr.New(pgerr.SyntaxError, "only WITH CHECK expression allowed for INSERT")
		}
		if check == nil {
			check = &sql.Literal{Val: types.Bool(true)}
		}
	case "SELECT", "DELETE":
		if check != nil {
			return nil, pgerr.New(pgerr.SyntaxError, "WITH CHECK cannot be applied to %s", st.Command)
		}
		if using == nil {
			using = &sql.Literal{Val: types.Bool(true)}
		}
	default:
		if using == nil {
			using = &sql.Literal{Val: types.Bool(true)} // WITH CHECK-only policy: USING is true
		}
	}
	pol := Policy{Name: st.Name, Command: st.Command}
	if pol.Using, pol.UsingCols, err = validatePolicyExpr(schema, using); err != nil {
		return nil, err
	}
	if pol.Check, pol.CheckCols, err = validatePolicyExpr(schema, check); err != nil {
		return nil, err
	}
	for _, name := range st.Roles {
		id, err := resolveGrantee(plan.state, name)
		if err != nil {
			return nil, err
		}
		pol.Roles = append(pol.Roles, id)
	}
	tp.Policies = append(tp.Policies, pol)
	return plan, nil
}

func (db *DB) planGrant(sc *stmtCtx, plan *policyPlan, st *sql.Grant) (*policyPlan, error) {
	if len(st.Privileges) == 0 {
		// Role membership: superuser-only (no ADMIN OPTION in v1).
		if err := requireSuper(sc, "grant role membership"); err != nil {
			return nil, err
		}
		plan.tag = "GRANT ROLE"
		if st.Revoke {
			plan.tag = "REVOKE ROLE"
		}
		for _, roleName := range st.Roles {
			role := plan.state.principalByName(roleName)
			if role == nil {
				return nil, pgerr.New(pgerr.UndefinedObject, "role %q does not exist", roleName)
			}
			for _, toName := range st.To {
				member := plan.state.principalByName(toName)
				if member == nil {
					return nil, pgerr.New(pgerr.UndefinedObject, "role %q does not exist", toName)
				}
				if st.Revoke {
					member.MemberOf = removeID(member.MemberOf, role.ID)
					continue
				}
				if role.ID == member.ID || roleReaches(plan.state, role.ID, member.ID) {
					return nil, pgerr.New("0LP01", "role %q is a member of role %q", toName, roleName)
				}
				if !containsID(member.MemberOf, role.ID) {
					member.MemberOf = append(member.MemberOf, role.ID)
				}
			}
		}
		return plan, nil
	}
	schema, err := resolveTable(sc.catalog, st.Table)
	if err != nil {
		return nil, err
	}
	// Name resolves to an ID once, here, under the locks — never re-resolved
	// at apply, so a drop+recreate race cannot grant the new table.
	if err := requireOwner(sc, schema); err != nil {
		return nil, err
	}
	plan.tag, plan.tableID = "GRANT", schema.ID
	if st.Revoke {
		plan.tag = "REVOKE"
	}
	tp := plan.state.table(schema.ID, true)
	var grantees []uint64
	for _, name := range st.To {
		id, err := resolveGrantee(plan.state, name)
		if err != nil {
			return nil, err
		}
		grantees = append(grantees, id)
	}
	for _, priv := range st.Privileges {
		names := []string{priv.Name}
		if priv.Name == "ALL" {
			names = []string{"SELECT", "INSERT", "UPDATE", "DELETE"}
		}
		for _, name := range names {
			if len(priv.Columns) > 0 {
				if name == "DELETE" {
					return nil, pgerr.New("0LP01", "column privileges do not apply to DELETE")
				}
				for _, colName := range priv.Columns {
					col := schema.columnByName(colName)
					if col == nil {
						return nil, pgerr.New(pgerr.UndefinedColumn, "column %q does not exist", colName)
					}
					for _, g := range grantees {
						grant := ColumnGrant{PrincipalID: g, ColumnID: col.ID, Priv: name}
						if st.Revoke {
							tp.ColumnGrants = removeColumnGrant(tp.ColumnGrants, grant)
						} else if !containsColumnGrant(tp.ColumnGrants, grant) {
							tp.ColumnGrants = append(tp.ColumnGrants, grant)
						}
					}
				}
				continue
			}
			for _, g := range grantees {
				grant := Grant{PrincipalID: g, Priv: name}
				if st.Revoke {
					tp.Grants = removeGrant(tp.Grants, grant)
				} else if !containsGrant(tp.Grants, grant) {
					tp.Grants = append(tp.Grants, grant)
				}
			}
		}
	}
	return plan, nil
}

func containsID(ids []uint64, id uint64) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}

func removeID(ids []uint64, id uint64) []uint64 {
	out := ids[:0]
	for _, x := range ids {
		if x != id {
			out = append(out, x)
		}
	}
	return out
}

func roleReaches(state *policyState, from, target uint64) bool {
	seen := map[uint64]bool{}
	var walk func(uint64) bool
	walk = func(cur uint64) bool {
		if cur == target {
			return true
		}
		if seen[cur] {
			return false
		}
		seen[cur] = true
		if p := state.principalByID(cur); p != nil {
			for _, r := range p.MemberOf {
				if walk(r) {
					return true
				}
			}
		}
		return false
	}
	return walk(from)
}

func containsGrant(grants []Grant, g Grant) bool {
	for _, x := range grants {
		if x == g {
			return true
		}
	}
	return false
}

func removeGrant(grants []Grant, g Grant) []Grant {
	out := grants[:0]
	for _, x := range grants {
		if x != g {
			out = append(out, x)
		}
	}
	return out
}

func containsColumnGrant(grants []ColumnGrant, g ColumnGrant) bool {
	for _, x := range grants {
		if x == g {
			return true
		}
	}
	return false
}

func removeColumnGrant(grants []ColumnGrant, g ColumnGrant) []ColumnGrant {
	out := grants[:0]
	for _, x := range grants {
		if x != g {
			out = append(out, x)
		}
	}
	return out
}

func (db *DB) planAlterRole(sc *stmtCtx, plan *policyPlan, st *sql.AlterRole) (*policyPlan, error) {
	p := plan.state.principalByName(st.Name)
	if p == nil {
		return nil, pgerr.New(pgerr.UndefinedObject, "role %q does not exist", st.Name)
	}
	self := p.ID == sc.actor.principal.ID
	if !sc.actor.isSuper() && !(self && st.Login == nil && st.Super == nil) {
		return nil, pgerr.New(pgerr.InsufficientPrivilege, "must be superuser to alter other roles")
	}
	if st.Password != nil {
		v, err := auth.NewVerifier(*st.Password)
		if err != nil {
			return nil, pgerr.New(pgerr.InvalidParameterValue, "%s", err)
		}
		p.Verifier = v.String()
	}
	if st.PassNull {
		p.Verifier = ""
	}
	if st.Login != nil {
		p.Login = *st.Login
	}
	if st.Super != nil {
		p.Super = *st.Super
	}
	plan.tag = "ALTER ROLE"
	return plan, nil
}

func (db *DB) planDropRole(sc *stmtCtx, plan *policyPlan, st *sql.DropRole) (*policyPlan, error) {
	if err := requireSuper(sc, "drop roles"); err != nil {
		return nil, err
	}
	plan.tag = "DROP ROLE"
	dropped := 0
	for _, name := range st.Names {
		p := plan.state.principalByName(name)
		if p == nil {
			if st.IfExists {
				plan.notices = append(plan.notices, Notice{"NOTICE", pgerr.UndefinedObject,
					fmt.Sprintf("role %q does not exist, skipping", name)})
				continue
			}
			return nil, pgerr.New(pgerr.UndefinedObject, "role %q does not exist", name)
		}
		if p.ID == sc.actor.principal.ID {
			return nil, pgerr.New("2BP01", "cannot drop the currently open role")
		}
		for _, schema := range sc.catalog.byID {
			if schema.OwnerID == p.ID {
				return nil, pgerr.New(pgerr.DependentObjectsExist,
					"role %q cannot be dropped because it owns table %q", name, schema.Name)
			}
		}
		dropped++
		kept := plan.state.Principals[:0]
		for _, other := range plan.state.Principals {
			if other.ID != p.ID {
				other.MemberOf = removeID(other.MemberOf, p.ID)
				kept = append(kept, other)
			}
		}
		plan.state.Principals = kept
		// Grants and policies naming the dead ID stay: IDs are never reused,
		// so they authorize nobody, and history remains explainable.
	}
	plan.noop = dropped == 0
	return plan, nil
}
