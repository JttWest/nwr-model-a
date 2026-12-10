package engine

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/JttWest/nwr-model-a/internal/sql"
)

// PublicID is the PUBLIC pseudo-principal. Real principals start at 1 and
// IDs are never reused: a dropped-and-recreated "alice" is a stranger.
const PublicID = 0

// Principal is a user or role. Verifier is a SCRAM verifier string, "" for
// no password. MemberOf is direct role membership; closure is computed per
// policy snapshot.
type Principal struct {
	ID       uint64   `json:"id"`
	Name     string   `json:"name"`
	Login    bool     `json:"login,omitempty"`
	Super    bool     `json:"super,omitempty"`
	Verifier string   `json:"verifier,omitempty"`
	MemberOf []uint64 `json:"member_of,omitempty"`
}

type Grant struct {
	PrincipalID uint64 `json:"principal_id"` // PublicID = PUBLIC
	Priv        string `json:"priv"`         // SELECT, INSERT, UPDATE, DELETE
}

type ColumnGrant struct {
	PrincipalID uint64 `json:"principal_id"`
	ColumnID    uint64 `json:"column_id"`
	Priv        string `json:"priv"`
}

// Policy is one row policy. Expressions are stored as SQL text plus the
// column IDs their names resolved to at creation: drop-and-readd a column
// with the same name and the policy still points at the dead ID, evaluating
// false (fail closed) instead of silently rebinding.
type Policy struct {
	Name      string            `json:"name"`
	Command   string            `json:"command"`         // ALL, SELECT, INSERT, UPDATE, DELETE
	Roles     []uint64          `json:"roles,omitempty"` // empty = PUBLIC
	Using     string            `json:"using,omitempty"`
	UsingCols map[string]uint64 `json:"using_cols,omitempty"`
	Check     string            `json:"check,omitempty"`
	CheckCols map[string]uint64 `json:"check_cols,omitempty"`
}

// TablePolicy is all privacy state for one table ID. It is never deleted
// when the table is dropped: PITR can bring the table back, and it must
// come back under its current policies, not naked.
type TablePolicy struct {
	TableID      uint64        `json:"table_id"`
	RLSEnabled   bool          `json:"rls_enabled,omitempty"`
	Grants       []Grant       `json:"grants,omitempty"`
	ColumnGrants []ColumnGrant `json:"column_grants,omitempty"`
	Policies     []Policy      `json:"policies,omitempty"`
}

func (tp *TablePolicy) clone() *TablePolicy {
	c := *tp
	c.Grants = slices.Clone(tp.Grants)
	c.ColumnGrants = slices.Clone(tp.ColumnGrants)
	c.Policies = slices.Clone(tp.Policies)
	return &c
}

// policyState is one full version of the policy plane, as stored. Full
// snapshots (not deltas) because policy is small, changes are rare, and a
// version that needs no replay logic cannot have replay bugs. SCRAM
// verifiers are copied per version; files are 0600 and docs say so.
type policyState struct {
	Version         uint64         `json:"version"`
	Principals      []Principal    `json:"principals"`
	Tables          []*TablePolicy `json:"tables,omitempty"`
	NextPrincipalID uint64         `json:"next_principal_id"`
}

func (s *policyState) clone() *policyState {
	c := &policyState{Version: s.Version, NextPrincipalID: s.NextPrincipalID}
	c.Principals = make([]Principal, len(s.Principals))
	for i, p := range s.Principals {
		c.Principals[i] = p
		c.Principals[i].MemberOf = slices.Clone(p.MemberOf)
	}
	for _, t := range s.Tables {
		c.Tables = append(c.Tables, t.clone())
	}
	return c
}

func (s *policyState) table(id uint64, create bool) *TablePolicy {
	for _, t := range s.Tables {
		if t.TableID == id {
			return t
		}
	}
	if !create {
		return nil
	}
	t := &TablePolicy{TableID: id}
	s.Tables = append(s.Tables, t)
	slices.SortFunc(s.Tables, func(a, b *TablePolicy) int {
		if a.TableID < b.TableID {
			return -1
		}
		return 1
	})
	return t
}

func (s *policyState) principalByName(name string) *Principal {
	for i := range s.Principals {
		if s.Principals[i].Name == name {
			return &s.Principals[i]
		}
	}
	return nil
}

func (s *policyState) principalByID(id uint64) *Principal {
	for i := range s.Principals {
		if s.Principals[i].ID == id {
			return &s.Principals[i]
		}
	}
	return nil
}

// PolicySet is the immutable, indexed form of one policy version, published
// through an atomic pointer. A statement captures one pointer and every
// scan in it sees the same version — a join can never mix halves of a
// revocation.
type PolicySet struct {
	Version uint64
	Head    string // SHA-256 hex of this version's stored record
	state   *policyState
	byID    map[uint64]*Principal
	byName  map[string]*Principal
	tables  map[uint64]*TablePolicy
	// closure[id] is id plus every role it is transitively a member of.
	closure map[uint64]map[uint64]bool
	// Parsed policy expressions, keyed by table/policy/kind. Parsed once
	// per version, bound per statement (schemas move; text does not).
	exprs map[string]sql.Expr
}

func newPolicySet(state *policyState, head string) (*PolicySet, error) {
	ps := &PolicySet{
		Version: state.Version, Head: head, state: state,
		byID: map[uint64]*Principal{}, byName: map[string]*Principal{},
		tables: map[uint64]*TablePolicy{}, closure: map[uint64]map[uint64]bool{},
		exprs: map[string]sql.Expr{},
	}
	for i := range state.Principals {
		p := &state.Principals[i]
		ps.byID[p.ID] = p
		ps.byName[p.Name] = p
	}
	for _, t := range state.Tables {
		ps.tables[t.TableID] = t
		for _, pol := range t.Policies {
			for kind, text := range map[string]string{"using": pol.Using, "check": pol.Check} {
				if text == "" {
					continue
				}
				e, err := sql.ParseExprText(text)
				if err != nil {
					return nil, fmt.Errorf("engine: stored policy %q on table %d does not parse: %w", pol.Name, t.TableID, err)
				}
				ps.exprs[policyExprKey(t.TableID, pol.Name, kind)] = e
			}
		}
	}
	for id := range ps.byID {
		seen := map[uint64]bool{}
		var walk func(uint64)
		walk = func(cur uint64) {
			if seen[cur] {
				return
			}
			seen[cur] = true
			if p := ps.byID[cur]; p != nil {
				for _, role := range p.MemberOf {
					walk(role)
				}
			}
		}
		walk(id)
		ps.closure[id] = seen
	}
	return ps, nil
}

func policyExprKey(tableID uint64, name, kind string) string {
	return fmt.Sprintf("%d/%s/%s", tableID, name, kind)
}

// MarshalJSON helpers keep stored bytes deterministic for hash chains.
func marshalStored(v any) ([]byte, error) { return json.Marshal(v) }

// actor is a principal resolved against one policy snapshot. Sessions store
// only a principal ID; roles, superuser flag, and existence are re-resolved
// per statement, so REVOKE role / DROP USER bites on the next statement of
// an already-open connection.
type actor struct {
	principal *Principal
	roles     map[uint64]bool // self + transitive roles
}

func (ps *PolicySet) actor(id uint64) *actor {
	p := ps.byID[id]
	if p == nil {
		return nil
	}
	return &actor{principal: p, roles: ps.closure[id]}
}

func (a *actor) isSuper() bool { return a.principal.Super }

// hasTablePriv: superuser, owner (implicit, unrevokable), direct grant,
// grant to a role held, or PUBLIC.
func (ps *PolicySet) hasTablePriv(a *actor, schema *TableSchema, priv string) bool {
	if a.isSuper() || schema.OwnerID == a.principal.ID {
		return true
	}
	if schema.Virtual != "" && priv == "SELECT" {
		return true // pg_catalog metadata is public, as PostgreSQL
	}
	tp := ps.tables[schema.ID]
	if tp == nil {
		return false
	}
	for _, g := range tp.Grants {
		if g.Priv == priv && (g.PrincipalID == PublicID || a.roles[g.PrincipalID]) {
			return true
		}
	}
	return false
}

// hasColumnPriv: table privilege covers every column; otherwise a column
// grant for exactly this column ID.
func (ps *PolicySet) hasColumnPriv(a *actor, schema *TableSchema, columnID uint64, priv string) bool {
	if ps.hasTablePriv(a, schema, priv) {
		return true
	}
	tp := ps.tables[schema.ID]
	if tp == nil {
		return false
	}
	for _, g := range tp.ColumnGrants {
		if g.Priv == priv && g.ColumnID == columnID &&
			(g.PrincipalID == PublicID || a.roles[g.PrincipalID]) {
			return true
		}
	}
	return false
}

func (ps *PolicySet) rlsEnabled(tableID uint64) bool {
	tp := ps.tables[tableID]
	return tp != nil && tp.RLSEnabled
}

// applicablePolicies returns the permissive policies for one command and
// actor. Empty means deny-all-rows when RLS is on — the caller must not
// confuse "no policies" with "no restriction".
func (ps *PolicySet) applicablePolicies(a *actor, tableID uint64, command string) []Policy {
	tp := ps.tables[tableID]
	if tp == nil {
		return nil
	}
	var out []Policy
	for _, pol := range tp.Policies {
		if pol.Command != "ALL" && pol.Command != command {
			continue
		}
		if len(pol.Roles) == 0 {
			out = append(out, pol)
			continue
		}
		for _, r := range pol.Roles {
			if r == PublicID || a.roles[r] {
				out = append(out, pol)
				break
			}
		}
	}
	return out
}
