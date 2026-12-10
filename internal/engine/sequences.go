package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/JttWest/nwr-model-a/internal/pgerr"
	"github.com/JttWest/nwr-model-a/internal/storage"
	"github.com/JttWest/nwr-model-a/internal/types"
)

// Sequences are non-transactional, as PostgreSQL: rollback leaves gaps, and
// a value once handed out is never reissued. Allocation is in blocks whose
// high-water is fsynced to sequences.json before any value in the block is
// returned, so a crash can waste a block but never reuse one. This lives
// outside the WAL deliberately — nextval under the state read lock must not
// need commitMu — and the file travels with clones/backups.

const fileSequences = "sequences.json"
const seqBlock = 32

type seqCacheEntry struct {
	next, end int64
	done      bool
}

func (db *DB) loadSequenceHighWater() error {
	db.seqMu.Lock()
	defer db.seqMu.Unlock()
	return db.loadSequenceHighWaterLocked()
}

func (db *DB) loadSequenceHighWaterLocked() error {
	db.seqHigh = map[uint64]int64{}
	db.seqCache = map[uint64]*seqCacheEntry{}
	data, err := os.ReadFile(filepath.Join(db.dir, fileSequences))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	raw := map[string]int64{}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("engine: corrupt sequences file: %w", err)
	}
	for k, v := range raw {
		id, err := strconv.ParseUint(k, 10, 64)
		if err == nil {
			db.seqHigh[id] = v
		}
	}
	return nil
}

func (db *DB) persistSequenceHighWater() error {
	raw := map[string]int64{}
	for id, v := range db.seqHigh {
		raw[fmt.Sprint(id)] = v
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return storage.WriteFileAtomic(filepath.Join(db.dir, fileSequences), data)
}

// nextval allocates one value, refilling the block (and fsyncing the new
// high-water) when empty.
func (db *DB) nextval(def *SequenceDef) (int64, error) {
	if db.isReplica() {
		return 0, pgerr.New(pgerr.ReadOnlySQLTransaction, "cannot execute nextval() in a read-only transaction")
	}
	db.seqMu.Lock()
	defer db.seqMu.Unlock()
	cache := db.seqCache[def.ID]
	if cache != nil && cache.done {
		return 0, pgerr.New(pgerr.NumericOutOfRange, "nextval: reached maximum value of sequence %q", def.Name)
	}
	if cache == nil || (def.Increment > 0 && cache.next > cache.end) ||
		(def.Increment < 0 && cache.next < cache.end) {
		high, seen := db.seqHigh[def.ID]
		start := def.Start
		if seen {
			if (def.Increment > 0 && high > 9223372036854775807-def.Increment) ||
				(def.Increment < 0 && high < -9223372036854775808-def.Increment) {
				return 0, pgerr.New(pgerr.NumericOutOfRange, "nextval: reached maximum value of sequence %q", def.Name)
			}
			start = high + def.Increment
		}
		end := start + def.Increment*(seqBlock-1)
		if (def.Increment > 0 && end < start) || (def.Increment < 0 && end > start) {
			end = start // last value before overflow; next call errors
		}
		db.seqHigh[def.ID] = end
		if err := db.persistSequenceHighWater(); err != nil {
			return 0, db.poisonWith(err)
		}
		cache = &seqCacheEntry{next: start, end: end}
		db.seqCache[def.ID] = cache
	}
	v := cache.next
	if (def.Increment > 0 && v > cache.end) || (def.Increment < 0 && v < cache.end) {
		return 0, pgerr.New(pgerr.NumericOutOfRange, "nextval: reached maximum value of sequence %q", def.Name)
	}
	if v == cache.end {
		// Exhaustion is decided on the next refill attempt; mark only
		// when the next value would overflow int64.
		if (def.Increment > 0 && v > 9223372036854775807-def.Increment) ||
			(def.Increment < 0 && v < -9223372036854775808-def.Increment) {
			cache.done = true
			return v, nil
		}
	}
	cache.next += def.Increment
	return v, nil
}

func (db *DB) setval(def *SequenceDef, v int64, isCalled bool) error {
	db.seqMu.Lock()
	defer db.seqMu.Unlock()
	next := v
	if isCalled {
		next = v + def.Increment
	}
	db.seqHigh[def.ID] = next - def.Increment
	delete(db.seqCache, def.ID)
	return db.persistSequenceHighWater()
}

func (env *evalEnv) sequenceFunc(n *bound) (types.Value, error) {
	nameVal, err := env.eval(n.args[0])
	if err != nil || nameVal.IsNull() {
		return types.Null, err
	}
	name := strings.TrimPrefix(strings.ToLower(nameVal.Text()), "public.")
	if env.catalog == nil {
		return types.Null, pgerr.New(pgerr.UndefinedTable, "relation %q does not exist", name)
	}
	def := env.catalog.sequenceByName(name)
	if def == nil {
		return types.Null, pgerr.New(pgerr.UndefinedTable, "relation %q does not exist", name)
	}
	// Owner/super, or INSERT on the owning table for owned serials.
	allowed := env.actor.isSuper() || def.OwnerID == env.actor.principal.ID
	if !allowed && def.OwnerTableID != 0 && env.catalog != nil {
		if t := env.catalog.byID[def.OwnerTableID]; t != nil {
			allowed = env.policy.hasTablePriv(env.actor, t, "INSERT")
			for _, col := range t.Columns {
				if env.policy.hasColumnPriv(env.actor, t, col.ID, "INSERT") {
					allowed = true
				}
			}
		}
	}
	if n.name == "setval" {
		allowed = env.actor.isSuper() || def.OwnerID == env.actor.principal.ID
	}
	if !allowed {
		return types.Null, pgerr.New(pgerr.InsufficientPrivilege, "permission denied for sequence %s", name)
	}
	if n.name != "currval" && env.session.txn != nil && env.session.txn.readOnly {
		return types.Null, pgerr.New(pgerr.ReadOnlySQLTransaction, "cannot execute %s in a read-only transaction", n.name)
	}
	if n.name == "setval" && env.db.isReplica() {
		return types.Null, pgerr.New(pgerr.ReadOnlySQLTransaction, "cannot execute setval on a replica")
	}
	switch n.name {
	case "nextval":
		v, err := env.db.nextval(def)
		if err != nil {
			return types.Null, err
		}
		if env.session.currvals == nil {
			env.session.currvals = map[uint64]int64{}
		}
		env.session.currvals[def.ID] = v
		return types.Int(v), nil
	case "currval":
		v, ok := env.session.currvals[def.ID]
		if !ok {
			return types.Null, pgerr.New("55000", "currval of sequence %q is not yet defined in this session", name)
		}
		return types.Int(v), nil
	case "setval":
		v, err := env.eval(n.args[1])
		if err != nil || v.IsNull() || v.Kind != types.KindInt {
			if err == nil {
				err = pgerr.New(pgerr.DatatypeMismatch, "setval requires a bigint value")
			}
			return types.Null, err
		}
		isCalled := true
		if len(n.args) == 3 {
			b, err := env.eval(n.args[2])
			if err != nil {
				return types.Null, err
			}
			isCalled = b.Kind == types.KindBool && b.B
		}
		if err := env.db.setval(def, v.I, isCalled); err != nil {
			return types.Null, err
		}
		if env.session.currvals == nil {
			env.session.currvals = map[uint64]int64{}
		}
		env.session.currvals[def.ID] = v.I
		return types.Int(v.I), nil
	}
	return types.Null, pgerr.New(pgerr.InternalError, "bad sequence function")
}
