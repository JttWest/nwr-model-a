package engine

// Vacuum prunes row versions no active snapshot can see: per row, the
// latest version at or below the horizon plus everything newer; rows whose
// only remaining version is a delete at or below the horizon go entirely,
// and indexes are rebuilt from what remains. The horizon is the oldest
// registered RR/serializable snapshot (statements in flight hold the state
// read lock, so the write lock here excludes them by construction).
//
// In-memory only until a checkpoint + WAL truncation makes it durable:
// replaying the retained WAL would rebuild versions, which is correct,
// just not smaller. Returns versions reclaimed.
func (db *DB) Vacuum(table string) (int, error) {
	db.commitMu.Lock()
	defer db.commitMu.Unlock()
	db.mu.Lock()
	defer db.mu.Unlock()
	horizon := db.visibleSeq
	db.snapsMu.Lock()
	for snap := range db.activeSnaps {
		horizon = min(horizon, snap)
	}
	db.snapsMu.Unlock()
	catalog := db.latestCatalog()
	reclaimed := 0
	for _, schema := range catalog.byID {
		if table != "" && schema.Name != table {
			continue
		}
		h := db.heaps[schema.ID]
		if h == nil {
			continue
		}
		order := h.order[:0]
		for _, rowID := range h.order {
			chain := h.rows[rowID]
			keep := pruneChain(chain, horizon)
			reclaimed += len(chain) - len(keep)
			if len(keep) == 0 {
				delete(h.rows, rowID)
				continue
			}
			h.rows[rowID] = keep
			order = append(order, rowID)
		}
		h.order = order
		for _, idx := range schema.Indexes {
			h.indexes[idx.ID] = buildIndex(h, schema, idx)
		}
	}
	return reclaimed, nil
}

func pruneChain(chain []version, horizon uint64) []version {
	// Latest version at or below horizon, plus all newer.
	start := 0
	for i, v := range chain {
		if v.Seq <= horizon {
			start = i
		}
	}
	keep := chain[start:]
	if len(keep) == 1 && keep[0].Deleted && keep[0].Seq <= horizon {
		return nil
	}
	return append([]version(nil), keep...)
}
