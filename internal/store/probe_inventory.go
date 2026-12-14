package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"

	"github.com/only-hydrat/hydrat/internal/sources"
)

// EgressIndex caches only the policy decision, never decrypted credentials.
// An absent ID is ineligible until the next inventory snapshot.
type EgressIndex struct {
	epoch   int64
	allowed map[string]bool
}

func (index *EgressIndex) Allows(id string) bool {
	return index == nil || index.allowed[id]
}

func (store *Store) ProbeEgressIndex(ctx context.Context, excludeRU bool) (*EgressIndex, error) {
	if !excludeRU {
		return nil, nil
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var epoch int64
	if err := tx.QueryRowContext(ctx, "SELECT epoch FROM inventory_state WHERE singleton=1").Scan(&epoch); err != nil {
		return nil, err
	}
	if cached := store.egress.Load(); cached != nil && cached.epoch == epoch {
		return cached, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT c.id,c.label,c.encrypted_payload FROM candidates c JOIN sources s ON s.id=c.source_id
 WHERE c.enabled=1 AND s.enabled=1 AND c.lifecycle='active'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	unreadable := 0
	index := &EgressIndex{epoch: epoch, allowed: make(map[string]bool)}
	for rows.Next() {
		var id, label string
		var encrypted []byte
		if err := rows.Scan(&id, &label, &encrypted); err != nil {
			return nil, err
		}
		plain, err := store.box.Open(id, encrypted)
		if err != nil {
			unreadable++
			continue
		}
		index.allowed[id] = !sources.IsRussianEgress(label, string(plain))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if unreadable > 0 {
		log.Printf("qualification inventory unreadable=%d", unreadable)
	}
	store.egress.Store(index)
	return index, nil
}

// ProbePayloads rechecks the live policy on the selected batch, including
// after a runtime restart. Missing rows must never reach the probe agent.
// The second map distinguishes unreadable rows from stale or excluded IDs.
func (store *Store) ProbePayloads(ctx context.Context, ids []string, excludeRU bool) (map[string]string, map[string]bool, error) {
	encoded, err := json.Marshal(ids)
	if err != nil {
		return nil, nil, err
	}
	rows, err := store.db.QueryContext(ctx, `SELECT c.id,c.label,c.encrypted_payload FROM candidates c JOIN sources s ON s.id=c.source_id
 WHERE c.id IN (SELECT value FROM json_each(?)) AND c.enabled=1 AND s.enabled=1 AND c.lifecycle='active'`, string(encoded))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	result := make(map[string]string, len(ids))
	var unreadable map[string]bool
	for rows.Next() {
		var id, label string
		var encrypted []byte
		if err := rows.Scan(&id, &label, &encrypted); err != nil {
			return nil, nil, err
		}
		plain, err := store.box.Open(id, encrypted)
		if err != nil {
			if unreadable == nil {
				unreadable = make(map[string]bool)
			}
			unreadable[id] = true
			continue
		}
		if !excludeRU || !sources.IsRussianEgress(label, string(plain)) {
			result[id] = string(plain)
		}
	}
	if len(unreadable) > 0 {
		log.Printf("qualification batch unreadable=%d", len(unreadable))
	}
	return result, unreadable, rows.Err()
}

func (store *Store) DiscoveryState(ctx context.Context, fingerprint string) (CandidateProbeState, error) {
	state, err := scanCandidateProbeState(store.db.QueryRowContext(ctx, candidateStateSelect+` WHERE fingerprint=? AND observation_placeholder=0`, fingerprint))
	if errors.Is(err, sql.ErrNoRows) {
		return CandidateProbeState{}, nil
	}
	return state, err
}
