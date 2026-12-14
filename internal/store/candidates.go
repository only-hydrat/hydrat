package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/only-hydrat/hydrat/internal/sources"
)

// Compare in the publication transaction. A fingerprint alone does not cover
// display metadata, ordering or every transport option. Keep no plaintext cache.
func (store *Store) matchAndReorderCandidates(ctx context.Context, tx *sql.Tx, sourceID string, inputs []CandidateInput, positions map[string]int) ([]bool, int, bool, error) {
	rows, err := tx.QueryContext(ctx, `
 SELECT id, source_position, kind, label, fingerprint, route_key, failure_domain, encrypted_payload, enabled
 FROM candidates WHERE source_id=? AND lifecycle='active'`, sourceID)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	unchanged := make([]bool, len(inputs))
	moved := make(map[string]int)
	count := 0
	for rows.Next() {
		var id, label, fp, route, domain string
		var kind sources.Kind
		var pos int
		var data []byte
		var enabled bool
		if err := rows.Scan(&id, &pos, &kind, &label, &fp, &route, &domain, &data, &enabled); err != nil {
			return nil, 0, false, err
		}
		count++
		newPos, exists := positions[id]
		if !enabled || !exists {
			continue
		}
		in := inputs[newPos]
		if in.Kind != kind || in.Label != label || in.Fingerprint != fp {
			continue
		}
		if kind == sources.KindVLESS && (in.RouteKey != route || in.FailureDomain != domain) {
			continue
		}
		plain, err := store.box.Open(id, data)
		unchanged[newPos] = err == nil && string(plain) == in.Payload
		if unchanged[newPos] && pos != newPos {
			moved[id] = newPos
		}
	}
	if err := rows.Err(); err != nil {
		return nil, 0, false, err
	}
	if len(moved) > 0 {
		// Inserting one new node at the head can shift the entire subscription.
		// Move existing rows in one statement without touching their encrypted data.
		data, err := json.Marshal(moved)
		if err != nil {
			return nil, 0, false, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE candidates SET source_position=changes.value,updated_at=?
 FROM json_each(?) AS changes WHERE candidates.id=changes.key AND candidates.source_id=?`, time.Now().Unix(), string(data), sourceID); err != nil {
			return nil, 0, false, err
		}
	}
	return unchanged, count, len(moved) > 0, nil
}

func (store *Store) ReplaceCandidates(
	ctx context.Context,
	sourceID string,
	inputs []CandidateInput,
	retirementGrace ...time.Duration,
) error {
	if len(inputs) == 0 {
		return errors.New("refusing to replace candidates with an empty refresh")
	}
	grace := 15 * time.Minute
	if len(retirementGrace) > 0 && retirementGrace[0] > 0 {
		grace = retirementGrace[0]
	}
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var pendingDelete bool
	if err := tx.QueryRowContext(ctx, `
		SELECT pending_delete FROM sources WHERE id=?
	`, sourceID).Scan(&pendingDelete); err != nil {
		return err
	}
	if pendingDelete {
		return errors.New("source is pending deletion")
	}
	candidateIDs := make([]string, 0, len(inputs))
	positions := make(map[string]int, len(inputs))
	for sourcePosition, input := range inputs {
		if input.Fingerprint == "" || input.Payload == "" {
			return errors.New("candidate fingerprint and payload are required")
		}
		digest := sha256.Sum256([]byte(sourceID + ":" + input.Fingerprint))
		id := "cand_" + hex.EncodeToString(digest[:8])
		if _, duplicate := positions[id]; duplicate {
			return errors.New("duplicate candidate fingerprint")
		}
		positions[id] = sourcePosition
		candidateIDs = append(candidateIDs, id)
	}
	unchanged, activeCount, reordered, err := store.matchAndReorderCandidates(ctx, tx, sourceID, inputs, positions)
	if err != nil {
		return err
	}
	changed := activeCount != len(inputs) || reordered
	now := time.Now().Unix()
	for sourcePosition, input := range inputs {
		id := candidateIDs[sourcePosition]
		if unchanged[sourcePosition] {
			continue
		}
		changed = true
		encrypted, err := store.box.Seal(id, []byte(input.Payload))
		if err != nil {
			return fmt.Errorf("encrypt candidate: %w", err)
		}
		routeKey := input.RouteKey
		failureDomain := input.FailureDomain
		if input.Kind != sources.KindVLESS {
			routeKey = ""
			failureDomain = ""
		}
		if _, err := tx.ExecContext(ctx, `
            INSERT INTO candidates(
              id, source_id, kind, label, fingerprint, route_key, failure_domain,
			  encrypted_payload, enabled, source_position, lifecycle,
			  retired_at, drain_after, created_at, updated_at
			)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'active', NULL, NULL, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
			  kind=excluded.kind, label=excluded.label,
			  fingerprint=excluded.fingerprint,
			  route_key=excluded.route_key,
			  failure_domain=excluded.failure_domain,
			  encrypted_payload=excluded.encrypted_payload, enabled=1,
			  source_position=excluded.source_position,
			  lifecycle='active', retired_at=NULL, drain_after=NULL,
			  updated_at=excluded.updated_at
		`, id, sourceID, string(input.Kind), input.Label, input.Fingerprint,
			routeKey, failureDomain, encrypted, sourcePosition, now, now); err != nil {
			return fmt.Errorf("insert candidate: %w", err)
		}
	}
	if changed {
		// Large subscription feeds can exceed SQLite's bind parameter limit.
		encodedIDs, err := json.Marshal(candidateIDs)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
		UPDATE candidates
		SET lifecycle='draining',
		    drain_after=COALESCE(drain_after, ?),
		    retired_at=NULL,
		    updated_at=?
		WHERE source_id=? AND id NOT IN (SELECT value FROM json_each(?))
		  AND lifecycle='active'
	`, now+int64(grace/time.Second), now, sourceID, string(encodedIDs)); err != nil {
			return err
		}
		if err := incrementInventoryEpochTx(ctx, tx); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `
        UPDATE sources SET candidate_count = ?, last_refresh_at = ?, last_refresh_error = '', updated_at = ? WHERE id = ?
    `, len(inputs), now, now, sourceID); err != nil {
		return err
	}
	return tx.Commit()
}

func incrementInventoryEpochTx(ctx context.Context, tx sqlExecutor) error {
	result, err := tx.ExecContext(ctx, `
		UPDATE inventory_state SET epoch=epoch+1 WHERE singleton=1
	`)
	if err != nil {
		return err
	}
	return requireAffected(result, "inventory state")
}

func (store *Store) InventoryEpoch(ctx context.Context) (int64, error) {
	var epoch int64
	err := store.db.QueryRowContext(ctx, `
		SELECT epoch FROM inventory_state WHERE singleton=1
	`).Scan(&epoch)
	return epoch, err
}

func (store *Store) RecordRefreshFailure(ctx context.Context, sourceID, message string) error {
	result, err := store.db.ExecContext(ctx, `
        UPDATE sources SET last_refresh_at = ?, last_refresh_error = ?, updated_at = ? WHERE id = ?
    `, time.Now().Unix(), message, time.Now().Unix(), sourceID)
	if err != nil {
		return err
	}
	return requireAffected(result, "source")
}

// OtherCandidateFingerprints excludes the refreshing source before deduplication.
// A duplicate still present in another feed must continue to consume one slot.
func (store *Store) OtherCandidateFingerprints(ctx context.Context, sourceID string) (map[string]string, error) {
	rows, err := store.db.QueryContext(ctx, `
 SELECT c.fingerprint,c.source_id FROM candidates c JOIN sources s ON s.id=c.source_id
 WHERE c.enabled=1 AND s.enabled=1 AND c.lifecycle='active' AND c.source_id<>?
 ORDER BY s.created_at,s.id`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	owners := make(map[string]string)
	for rows.Next() {
		var fp, id string
		if err := rows.Scan(&fp, &id); err != nil {
			return nil, err
		}
		if _, exists := owners[fp]; !exists {
			owners[fp] = id
		}
	}
	return owners, rows.Err()
}

func (store *Store) ListCandidates(ctx context.Context, sourceID string) ([]Candidate, error) {
	return listCandidates(ctx, store.db, sourceID, nil, nil)
}

func (store *Store) ListRoutableCandidates(
	ctx context.Context,
	referencedIDs []string,
) ([]Candidate, error) {
	return listCandidates(ctx, store.db, "", referencedIDs, nil)
}

// Keep every source for a requested fingerprint until the normal inventory
// ordering has selected its owner. An ID filter alone could expose a duplicate.
func (store *Store) ListQoECandidates(ctx context.Context, referencedIDs, needed []string) ([]Candidate, error) {
	if len(needed) == 0 {
		return nil, ctx.Err()
	}
	return listCandidates(ctx, store.db, "", referencedIDs, needed)
}

type candidateRowsQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (store *Store) ListRoutableCandidatesSnapshot(
	ctx context.Context,
	referencedIDs []string,
) ([]Candidate, int64, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var epoch int64
	if err := tx.QueryRowContext(ctx, `
		SELECT epoch FROM inventory_state WHERE singleton=1
	`).Scan(&epoch); err != nil {
		return nil, 0, err
	}
	candidates, err := listCandidates(ctx, tx, "", referencedIDs, nil)
	if err != nil {
		return nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return candidates, epoch, nil
}

func listCandidates(
	ctx context.Context,
	queryer candidateRowsQueryer,
	sourceID string,
	referencedIDs, needed []string,
) ([]Candidate, error) {
	arguments := []any{sourceID, sourceID}
	lifecyclePredicate := `c.lifecycle='active'`
	if len(referencedIDs) > 0 {
		placeholders := strings.TrimSuffix(
			strings.Repeat("?,", len(referencedIDs)),
			",",
		)
		lifecyclePredicate = `(c.lifecycle='active' OR (
			c.lifecycle='draining' AND c.id IN (` + placeholders + `)
		))`
		for _, candidateID := range referencedIDs {
			arguments = append(arguments, candidateID)
		}
	}
	if needed != nil {
		encoded, err := json.Marshal(needed)
		if err != nil {
			return nil, err
		}
		lifecyclePredicate += ` AND c.fingerprint IN (
           SELECT fingerprint FROM candidates WHERE id IN (SELECT value FROM json_each(?))
        )`
		arguments = append(arguments, string(encoded))
	}
	rows, err := queryer.QueryContext(ctx, `
		SELECT c.id, c.source_id, c.kind, c.label, c.fingerprint,
		       c.route_key, c.failure_domain, c.enabled, c.source_position,
		       c.lifecycle, c.retired_at, c.drain_after,
		       c.created_at, c.updated_at
		FROM candidates c
		JOIN sources s ON s.id = c.source_id
		WHERE c.enabled = 1 AND s.enabled = 1
		  AND (? = '' OR c.source_id = ?)
		  AND `+lifecyclePredicate+`
		ORDER BY s.created_at, s.id, c.source_position, c.id
    `, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]Candidate, 0)
	seenFingerprints := make(map[string]bool)
	for rows.Next() {
		var candidate Candidate
		if err := rows.Scan(&candidate.ID, &candidate.SourceID, &candidate.Kind, &candidate.Label,
			&candidate.Fingerprint, &candidate.RouteKey, &candidate.FailureDomain,
			&candidate.Enabled, &candidate.SourcePosition,
			&candidate.Lifecycle, &candidate.RetiredAt, &candidate.DrainAfter,
			&candidate.CreatedAt, &candidate.UpdatedAt); err != nil {
			return nil, err
		}
		if sourceID == "" &&
			candidate.Lifecycle == CandidateLifecycleActive &&
			seenFingerprints[candidate.Fingerprint] {
			continue
		}
		if candidate.Lifecycle == CandidateLifecycleActive {
			seenFingerprints[candidate.Fingerprint] = true
		}
		result = append(result, candidate)
	}
	return result, rows.Err()
}

func (store *Store) CandidatePayload(ctx context.Context, id string) (string, error) {
	var encrypted []byte
	if err := store.db.QueryRowContext(ctx, `SELECT encrypted_payload FROM candidates WHERE id = ?`, id).Scan(&encrypted); err != nil {
		return "", err
	}
	plaintext, err := store.box.Open(id, encrypted)
	if err != nil {
		return "", fmt.Errorf("decrypt candidate: %w", err)
	}
	return string(plaintext), nil
}

type CandidateSummary struct {
	ID    string       `json:"id"`
	Kind  sources.Kind `json:"kind"`
	Label string       `json:"label"`
}

func (store *Store) CandidateSummaries(ctx context.Context, ids []string) (map[string]CandidateSummary, error) {
	if len(ids) == 0 {
		return map[string]CandidateSummary{}, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	arguments := make([]any, len(ids))
	for i, id := range ids {
		arguments[i] = id
	}
	rows, err := store.db.QueryContext(ctx, "SELECT id, kind, label FROM candidates WHERE id IN ("+placeholders+")", arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]CandidateSummary, len(ids))
	for rows.Next() {
		var s CandidateSummary
		if err := rows.Scan(&s.ID, &s.Kind, &s.Label); err != nil {
			return nil, err
		}
		result[s.ID] = s
	}
	return result, rows.Err()
}

func (store *Store) ActiveCandidatePayloadsSnapshot(
	ctx context.Context,
	candidates []Candidate,
) ([]CandidatePayloadSnapshot, int64, error) {
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var epoch int64
	if err := tx.QueryRowContext(ctx, `
		SELECT epoch FROM inventory_state WHERE singleton=1
	`).Scan(&epoch); err != nil {
		return nil, 0, err
	}
	result := make([]CandidatePayloadSnapshot, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.ID == "" ||
			candidate.SourceID == "" ||
			candidate.Fingerprint == "" {
			return nil, 0, errors.New("candidate identity is incomplete")
		}
		var encrypted []byte
		err := tx.QueryRowContext(ctx, `
			SELECT c.encrypted_payload
			FROM candidates c
			JOIN sources s ON s.id=c.source_id
			WHERE c.id=? AND c.source_id=? AND c.fingerprint=?
			  AND c.enabled=1 AND s.enabled=1 AND c.lifecycle='active'
		`, candidate.ID, candidate.SourceID, candidate.Fingerprint).Scan(
			&encrypted,
		)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		plaintext, err := store.box.Open(candidate.ID, encrypted)
		if err != nil {
			return nil, 0, fmt.Errorf("decrypt candidate: %w", err)
		}
		result = append(result, CandidatePayloadSnapshot{
			Candidate: candidate,
			Payload:   string(plaintext),
		})
	}
	if err := tx.Commit(); err != nil {
		return nil, 0, err
	}
	return result, epoch, nil
}

func requireAffected(result sql.Result, resource string) error {
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return fmt.Errorf("%s not found", resource)
	}
	return nil
}
