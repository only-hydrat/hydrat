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

	"github.com/only-hydrat/hydrat/internal/qoe"
	"github.com/only-hydrat/hydrat/internal/sources"
)

var ErrCandidateEvidenceChanged = errors.New("candidate routing evidence changed")

type CandidateEvidenceChangedError struct {
	CandidateID string
}

func (err CandidateEvidenceChangedError) Error() string {
	if err.CandidateID == "" {
		return ErrCandidateEvidenceChanged.Error()
	}
	return fmt.Sprintf("%s: %s", ErrCandidateEvidenceChanged, err.CandidateID)
}

func (CandidateEvidenceChangedError) Unwrap() error   { return ErrCandidateEvidenceChanged }
func (CandidateEvidenceChangedError) Temporary() bool { return true }

type CandidateRoutingEvidence struct {
	OnionQoE                *OnionQoEState
	Candidate               Candidate
	Payload                 string
	SourceEnabled           bool
	Health                  CandidateHealth
	HasHealth               bool
	ActiveResultSequence    int64
	ActiveAppliedSequence   int64
	FailureGeneration       int64
	ActiveFailureGeneration int64
	Probe                   CandidateProbeState
	HasProbe                bool
	FailureDomain           FailureDomainState
	HasFailureDomain        bool
	QoE                     qoe.State
	HasQoE                  bool
	Digest                  string
}

type RoutingEvidenceSnapshot struct {
	Candidates     []CandidateRoutingEvidence
	InventoryEpoch int64
}

type candidateEvidenceDigest struct {
	OnionQoE                *OnionQoEState `json:",omitempty"`
	Inventory               candidateInventoryEvidence
	SourceEnabled           bool
	PayloadSHA256           string
	Health                  candidateHealthDecisionEvidence
	HasHealth               bool
	FailureGeneration       int64
	ActiveFailureGeneration int64
	Probe                   CandidateProbeState
	HasProbe                bool
	FailureDomain           FailureDomainState
	HasFailureDomain        bool
	QoE                     qoe.State
	HasQoE                  bool
}

type candidateHealthDecisionEvidence struct {
	Score             float64
	TCPQualified      bool
	UDPQualified      bool
	Available         bool
	LatencyMS         float64
	ThroughputMbps    float64
	ActiveSuccess     bool
	ActiveCurrent     bool
	ActiveHardFailure bool
}

type candidateInventoryEvidence struct {
	ID            string
	SourceID      string
	Kind          sources.Kind
	Fingerprint   string
	RouteKey      string
	FailureDomain string
	Enabled       bool
	Lifecycle     string
}

func (evidence CandidateRoutingEvidence) semanticDigest() (string, error) {
	payloadDigest := sha256.Sum256([]byte(evidence.Payload))
	encoded, err := json.Marshal(candidateEvidenceDigest{
		OnionQoE: evidence.OnionQoE,
		Inventory: candidateInventoryEvidence{
			ID:            evidence.Candidate.ID,
			SourceID:      evidence.Candidate.SourceID,
			Kind:          evidence.Candidate.Kind,
			Fingerprint:   evidence.Candidate.Fingerprint,
			RouteKey:      evidence.Candidate.RouteKey,
			FailureDomain: evidence.Candidate.FailureDomain,
			Enabled:       evidence.Candidate.Enabled,
			Lifecycle:     evidence.Candidate.Lifecycle,
		},
		SourceEnabled: evidence.SourceEnabled,
		PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
		Health: candidateHealthDecisionEvidence{
			Score:             evidence.Health.Score,
			TCPQualified:      evidence.Health.TCPQualified,
			UDPQualified:      evidence.Health.UDPQualified,
			Available:         evidence.Health.Available,
			LatencyMS:         evidence.Health.LatencyMS,
			ThroughputMbps:    evidence.Health.ThroughputMbps,
			ActiveSuccess:     evidence.Health.ActiveSuccess,
			ActiveCurrent:     evidence.Health.ActiveCurrent,
			ActiveHardFailure: evidence.Health.ActiveHardFailure,
		},
		HasHealth:               evidence.HasHealth,
		FailureGeneration:       evidence.FailureGeneration,
		ActiveFailureGeneration: evidence.ActiveFailureGeneration,
		Probe:                   evidence.Probe,
		HasProbe:                evidence.HasProbe,
		FailureDomain:           evidence.FailureDomain,
		HasFailureDomain:        evidence.HasFailureDomain,
		QoE:                     evidence.QoE,
		HasQoE:                  evidence.HasQoE,
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func (store *Store) LoadRoutingEvidenceSnapshot(
	ctx context.Context,
	referencedIDs []string,
) (RoutingEvidenceSnapshot, error) {
	return store.loadRoutingEvidenceSnapshot(ctx, referencedIDs, false)
}

// LoadRoutingReferencesSnapshot decrypts only explicitly referenced routes,
// keeping the emergency fast path independent of subscription inventory size.
func (store *Store) LoadRoutingReferencesSnapshot(ctx context.Context, referencedIDs []string) (RoutingEvidenceSnapshot, error) {
	return store.loadRoutingEvidenceSnapshot(ctx, referencedIDs, true)
}

func (store *Store) loadRoutingEvidenceSnapshot(ctx context.Context, referencedIDs []string, referencesOnly bool) (RoutingEvidenceSnapshot, error) {
	tx, err := store.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return RoutingEvidenceSnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()
	snapshot := RoutingEvidenceSnapshot{}
	if err := tx.QueryRowContext(ctx, `
		SELECT epoch FROM inventory_state WHERE singleton=1
	`).Scan(&snapshot.InventoryEpoch); err != nil {
		return RoutingEvidenceSnapshot{}, err
	}
	candidates, err := store.listRoutingEvidenceCandidatesTx(ctx, tx, referencedIDs, referencesOnly)
	if err != nil {
		return RoutingEvidenceSnapshot{}, err
	}
	// Stay in this read transaction across chunks. Preserve the inventory
	// order instead of relying on the order of IN-query results.
	for start := 0; start < len(candidates); start += 400 {
		chunk := candidates[start:min(start+400, len(candidates))]
		if err := loadRoutingStates(ctx, tx, chunk); err != nil {
			return RoutingEvidenceSnapshot{}, err
		}
	}
	for i := range candidates {
		candidates[i].Digest, err = candidates[i].semanticDigest()
		if err != nil {
			return RoutingEvidenceSnapshot{}, err
		}
	}
	snapshot.Candidates = candidates
	if err := tx.Commit(); err != nil {
		return RoutingEvidenceSnapshot{}, err
	}
	return snapshot, nil
}

func (store *Store) listRoutingEvidenceCandidatesTx(
	ctx context.Context,
	tx *sql.Tx,
	referencedIDs []string,
	referencesOnly bool,
) ([]CandidateRoutingEvidence, error) {
	var hasProbeState bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
		  SELECT 1 FROM candidate_probe_state
		  WHERE candidate_id<>'' AND observation_placeholder=0
		)
	`).Scan(&hasProbeState); err != nil {
		return nil, err
	}
	arguments := make([]any, 0, len(referencedIDs)*2)
	lifecyclePredicate := `c.lifecycle='active'`
	routingPredicate := `1=1`
	if len(referencedIDs) > 0 {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(referencedIDs)), ",")
		lifecyclePredicate = `(c.lifecycle='active' OR (c.lifecycle='draining' AND c.id IN (` +
			placeholders + `)))`
		for _, candidateID := range referencedIDs {
			arguments = append(arguments, candidateID)
		}
		if hasProbeState {
			routingPredicate = `(c.id IN (` + placeholders + `) OR EXISTS (
			  SELECT 1 FROM candidate_probe_state p
			  WHERE p.candidate_id=c.id
			    AND p.observation_placeholder=0
			    AND (p.in_working_pool=1 OR p.draining=1)
			))`
			for _, candidateID := range referencedIDs {
				arguments = append(arguments, candidateID)
			}
		}
	} else if hasProbeState {
		routingPredicate = `EXISTS (
		  SELECT 1 FROM candidate_probe_state p
		  WHERE p.candidate_id=c.id
		    AND p.observation_placeholder=0
		    AND (p.in_working_pool=1 OR p.draining=1)
		)`
	}
	if referencesOnly {
		if len(referencedIDs) == 0 {
			return nil, nil
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(referencedIDs)), ",")
		lifecyclePredicate = `c.lifecycle IN ('active','draining')`
		routingPredicate = `c.id IN (` + placeholders + `)`
		arguments = make([]any, 0, len(referencedIDs))
		for _, id := range referencedIDs {
			arguments = append(arguments, id)
		}
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT c.id, c.source_id, c.kind, c.label, c.fingerprint,
		       c.route_key, c.failure_domain, c.enabled, c.source_position,
		       c.lifecycle, c.retired_at, c.drain_after,
		       c.created_at, c.updated_at, c.encrypted_payload, s.enabled
		FROM candidates c
		JOIN sources s ON s.id=c.source_id
		WHERE c.enabled=1 AND s.enabled=1 AND `+lifecyclePredicate+`
		  AND `+routingPredicate+`
		ORDER BY s.created_at, s.id, c.source_position, c.id
	`, arguments...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]CandidateRoutingEvidence, 0)
	seenFingerprints := make(map[string]bool)
	for rows.Next() {
		evidence, encrypted, err := scanCandidateRoutingEvidenceBase(rows)
		if err != nil {
			return nil, err
		}
		if seenFingerprints[evidence.Candidate.Fingerprint] {
			continue
		}
		seenFingerprints[evidence.Candidate.Fingerprint] = true
		plain, err := store.box.Open(evidence.Candidate.ID, encrypted)
		if err != nil {
			return nil, fmt.Errorf("decrypt candidate: %w", err)
		}
		evidence.Payload = string(plain)
		result = append(result, evidence)
	}
	return result, rows.Err()
}

func (store *Store) loadCandidateRoutingEvidenceTx(
	ctx context.Context,
	tx *sql.Tx,
	candidateID string,
) (CandidateRoutingEvidence, error) {
	row := tx.QueryRowContext(ctx, `
		SELECT c.id, c.source_id, c.kind, c.label, c.fingerprint,
		       c.route_key, c.failure_domain, c.enabled, c.source_position,
		       c.lifecycle, c.retired_at, c.drain_after,
		       c.created_at, c.updated_at, c.encrypted_payload, s.enabled
		FROM candidates c
		JOIN sources s ON s.id=c.source_id
		WHERE c.id=?
	`, candidateID)
	evidence, encrypted, err := scanCandidateRoutingEvidenceBase(row)
	if err != nil {
		return CandidateRoutingEvidence{}, err
	}
	plain, err := store.box.Open(evidence.Candidate.ID, encrypted)
	if err != nil {
		return CandidateRoutingEvidence{}, fmt.Errorf("decrypt candidate: %w", err)
	}
	evidence.Payload = string(plain)
	single := []CandidateRoutingEvidence{evidence}
	if err := loadRoutingStates(ctx, tx, single); err != nil {
		return CandidateRoutingEvidence{}, err
	}
	evidence = single[0]
	evidence.Digest, err = evidence.semanticDigest()
	return evidence, err
}

func scanCandidateRoutingEvidenceBase(row rowScanner) (
	CandidateRoutingEvidence,
	[]byte,
	error,
) {
	var evidence CandidateRoutingEvidence
	var encrypted []byte
	err := row.Scan(
		&evidence.Candidate.ID, &evidence.Candidate.SourceID,
		&evidence.Candidate.Kind, &evidence.Candidate.Label,
		&evidence.Candidate.Fingerprint, &evidence.Candidate.RouteKey,
		&evidence.Candidate.FailureDomain, &evidence.Candidate.Enabled,
		&evidence.Candidate.SourcePosition, &evidence.Candidate.Lifecycle,
		&evidence.Candidate.RetiredAt, &evidence.Candidate.DrainAfter,
		&evidence.Candidate.CreatedAt, &evidence.Candidate.UpdatedAt,
		&encrypted, &evidence.SourceEnabled,
	)
	return evidence, encrypted, err
}

// Bind every ID, keeping the query prefix static.
func routingRows(ctx context.Context, tx *sql.Tx, prefix string, keys []any, visit func(*sql.Rows) error) error {
	if len(keys) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, prefix+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")+")", keys...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := visit(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func loadRoutingStates(ctx context.Context, tx *sql.Tx, batch []CandidateRoutingEvidence) error {
	byID := make(map[string]*CandidateRoutingEvidence, len(batch))
	ids := make([]any, 0, len(batch))
	var torIDs, domains []any
	byDomain := make(map[string][]*CandidateRoutingEvidence)
	for i := range batch {
		e := &batch[i]
		c := e.Candidate
		byID[c.ID] = e
		ids = append(ids, c.ID)
		if c.Kind == sources.KindTorBridge {
			torIDs = append(torIDs, c.ID)
		}
		if key := c.FailureDomain; key != "" {
			if len(byDomain[key]) == 0 {
				domains = append(domains, key)
			}
			byDomain[key] = append(byDomain[key], e)
		}
	}
	var h healthRecord
	if err := routingRows(ctx, tx, healthSelect+" AND h.candidate_id", ids, func(rows *sql.Rows) error {
		if err := h.scan(rows); err != nil {
			return err
		}
		e := byID[h.CandidateID]
		e.Health, e.HasHealth = h.CandidateHealth, true
		e.Health.UpdatedAt = timeFromUnix(h.UpdatedAt.Unix())
		e.ActiveResultSequence, e.ActiveAppliedSequence = h.resultSeq, h.appliedSeq
		e.FailureGeneration, e.ActiveFailureGeneration = h.generation, h.activeGeneration
		return nil
	}); err != nil {
		return err
	}
	if err := routingRows(ctx, tx, candidateStateSelect+" WHERE observation_placeholder=0 AND candidate_id", ids, func(rows *sql.Rows) error {
		p, err := scanCandidateProbeState(rows)
		if err != nil {
			return err
		}
		e := byID[p.CandidateID]
		e.Probe, e.HasProbe = p, true
		return nil
	}); err != nil {
		return err
	}
	if err := routingRows(ctx, tx, candidateQoEStateSelect+" WHERE candidate_id", ids, func(rows *sql.Rows) error {
		state, err := scanCandidateQoEState(rows)
		if err != nil {
			return err
		}
		e := byID[state.CandidateID]
		e.QoE, e.HasQoE = state, true
		return nil
	}); err != nil {
		return err
	}
	if err := routingRows(ctx, tx, `SELECT domain,failure_count,window_started_at,open_until,canary_candidate,updated_at
 FROM failure_domain_state WHERE domain`, domains, func(rows *sql.Rows) error {
		state, err := scanFailureDomainState(rows)
		if err != nil {
			return err
		}
		for _, e := range byDomain[state.Domain] {
			e.FailureDomain, e.HasFailureDomain = state, true
		}
		return nil
	}); err != nil {
		return err
	}
	return routingRows(ctx, tx, "SELECT candidate_id,evidence FROM candidate_onion_qoe WHERE candidate_id", torIDs, func(rows *sql.Rows) error {
		var id string
		var encoded []byte
		if err := rows.Scan(&id, &encoded); err != nil {
			return err
		}
		var state OnionQoEState
		if err := json.Unmarshal(encoded, &state); err != nil {
			return err
		}
		state.Samples = nil
		byID[id].OnionQoE = &state
		return nil
	})
}

func timeFromUnix(seconds int64) time.Time {
	if seconds == 0 {
		return time.Time{}
	}
	return time.Unix(seconds, 0)
}
