package store

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/only-hydrat/hydrat/internal/sources"
	"github.com/only-hydrat/hydrat/internal/wireguard"
)

func TestRoutingBatchMatchesSingleCandidate(t *testing.T) {
	ctx := t.Context()
	inputs := make([]CandidateInput, 405)
	for i := range inputs {
		k := fmt.Sprint(i)
		inputs[i] = CandidateInput{Kind: sources.KindVLESS, Fingerprint: k, FailureDomain: "shared", Payload: "vless://" + k + "@example.net:443"}
	}
	inputs[1].Kind = sources.KindTorBridge
	d, cs := candidateStateTestStore(t, inputs)
	for _, q := range []string{
		"INSERT INTO candidate_probe_state(fingerprint,candidate_id,source_id,status,in_working_pool,stale,banned_until,last_error_code,updated_at) SELECT fingerprint,id,source_id,'qualified',1,1,123,'score_too_low',124 FROM candidates",
		"INSERT INTO candidate_health(candidate_id,score,tcp_qualified,udp_qualified,available,updated_at,active_result_seq,active_applied_seq,active_observed_at,active_success,failure_generation,active_failure_generation) SELECT id,85,1,1,1,125,4,3,124001,1,3,3 FROM candidates WHERE fingerprint<>'2'",
		"INSERT INTO candidate_qoe_state(candidate_id,status,updated_at) SELECT id,'degraded',126 FROM candidates WHERE fingerprint='3'",
		`INSERT INTO candidate_onion_qoe(candidate_id,evidence) SELECT id,'{"Instance":"test","Samples":[{}]}' FROM candidates WHERE fingerprint='1'`,
		"INSERT INTO failure_domain_state(domain,failure_count,window_started_at,open_until,canary_candidate,updated_at) VALUES('shared',2,127,128,'',129)",
	} {
		if _, err := d.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := d.LoadRoutingEvidenceSnapshot(ctx, nil)
	if err != nil || len(snap.Candidates) != len(inputs) {
		t.Fatalf("count=%d err=%v", len(snap.Candidates), err)
	}
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, idx := range []int{0, 1, 2, 3, 399, 400, 404} {
		got := snap.Candidates[idx]
		if got.Candidate.Fingerprint == "1" && (got.OnionQoE == nil || got.OnionQoE.Instance != "test" || got.OnionQoE.Samples != nil) {
			t.Fatal("missing or untrimmed onion state")
		}
		want, err := d.loadCandidateRoutingEvidenceTx(ctx, tx, got.Candidate.ID)
		if err != nil || !reflect.DeepEqual(got, want) || got.HasFailureDomain != (got.Candidate.FailureDomain == "shared") || !got.HasProbe || got.HasHealth != (got.Candidate.Fingerprint != "2") || got.HasQoE != (got.Candidate.Fingerprint == "3") {
			t.Fatalf("different evidence at %d: %v domain %q flags %v %v %v %v", idx, err, got.Candidate.FailureDomain, got.HasHealth, got.HasProbe, got.HasQoE, got.HasFailureDomain)
		}
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	id := cs["3"].ID
	rows, err := d.CandidateHealthByIDs(ctx, []string{id, cs["2"].ID, "missing"})
	if err != nil || len(rows) != 1 || !rows[0].ActiveCurrent || rows[0].CandidateID != id {
		t.Fatalf("filtered health %+v %v", rows, err)
	}
	empty, err := d.CandidateHealthByIDs(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatal("empty request must not load all health")
	}
	probes, err := d.QoEProbeStates(ctx)
	p := probes[id]
	if err != nil || len(probes) != len(inputs) || p.Status != CandidateQualified || !p.InWorkingPool || !p.Stale || p.Draining || p.BannedUntil.Unix() != 123 || p.LastErrorCode != "score_too_low" {
		t.Fatalf("probe %+v err=%v", p, err)
	}
}
func TestQoEFilterPreservesWinningSource(t *testing.T) {
	ctx := t.Context()
	entries := []CandidateInput{{Kind: sources.KindVLESS, Fingerprint: "same", Payload: "vless://a@example.net:443"}, {Kind: sources.KindVLESS, Fingerprint: "skip", Payload: "vless://b@example.net:443"}}
	d, cs := candidateStateTestStore(t, entries)
	if _, err := d.ImportSources(ctx, sources.PreviewInput("https://example.net/another").Items); err != nil {
		t.Fatal(err)
	}
	sourcesList, err := d.ListSources(ctx)
	if err != nil || len(sourcesList) != 2 {
		t.Fatal(err)
	}
	for _, src := range sourcesList {
		if src.ID == cs["same"].SourceID {
			continue
		}
		if err := d.ReplaceCandidates(ctx, src.ID, entries[:1]); err != nil {
			t.Fatal(err)
		}
	}
	full, err := d.ListRoutableCandidates(ctx, nil)
	if err != nil || len(full) != 2 {
		t.Fatal(err)
	}
	var expected Candidate
	for _, c := range full {
		if c.Fingerprint == "same" {
			expected = c
		}
	}
	var hidden string
	if err := d.db.QueryRow("SELECT id FROM candidates WHERE fingerprint='same' AND id<>?", expected.ID).Scan(&hidden); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListQoECandidates(ctx, nil, []string{hidden})
	if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], expected) {
		t.Fatalf("deduplication changed: %+v %v", got, err)
	}
	empty, err := d.ListQoECandidates(ctx, nil, nil)
	if err != nil || len(empty) != 0 {
		t.Fatal("empty sweep read inventory")
	}
}

func TestHealthScanDoesNotCarryForwardActiveEvidence(t *testing.T) {
	ctx := t.Context()
	d, cs := candidateStateTestStore(t, []CandidateInput{
		{Kind: sources.KindVLESS, Fingerprint: "a", Payload: "vless://a@example.net:443"},
		{Kind: sources.KindVLESS, Fingerprint: "b", Payload: "vless://b@example.net:443"},
	})
	if _, err := d.db.Exec(`INSERT INTO candidate_health(candidate_id,score,tcp_qualified,udp_qualified,available,updated_at,active_observed_at,active_applied_seq)
        VALUES(?,90,1,1,1,100,100123,1),(?,80,1,1,1,100,NULL,0)`, cs["a"].ID, cs["b"].ID); err != nil {
		t.Fatal(err)
	}
	h, err := d.ListCandidateHealth(ctx)
	if err != nil || len(h) != 2 || !h[0].ActiveCurrent || h[0].ActiveObservedAt.UnixMilli() != 100123 || h[1].ActiveCurrent || !h[1].ActiveObservedAt.IsZero() {
		t.Fatalf("invalid evidence: %+v %v", h, err)
	}
}

func TestPeerSampleBatchRollsBackOnFailure(t *testing.T) {
	d, _ := candidateStateTestStore(t, []CandidateInput{{Kind: sources.KindVLESS, Fingerprint: "v", Payload: "vless://test@example.net:443"}})
	ctx := t.Context()
	for i, k := range []string{"a", "b"} {
		if e := d.PutClient(ctx, ClientRecord{ID: k, Name: k, PublicKey: k, Address: fmt.Sprintf("10.0.0.%d", i+1)}, "config"); e != nil {
			t.Fatal(e)
		}
	}
	if _, err := d.db.Exec("CREATE TRIGGER stop_activity BEFORE UPDATE ON clients WHEN NEW.id='b' BEGIN SELECT RAISE(ABORT,'test'); END"); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	peers := []wireguard.PeerActivity{{PublicKey: "a", RXBytes: 25, LastUserTraffic: now.Add(time.Hour)}, {PublicKey: "b", TXBytes: 10}, {PublicKey: "removed"}}
	if err := d.RecordPeerActivities(ctx, now, peers); err == nil {
		t.Fatal("expected write error")
	}
	rows, err := d.ListClients(ctx)
	if err != nil || rows[0].RXBytes != 0 {
		t.Fatal("partial peer update")
	}
	if _, err := d.db.Exec("DROP TRIGGER stop_activity"); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordPeerActivities(ctx, now, peers); err != nil {
		t.Fatal(err)
	}
	rows, err = d.ListClients(ctx)
	if err != nil || rows[0].RXBytes != 25 || rows[0].LastTrafficAt == nil || *rows[0].LastTrafficAt != 100 || rows[1].TXBytes != 10 || rows[1].LastTrafficAt != nil {
		t.Fatalf("unexpected peers %v %v", rows, err)
	}
}
