package controller

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/only-hydrat/hydrat/internal/agentapi"
	"github.com/only-hydrat/hydrat/internal/proberuntime"
	"github.com/only-hydrat/hydrat/internal/sources"
	"github.com/only-hydrat/hydrat/internal/store"
)

type pipelineAgent struct {
	snapshot    proberuntime.Snapshot
	fast        atomic.Int32
	full        atomic.Int32
	entered     chan struct{}
	release     chan struct{}
	waitForFast func(context.Context) error
}

func (a *pipelineAgent) ProbeRuntimeHealth(ctx context.Context) (proberuntime.Snapshot, error) {
	select {
	case <-a.entered:
		return a.snapshot, nil
	case <-ctx.Done():
		return proberuntime.Snapshot{}, ctx.Err()
	}
}
func (a *pipelineAgent) ProbeFull(ctx context.Context, r agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
	a.full.Add(1)
	close(a.entered)
	select {
	case <-a.release:
	case <-ctx.Done():
		return agentapi.ProbeResponse{}, ctx.Err()
	}
	if a.waitForFast != nil {
		if err := a.waitForFast(ctx); err != nil {
			return agentapi.ProbeResponse{}, err
		}
	}
	return agentapi.ProbeResponse{CandidateID: r.CandidateID, FailureClass: agentapi.FailureCandidate, ErrorCode: "full_probe_failed"}, nil
}
func (a *pipelineAgent) ProbeFast(_ context.Context, r agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
	if a.fast.Add(1) == 1 {
		close(a.release)
	}
	return agentapi.ProbeResponse{CandidateID: r.CandidateID, FailureClass: agentapi.FailureCandidate, ErrorCode: "liveness_failed"}, nil
}

type slowDiscoveryAgent struct{ *pipelineAgent }

func (a *slowDiscoveryAgent) ProbeFast(ctx context.Context, r agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
	close(a.release)
	select {
	case <-ctx.Done():
		return agentapi.ProbeResponse{}, ctx.Err()
	case <-time.After(2 * time.Second):
		return agentapi.ProbeResponse{CandidateID: r.CandidateID, FailureClass: agentapi.FailureCandidate, ErrorCode: "liveness_failed"}, nil
	}
}

func TestFinishedFullBatchCancelsDiscoveryWithoutPenalty(t *testing.T) {
	db, cs := qualificationStore(t, []store.CandidateInput{
		{Kind: sources.KindVLESS, Fingerprint: "a", Payload: "vless://a@example.net:443"},
		{Kind: sources.KindVLESS, Fingerprint: "b", Payload: "vless://b@example.net:443"},
	})
	a := &slowDiscoveryAgent{&pipelineAgent{snapshot: proberuntime.Snapshot{Status: "ready"}, entered: make(chan struct{}), release: make(chan struct{})}}
	svc := QualificationService{Store: db, Agent: a, FastWorkers: 2, FullWorkers: 1}
	jobs := []qualificationJob{{candidate: cs["a"]}, {candidate: cs["b"]}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := svc.runFullWithDiscovery(ctx, start, jobs[:1], jobs[1:], nil, 1); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Error("discovery delayed full completion")
	}
	state, err := db.DiscoveryState(ctx, "b")
	if err != nil || !state.LastFastProbeAt.IsZero() || state.LastErrorCode != "" {
		t.Fatal("cancelled probe penalized", err)
	}
}

func TestFullWithDiscoveryLimitsAndBackpressure(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  proberuntime.Snapshot
		workers int
		want    int32
	}{
		{"spare", proberuntime.Snapshot{Status: "ready"}, 2, 1},
		{"draining", proberuntime.Snapshot{Status: "draining"}, 2, 0},
		{"rss", proberuntime.Snapshot{Status: "ready", RSSBytes: 200 << 20}, 2, 0},
		{"fds", proberuntime.Snapshot{Status: "ready", FDCount: 1600}, 2, 0},
		{"no-spare", proberuntime.Snapshot{Status: "ready"}, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, cs := qualificationStore(t, []store.CandidateInput{
				{Kind: sources.KindVLESS, Fingerprint: "a", Payload: "vless://a@example.net:443"},
				{Kind: sources.KindVLESS, Fingerprint: "b", Payload: "vless://b@example.net:443"},
				{Kind: sources.KindVLESS, Fingerprint: "c", Payload: "vless://c@example.net:443"},
			})
			a := &pipelineAgent{snapshot: tc.status, entered: make(chan struct{}), release: make(chan struct{})}
			if tc.want == 0 {
				close(a.release)
			} else {
				// Hold the full lane until the fast result commits. Finishing
				// earlier deliberately cancels any in-flight discovery.
				a.waitForFast = func(ctx context.Context) error {
					for {
						state, err := db.DiscoveryState(ctx, "c")
						if err != nil || !state.LastFastProbeAt.IsZero() {
							return err
						}
						select {
						case <-ctx.Done():
							return ctx.Err()
						case <-time.After(time.Millisecond):
						}
					}
				}
			}
			service := QualificationService{Store: db, Agent: a, FastWorkers: tc.workers, FullWorkers: 1}
			jobs := []qualificationJob{{candidate: cs["a"]}, {candidate: cs["b"]}, {candidate: cs["c"]}}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if err := service.runFullWithDiscovery(ctx, time.Now(), jobs[:1], jobs, jobs[1:2], 1); err != nil {
				t.Fatal(err)
			}
			if a.fast.Load() != tc.want || a.full.Load() != 1 {
				t.Fatalf("fast=%d full=%d", a.fast.Load(), a.full.Load())
			}
			if tc.want == 1 {
				state, err := db.DiscoveryState(ctx, "c")
				if err != nil || state.LastFastProbeAt.IsZero() {
					t.Fatal("did not probe unseen candidate")
				}
			}
		})
	}
}

func TestReserveRetryIsSharedOnlyForBackgroundCapacity(t *testing.T) {
	for _, reason := range []PlacementReason{PlacementPeriodic, PlacementQoEDegraded, PlacementPromotion, PlacementStartupNormalization, PlacementHardFailure, PlacementManual, PlacementClientLifecycle} {
		want := reason != PlacementHardFailure && reason != PlacementManual && reason != PlacementClientLifecycle
		if shareReserveRetry(reason, &ActiveCriticalCoveragePlanError{Cause: coverageReserveNotReady}) != want {
			t.Fatal(reason)
		}
		for _, err := range []*ActiveCriticalCoveragePlanError{{Cause: coverageGenerationPending}, {Cause: coverageReserveNotReady, SearchExhausted: true}, {Cause: coveragePrimaryUnusable}} {
			if shareReserveRetry(reason, err) {
				t.Fatal("merged urgent or resumable search", reason)
			}
		}
	}
}

func TestProofWaitCoalescesTimersWithoutBlockingNewEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := make(chan struct{}, 1)
	promotions := make(chan struct{}, 1)
	quality := make(chan struct{}, 1)
	hard := make(chan struct{}, 1)
	placed := make(chan PlacementReason, 16)
	var lost atomic.Bool
	reserve := &ActiveCriticalCoveragePlanError{Cause: coverageReserveNotReady, Limit: 16}
	runtime := Runtime{
		Refresh: func(context.Context) error { return nil },
		Qualify: func(context.Context, time.Time) error { return nil },
		Place: func(ctx context.Context, _ time.Time, reason PlacementReason) error {
			select {
			case placed <- reason:
			case <-ctx.Done():
				return ctx.Err()
			}
			if reason != PlacementHardFailure && lost.Load() {
				return reserve
			}
			return nil
		},
		CapacityReady: func(context.Context, time.Time) error {
			if lost.Load() {
				return reserve
			}
			return nil
		},
		Ready: func() {
			select {
			case start <- struct{}{}:
			default:
			}
		},
		Promotions: promotions, QoEDegradations: quality, HardFailures: hard,
		PlacementRetryBase: 10 * time.Millisecond, PlacementRetryMax: 10 * time.Millisecond,
		NormalizationRetryInterval: 350 * time.Millisecond,
		PlacementInterval:          time.Hour, ActiveInterval: time.Hour, SourceRefreshInterval: time.Hour, QualificationInterval: time.Hour,
	}
	done := make(chan error, 1)
	go func() { done <- runtime.Start(ctx) }()
	select {
	case <-start:
	case <-time.After(2 * time.Second):
		t.Fatal("startup timeout")
	}
	lost.Store(true)
	expect := func(want PlacementReason) {
		t.Helper()
		select {
		case got := <-placed:
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing", want)
		}
	}
	promotions <- struct{}{}
	expect(PlacementPromotion)
	quality <- struct{}{}
	expect(PlacementQoEDegraded)
	select {
	case reason := <-placed:
		t.Fatal("independent retry timer", reason)
	case <-time.After(60 * time.Millisecond):
	}
	hard <- struct{}{}
	expect(PlacementHardFailure)
	lost.Store(false)
	expect(PlacementStartupNormalization)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runtime did not stop")
	}
}
