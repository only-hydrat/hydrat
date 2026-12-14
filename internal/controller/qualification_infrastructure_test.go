package controller

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/only-hydrat/hydrat/internal/agentapi"
	"github.com/only-hydrat/hydrat/internal/health"
	"github.com/only-hydrat/hydrat/internal/sources"
	"github.com/only-hydrat/hydrat/internal/store"
	"github.com/only-hydrat/hydrat/internal/tournament"
)

type unavailableProbeAgent struct{ calls int }

type restartingProbeAgent struct {
	unavailableProbeAgent
	seen   map[string]int
	onWait func()
}

func (agent *restartingProbeAgent) ProbeFull(_ context.Context, request agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
	agent.calls++
	agent.seen[request.CandidateID]++
	if agent.calls == 2 {
		return agentapi.ProbeResponse{FailureClass: agentapi.FailureInfrastructure, ErrorCode: "probe_runtime_unavailable"}, nil
	}
	return agentapi.ProbeResponse{Success: true, Evaluation: health.Evaluation{Score: 90, TCPQualified: true}}, nil
}

func (agent *restartingProbeAgent) WaitForBackgroundProbes(ctx context.Context) bool {
	if agent.onWait != nil {
		agent.onWait()
	}
	return ctx.Err() == nil
}

func TestQualificationResumesOnlyUnfinishedProbesAfterRuntimeRestart(t *testing.T) {
	ctx := context.Background()
	db, candidates := qoeMonitorStore(t, []qoeCandidateSpec{{name: "first"}, {name: "second"}, {name: "third"}})
	var jobs []qualificationJob
	for _, name := range []string{"first", "second", "third"} {
		jobs = append(jobs, qualificationJob{candidate: candidates[name]})
	}
	agent := &restartingProbeAgent{seen: make(map[string]int)}
	service := QualificationService{Store: db, Agent: agent}
	if err := service.runProbeJobs(ctx, time.Unix(1900000000, 0), jobs, tournament.ProbeFull, 1); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{1, 2, 1} {
		if got := agent.seen[jobs[i].candidate.ID]; got != want {
			t.Fatalf("job %d ran %d times, want %d", i, got, want)
		}
	}
}

func TestQualificationResumeSkipsCandidateRemovedDuringRuntimeRestart(t *testing.T) {
	ctx := context.Background()
	db, candidates := qoeMonitorStore(t, []qoeCandidateSpec{{name: "first"}, {name: "removed"}, {name: "remaining"}})
	var jobs []qualificationJob
	for _, name := range []string{"first", "removed", "remaining"} {
		jobs = append(jobs, qualificationJob{candidate: candidates[name]})
	}
	agent := &restartingProbeAgent{seen: make(map[string]int), onWait: func() {
		if err := db.ReplaceCandidates(ctx, candidates["first"].SourceID, []store.CandidateInput{
			{Kind: sources.KindVLESS, Label: "first", Fingerprint: "first", Payload: "vless://first@example.net:443?security=tls"},
			{Kind: sources.KindVLESS, Label: "remaining", Fingerprint: "remaining", Payload: "vless://remaining@example.net:443?security=tls"},
		}); err != nil {
			t.Fatal(err)
		}
	}}
	service := QualificationService{Store: db, Agent: agent}
	if err := service.runProbeJobs(ctx, time.Unix(1900000000, 0), jobs, tournament.ProbeFull, 1); err != nil {
		t.Fatal(err)
	}
	for _, job := range jobs {
		if got := agent.seen[job.candidate.ID]; got != 1 {
			t.Fatalf("probe count for %s = %d, want 1", job.candidate.Label, got)
		}
	}
}

func (agent *unavailableProbeAgent) ProbeFast(_ context.Context, request agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
	agent.calls++
	return agentapi.ProbeResponse{CandidateID: request.CandidateID, FailureClass: agentapi.FailureInfrastructure, ErrorCode: "probe_runtime_unavailable"}, nil
}
func (agent *unavailableProbeAgent) ProbeFull(ctx context.Context, request agentapi.ProbeRequest) (agentapi.ProbeResponse, error) {
	return agent.ProbeFast(ctx, request)
}

func TestQualificationDefersBatchWhenSharedRuntimeIsUnavailable(t *testing.T) {
	specs := make([]qoeCandidateSpec, 20)
	for i := range specs {
		specs[i] = qoeCandidateSpec{name: fmt.Sprint(i), tcp: true, score: 90}
	}
	database, candidates := qoeMonitorStore(t, specs)
	jobs := make([]qualificationJob, 0, len(candidates))
	for _, candidate := range candidates {
		jobs = append(jobs, qualificationJob{candidate: candidate})
	}
	agent := &unavailableProbeAgent{}
	service := QualificationService{Store: database, Agent: agent}
	if err := service.runProbeJobs(context.Background(), time.Unix(1_900_000_000, 0), jobs, tournament.ProbeFull, 1); err != nil {
		t.Fatal(err)
	}
	if agent.calls != 1 {
		t.Fatalf("runtime outage fanned out to %d nodes", agent.calls)
	}
	states, err := database.ListCandidateProbeStates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, state := range states {
		if state.LastErrorCode == "probe_runtime_unavailable" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("specific infrastructure cause stored on %d nodes", count)
	}
}
