package controller

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/only-hydrat/hydrat/internal/proberuntime"
	"github.com/only-hydrat/hydrat/internal/store"
	"github.com/only-hydrat/hydrat/internal/tournament"
)

// Only spend unused admission slots. Never compete with promotions, UDP
// recovery or a cold start. Stop speculative work when the full lane exits.
func (service QualificationService) runFullWithDiscovery(ctx context.Context, now time.Time, full, eligible, fast []qualificationJob, limit int) error {
	runFull := func(ctx context.Context) error {
		return service.runProbeJobs(ctx, now, full, tournament.ProbeFull, service.FullWorkers)
	}
	workers := min(2, service.FastWorkers-service.FullWorkers)
	budget := min(limit, 4*limit-len(fast), len(eligible)-len(fast))
	if workers < 1 || budget < 1 || len(full) < service.FullWorkers {
		return runFull(ctx)
	}
	monitor, ok := service.Agent.(interface {
		ProbeRuntimeHealth(context.Context) (proberuntime.Snapshot, error)
	})
	if !ok {
		return runFull(ctx)
	}
	skip := make(map[string]bool, len(fast)+len(full))
	for _, batch := range [][]qualificationJob{fast, full} {
		for _, job := range batch {
			skip[job.candidate.Fingerprint] = true
		}
	}
	candidates := make([]qualificationJob, 0, budget)
	for _, job := range eligible {
		if skip[job.candidate.Fingerprint] || job.priority == tournament.PriorityAssigned || job.priority == tournament.PriorityWorkingPool || job.priority == tournament.PriorityOneSuccess {
			continue
		}
		candidates = append(candidates, job)
		if len(candidates) == budget {
			break
		}
	}
	if len(candidates) == 0 {
		return runFull(ctx)
	}

	done := make(chan error, 1)
	discoveryCtx, stopDiscovery := context.WithCancel(ctx)
	defer stopDiscovery()
	go func() {
		err := runFull(ctx)
		stopDiscovery()
		done <- err
	}()
	started := time.Now()
	completed := 0
	defer func() {
		log.Printf("qualification overlap stage=fast completed=%d budget=%d workers=%d elapsed_ms=%d", completed, budget, workers, time.Since(started).Milliseconds())
	}()
	for len(candidates) > 0 && discoveryCtx.Err() == nil {
		select {
		case err := <-done:
			return err
		default:
		}
		check, cancel := context.WithTimeout(discoveryCtx, time.Second)
		status, err := monitor.ProbeRuntimeHealth(check)
		cancel()
		if err != nil || status.Status != "ready" || status.RSSBytes >= 192<<20 || status.FDCount >= 1536 {
			break
		}
		// A primary probe can have opened a failure domain since this list was built.
		domains, err := service.Store.OpenFailureDomainStates(discoveryCtx, now)
		if err != nil {
			break
		}
		blocked := make(map[string]bool)
		for _, d := range domains {
			if d.Domain != "" && d.OpenUntil.After(now) {
				blocked[d.Domain] = true
			}
		}
		wave := make([]qualificationJob, 0, workers)
		for len(candidates) > 0 && len(wave) < workers {
			job := candidates[0]
			candidates = candidates[1:]
			if !blocked[job.candidate.FailureDomain] {
				wave = append(wave, job)
			}
		}
		if len(wave) == 0 {
			break
		}
		select {
		case err := <-done:
			return err
		default:
		}
		pending, err := service.runProbePass(discoveryCtx, now, wave, tournament.ProbeFast, workers, false)
		if err != nil {
			if !errors.Is(err, store.ErrCandidateNoLongerCurrent) && discoveryCtx.Err() == nil {
				log.Print("qualification overlap stopped stage=fast reason=probe_error")
			}
			break
		}
		completed += len(wave) - len(pending)
		if len(pending) > 0 {
			break
		}
	}
	return <-done
}
