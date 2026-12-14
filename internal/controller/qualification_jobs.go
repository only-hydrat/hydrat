package controller

import (
	"context"
	"errors"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/only-hydrat/hydrat/internal/agentapi"
	"github.com/only-hydrat/hydrat/internal/sources"
	"github.com/only-hydrat/hydrat/internal/store"
	"github.com/only-hydrat/hydrat/internal/tournament"
)

type qualificationJob struct {
	candidate               store.Candidate
	payload                 string
	reservation             store.ObservationReservation
	priority                tournament.Priority
	nextProbeAt             time.Time
	firstFull               bool
	oneSuccess              bool
	savedReserve            bool
	recoveringActiveFailure bool
	retryInfrastructure     bool
}

type qualificationResult struct {
	job         qualificationJob
	reservation store.ObservationReservation
	response    agentapi.ProbeResponse
	reserveErr  error
	err         error
}

func (service QualificationService) discoveryJobs(
	ctx context.Context,
	candidates []store.Candidate,
	now time.Time,
	stage tournament.ProbeStage,
) ([]qualificationJob, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	states, err := service.Store.ListCandidateProbeStates(ctx)
	if err != nil {
		return nil, err
	}
	return service.discoveryJobsWithStates(ctx, candidates, now, stage, states)
}
func (service QualificationService) discoveryJobsWithStates(ctx context.Context, candidates []store.Candidate, now time.Time, stage tournament.ProbeStage, states []store.CandidateProbeState) ([]qualificationJob, error) {
	egress, err := service.Store.ProbeEgressIndex(ctx, service.DisallowRUEgress)
	if err != nil {
		return nil, err
	}
	assignments, err := service.Store.ListAssignments(ctx)
	if err != nil {
		return nil, err
	}
	assignedIDs := make(map[string]bool, len(assignments)*2)
	for _, assignment := range assignments {
		assignedIDs[assignment.TCPOutbound] = true
		assignedIDs[assignment.UDPOutbound] = true
	}
	stateByFingerprint := make(map[string]store.CandidateProbeState, len(states))
	for _, state := range states {
		stateByFingerprint[state.Fingerprint] = state
	}
	failureDomainStates, err := service.Store.OpenFailureDomainStates(ctx, now)
	if err != nil {
		return nil, err
	}
	openDomains := make(map[string]store.FailureDomainState)
	for _, state := range failureDomainStates {
		if state.Domain != "" && state.OpenUntil.After(now) {
			openDomains[state.Domain] = state
		}
	}
	currentVLESSByDomain := make(map[string][]store.Candidate)
	currentVLESSByID := make(map[string]store.Candidate, len(candidates))
	for _, candidate := range candidates {
		if candidate.Kind == sources.KindVLESS && candidate.FailureDomain != "" {
			currentVLESSByID[candidate.ID] = candidate
			currentVLESSByDomain[candidate.FailureDomain] = append(
				currentVLESSByDomain[candidate.FailureDomain],
				candidate,
			)
		}
	}
	canaries := make([]store.Candidate, 0, len(openDomains))
	for domain, state := range openDomains {
		current := currentVLESSByDomain[domain]
		if len(current) == 0 {
			continue
		}
		selected, exists := currentVLESSByID[state.CanaryCandidate]
		if !exists || selected.FailureDomain != domain {
			candidateIDs := make([]string, 0, len(current))
			for _, candidate := range current {
				candidateIDs = append(candidateIDs, candidate.ID)
			}
			elected, err := service.Store.ElectFailureDomainCanary(
				ctx, domain, candidateIDs, now,
			)
			if errors.Is(err, store.ErrFailureDomainNotOpen) {
				continue
			}
			if err != nil {
				return nil, err
			}
			selected, exists = currentVLESSByID[elected.CanaryCandidate]
			if !exists {
				continue
			}
		}
		canaries = append(canaries, selected)
	}
	sort.Slice(canaries, func(i, j int) bool {
		return canaries[i].ID < canaries[j].ID
	})
	var scoreRetries map[string]bool
	if stage == tournament.ProbeFull {
		scoreRetries, err = service.mobileScoreRetries(ctx, now, states)
		if err != nil {
			return nil, err
		}
	}
	var scoreRetryJobs []qualificationJob
	queueCandidates := make([]tournament.Candidate, 0, len(candidates))
	candidateByFingerprint := make(map[string]store.Candidate, len(candidates))
	for _, candidate := range candidates {
		if _, open := openDomains[candidate.FailureDomain]; candidate.FailureDomain != "" && open {
			continue
		}
		if !egress.Allows(candidate.ID) {
			continue
		}
		if scoreRetries[candidate.ID] {
			scoreRetryJobs = append(scoreRetryJobs, qualificationJob{
				candidate: candidate, priority: tournament.PriorityOneSuccess,
			})
			continue
		}
		state := stateByFingerprint[candidate.Fingerprint]
		entry := discoveryCandidate(candidate, state)
		if service.hasSavedMobileReserve(state) {
			// Older proven candidates need fresh full checks before recovery.
			entry.WindowStartedAt = time.Time{}
		}
		entry.Assigned = assignedIDs[candidate.ID]
		queueCandidates = append(queueCandidates, entry)
		candidateByFingerprint[candidate.Fingerprint] = candidate
	}
	queued := tournament.BuildDiscoveryQueue(queueCandidates, tournament.QueuePolicy{
		Now: now, ResetWindow: service.ResetWindow,
		PreferWorking: len(candidates) > 0 && candidates[0].Kind == sources.KindVLESS,
	})
	jobs := make([]qualificationJob, 0, len(queued))
	for _, queuedJob := range queued {
		if queuedJob.Stage != stage {
			continue
		}
		candidate := candidateByFingerprint[queuedJob.Fingerprint]
		if !egress.Allows(candidate.ID) {
			continue
		}
		nextProbeAt := time.Time{}
		state := stateByFingerprint[candidate.Fingerprint]
		if stage == tournament.ProbeFull && state.Status == store.CandidateQualified && !state.Stale && state.LastErrorCode == "" {
			interval := 30 * time.Minute
			if queuedJob.Priority == tournament.PriorityAssigned {
				interval = 5 * time.Minute
			}
			if service.ResetWindow > 0 {
				interval = min(interval, service.ResetWindow/2)
			}
			nextProbeAt = state.LastFullProbeAt.Add(interval)
		}
		jobs = append(jobs, qualificationJob{
			candidate: candidate, priority: queuedJob.Priority,
			nextProbeAt:             nextProbeAt,
			firstFull:               stage == tournament.ProbeFull && state.LastFullProbeAt.IsZero(),
			oneSuccess:              state.FullSuccessStreak == 1,
			savedReserve:            service.hasSavedMobileReserve(state),
			recoveringActiveFailure: stateByFingerprint[candidate.Fingerprint].LastErrorCode == "active_hard_failure",
		})
	}
	if stage == tournament.ProbeFull {
		jobs = interleaveProbeJobsByFailureDomain(jobs)
		for _, candidate := range canaries {
			if !egress.Allows(candidate.ID) {
				continue
			}
			jobs = append(jobs, qualificationJob{candidate: candidate})
		}
	}
	return append(interleaveProbeSources(scoreRetryJobs), interleaveProbeSources(jobs)...), nil
}

func interleaveProbeSources(jobs []qualificationJob) []qualificationJob {
	result := make([]qualificationJob, 0, len(jobs))
	for start := 0; start < len(jobs); {
		end := start + 1
		for end < len(jobs) && jobs[end].priority == jobs[start].priority {
			end++
		}
		buckets := map[string][]qualificationJob{}
		order := []string{}
		for _, job := range jobs[start:end] {
			id := job.candidate.SourceID
			if _, exists := buckets[id]; !exists {
				order = append(order, id)
			}
			buckets[id] = append(buckets[id], job)
		}
		for round := 0; ; round++ {
			added := false
			for _, id := range order {
				if round < len(buckets[id]) {
					result = append(result, buckets[id][round])
					added = true
				}
			}
			if !added {
				break
			}
		}
		start = end
	}
	return result
}

func interleaveProbeJobsByFailureDomain(
	jobs []qualificationJob,
) []qualificationJob {
	if len(jobs) < 2 {
		return jobs
	}
	ordered := make([]qualificationJob, 0, len(jobs))
	for start := 0; start < len(jobs); {
		end := start + 1
		for end < len(jobs) && jobs[end].priority == jobs[start].priority {
			end++
		}
		ordered = append(ordered, interleaveProbePriorityGroup(jobs[start:end])...)
		start = end
	}
	return ordered
}

func interleaveProbePriorityGroup(jobs []qualificationJob) []qualificationJob {
	type domainBucket struct {
		jobs []qualificationJob
		next int
	}
	buckets := make([]domainBucket, 0, len(jobs))
	bucketByKey := make(map[string]int, len(jobs))
	for _, job := range jobs {
		key := "domain\x00" + job.candidate.FailureDomain
		if job.candidate.FailureDomain == "" {
			key = "candidate\x00" + job.candidate.ID
		}
		index, exists := bucketByKey[key]
		if !exists {
			index = len(buckets)
			bucketByKey[key] = index
			buckets = append(buckets, domainBucket{})
		}
		buckets[index].jobs = append(buckets[index].jobs, job)
	}
	ordered := make([]qualificationJob, 0, len(jobs))
	active := make([]int, len(buckets))
	for index := range buckets {
		active[index] = index
	}
	for len(active) > 0 {
		nextRound := make([]int, 0, len(active))
		for _, index := range active {
			bucket := &buckets[index]
			ordered = append(ordered, bucket.jobs[bucket.next])
			bucket.next++
			if bucket.next < len(bucket.jobs) {
				nextRound = append(nextRound, index)
			}
		}
		active = nextRound
	}
	return ordered
}

// Three maintenance launches followed by one discovery launch keep a large
// established pool from monopolizing the bounded probe workers. Allow bounded
// discovery to borrow unused maintenance slots without growing the total budget.
func fairProbeJobs(jobs []qualificationJob, explorationLimit int) []qualificationJob {
	return boundedProbeJobs(jobs, explorationLimit, 2*explorationLimit)
}
func boundedProbeJobs(jobs []qualificationJob, explorationLimit, discoveryCeiling int) []qualificationJob {
	maintenance := make([]qualificationJob, 0)
	var firstFull, discovery []qualificationJob
	for _, job := range jobs {
		if job.priority == tournament.PriorityAssigned || job.priority == tournament.PriorityWorkingPool || job.priority == tournament.PriorityOneSuccess {
			if len(maintenance) < 3*explorationLimit {
				maintenance = append(maintenance, job)
			}
		} else if job.firstFull {
			if len(firstFull) < 2*explorationLimit {
				firstFull = append(firstFull, job)
			}
		} else if len(discovery) < 2*explorationLimit {
			discovery = append(discovery, job)
		}
	}
	discoveryLimit := explorationLimit + min(explorationLimit, 3*explorationLimit-len(maintenance))
	discoveryCount := min(len(discovery)+len(firstFull), discoveryLimit, discoveryCeiling)
	result := make([]qualificationJob, 0, len(maintenance)+discoveryCount)
	// Previously tested discovery candidates share their slots with candidates
	// that just passed preflight. Either group can use the other's unused slots.
	for slot := 0; len(maintenance) > 0 || slot < discoveryCount; slot++ {
		n := min(3, len(maintenance))
		result = append(result, maintenance[:n]...)
		maintenance = maintenance[n:]
		if slot >= discoveryCount {
			continue
		}
		if len(firstFull) > 0 && (slot%2 == 0 || len(discovery) == 0) {
			result = append(result, firstFull[0])
			firstFull = firstFull[1:]
		} else {
			result = append(result, discovery[0])
			discovery = discovery[1:]
		}
	}
	return result
}

func qualificationDiscoveryBatch(jobs []qualificationJob, stage tournament.ProbeStage, limit int) []qualificationJob {
	selected := fairProbeJobs(jobs, limit)
	maintenance, discovery, firstFull := 0, 0, 0
	for _, job := range selected {
		switch job.priority {
		case tournament.PriorityAssigned, tournament.PriorityWorkingPool, tournament.PriorityOneSuccess:
			maintenance++
		default:
			discovery++
			if job.firstFull {
				firstFull++
			}
		}
	}
	log.Printf("qualification discovery stage=%s eligible=%d maintenance=%d discovery=%d first_full=%d deferred=%d",
		stage, len(jobs), maintenance, discovery, firstFull, len(jobs)-len(selected))
	return selected
}

func logQualificationCoverage(candidates []store.Candidate, states []store.CandidateProbeState) {
	byFingerprint := make(map[string]store.CandidateProbeState, len(states))
	for _, state := range states {
		byFingerprint[state.Fingerprint] = state
	}
	fast, full, qualified := 0, 0, 0
	for _, candidate := range candidates {
		state := byFingerprint[candidate.Fingerprint]
		if !state.LastFastProbeAt.IsZero() {
			fast++
		}
		if !state.LastFullProbeAt.IsZero() {
			full++
		}
		if state.Status == store.CandidateQualified && !state.Stale {
			qualified++
		}
	}
	log.Printf("qualification coverage candidates=%d fast_attempted=%d full_attempted=%d qualified=%d", len(candidates), fast, full, qualified)
}

var errBackgroundQualificationDeferred = errors.New("background qualification deferred")

func discoveryCandidate(
	candidate store.Candidate,
	state store.CandidateProbeState,
) tournament.Candidate {
	return tournament.Candidate{
		Fingerprint: candidate.Fingerprint, Status: tournament.Status(state.Status),
		FullSuccessStreak: state.FullSuccessStreak,
		ConservativeScore: state.ConservativeScore,
		InWorkingPool:     state.InWorkingPool, Draining: state.Draining,
		Stale: state.Stale, BannedUntil: state.BannedUntil,
		WindowStartedAt: state.WindowStartedAt,
		LastFastProbeAt: state.LastFastProbeAt, LastFullProbeAt: state.LastFullProbeAt,
	}
}

func (service QualificationService) runProbeJobs(
	ctx context.Context,
	now time.Time,
	pending []qualificationJob,
	stage tournament.ProbeStage,
	workerCount int,
) error {
	if len(pending) == 0 {
		return ctx.Err()
	}
	if service.MobileReserves > 0 {
		_, err := service.runProbePass(ctx, now, pending, stage, workerCount, false)
		return err
	}
	count, begin := len(pending), time.Now()
	defer func() {
		log.Printf("qualification batch stage=%s selected=%d workers=%d elapsed_ms=%d", stage, count, workerCount, time.Since(begin).Milliseconds())
	}()
	pending, err := service.runProbePass(ctx, now, pending, stage, workerCount, false)
	if err != nil || len(pending) == 0 {
		return err
	}
	runtime, ok := service.Agent.(interface {
		WaitForBackgroundProbes(context.Context) bool
	})
	if !ok {
		return nil
	}
	wait, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	started := time.Now()
	if !runtime.WaitForBackgroundProbes(wait) {
		log.Printf("qualification runtime stage=%s outcome=deferred pending=%d wait_ms=%d", stage, len(pending), time.Since(started).Milliseconds())
		if err := ctx.Err(); err != nil {
			return err
		}
		return errBackgroundQualificationDeferred
	}
	log.Printf("qualification runtime stage=%s outcome=resumed pending=%d wait_ms=%d", stage, len(pending), time.Since(started).Milliseconds())
	pending, err = service.runProbePass(ctx, now, pending, stage, workerCount, true)
	if err == nil && len(pending) != 0 {
		log.Printf("qualification runtime stage=%s outcome=deferred pending=%d after_resume=true", stage, len(pending))
		return errBackgroundQualificationDeferred
	}
	return err
}

func (service QualificationService) runProbePass(
	ctx context.Context,
	now time.Time,
	pending []qualificationJob,
	stage tournament.ProbeStage,
	workerCount int,
	resuming bool,
) ([]qualificationJob, error) {
	return service.runProbePassObserved(ctx, now, pending, stage, workerCount, resuming, nil)
}
func (service QualificationService) runProbePassObserved(ctx context.Context, now time.Time, pending []qualificationJob, stage tournament.ProbeStage, workerCount int, resuming bool, observe func(qualificationResult, store.CandidateProbeState, time.Time) error) ([]qualificationJob, error) {
	started := time.Now()
	if len(pending) == 0 {
		return nil, ctx.Err()
	}
	probeCtx, cancelProbes := context.WithCancel(ctx)
	defer cancelProbes()
	dispatchCtx, stopDispatch := context.WithCancel(probeCtx)
	defer stopDispatch()
	observationStage := store.ObservationFull
	if stage == tournament.ProbeFast {
		observationStage = store.ObservationFast
	}
	pending, err := service.reserveProbeJobs(ctx, pending, observationStage, resuming)
	if err != nil {
		return nil, err
	}
	if len(pending) == 0 {
		return nil, ctx.Err()
	}
	jobs := make(chan qualificationJob)
	results := make(chan qualificationResult, min(len(pending), workerCount))
	var workers sync.WaitGroup
	defer func() { cancelProbes(); workers.Wait() }()
	for index := 0; index < workerCount; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				if dispatchCtx.Err() != nil {
					continue
				}
				result := service.executeProbe(probeCtx, job, stage)
				if job.retryInfrastructure &&
					dispatchCtx.Err() == nil &&
					!agentapi.SharedProbeUnavailable(result.response) &&
					(result.err != nil || result.response.FailureClass == agentapi.FailureInfrastructure) {
					timer := time.NewTimer(time.Second)
					select {
					case <-timer.C:
						result = service.executeProbe(probeCtx, job, stage)
					case <-dispatchCtx.Done():
						timer.Stop()
					}
				}
				if agentapi.SharedProbeUnavailable(result.response) {
					stopDispatch()
				}
				select {
				case results <- result:
				case <-probeCtx.Done():
					return
				}
			}
		}()
	}
	go func() {
		for _, job := range pending {
			select {
			case jobs <- job:
			case <-dispatchCtx.Done():
				close(jobs)
				return
			}
		}
		close(jobs)
	}()
	go func() {
		workers.Wait()
		close(results)
	}()
	completed := make(map[string]bool, len(pending))
	for result := range results {
		if errors.Is(result.err, context.Canceled) {
			continue
		}
		if !agentapi.SharedProbeUnavailable(result.response) {
			completed[result.job.candidate.ID] = true
		}
		at := now
		if observe != nil {
			at = snapshotDecisionTime(now, started)
		}
		state, err := service.recordProbeResult(ctx, at, result, stage)
		if err != nil {
			if errors.Is(err, store.ErrCandidateNoLongerCurrent) {
				continue
			}
			return nil, err
		}
		if observe != nil {
			if err := observe(result, state, at); err != nil {
				return nil, err
			}
		}
		justQualified := state.FullSuccessStreak == 2
		if service.MobileReserves > 0 {
			justQualified = result.err == nil && result.response.Success && state.LastErrorCode == "" && state.FullSuccessStreak >= 2
		}
		if stage == tournament.ProbeFull &&
			result.job.candidate.Kind == sources.KindVLESS &&
			state.Status == store.CandidateQualified &&
			justQualified && !state.InWorkingPool {
			if err := service.promoteQualifiedVLESS(
				ctx, result.job.candidate, now,
			); err != nil {
				return nil, err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	remaining := make([]qualificationJob, 0, len(pending)-len(completed))
	for _, job := range pending {
		if !completed[job.candidate.ID] {
			remaining = append(remaining, job)
		}
	}
	return remaining, nil
}

func (service QualificationService) reserveProbeJobs(ctx context.Context, jobs []qualificationJob, stage store.ObservationStage, resuming bool) ([]qualificationJob, error) {
	ids := make([]string, len(jobs))
	for i, job := range jobs {
		ids[i] = job.candidate.ID
	}
	payloads, unreadable, err := service.Store.ProbePayloads(ctx, ids, service.DisallowRUEgress)
	if err != nil {
		return nil, err
	}
	selected := make([]qualificationJob, 0, len(jobs))
	requests := make([]store.ObservationRequest, 0, len(jobs))
	for _, job := range jobs {
		payload, ok := payloads[job.candidate.ID]
		if !ok {
			if resuming || unreadable[job.candidate.ID] {
				continue
			}
			return nil, store.ErrCandidateNoLongerCurrent
		}
		job.payload = payload
		selected = append(selected, job)
		requests = append(requests, store.ObservationRequest{Candidate: job.candidate, Stage: stage})
	}
	if len(requests) == 0 {
		return nil, ctx.Err()
	}
	reservations, err := service.Store.ReserveCandidateObservations(ctx, requests)
	if resuming && errors.Is(err, store.ErrCandidateNoLongerCurrent) {
		return nil, errBackgroundQualificationDeferred
	}
	if err != nil {
		return nil, err
	}
	for i := range selected {
		selected[i].reservation = reservations[i]
	}
	return selected, nil
}

func (service QualificationService) promoteQualifiedVLESS(
	ctx context.Context,
	candidate store.Candidate,
	now time.Time,
) error {
	if _, err := service.updateWorkingPool(ctx, nil, now); err != nil {
		return err
	}
	state, err := service.Store.CandidateProbeState(ctx, candidate.Fingerprint)
	if err != nil {
		return err
	}
	if state.CandidateID != candidate.ID || state.SourceID != candidate.SourceID {
		return store.ErrCandidateNoLongerCurrent
	}
	if state.Status == store.CandidateQualified &&
		state.InWorkingPool && !state.Draining {
		service.signalPromotion()
	}
	return nil
}

func (service QualificationService) executeProbe(
	ctx context.Context,
	job qualificationJob,
	stage tournament.ProbeStage,
) qualificationResult {
	if job.reservation.Sequence == 0 {
		observationStage := store.ObservationFull
		if stage == tournament.ProbeFast {
			observationStage = store.ObservationFast
		}
		reservation, err := service.Store.ReserveCandidateObservation(
			ctx, job.candidate, observationStage,
		)
		if err != nil {
			return qualificationResult{job: job, reserveErr: err}
		}
		job.reservation = reservation
	}
	request := agentapi.ProbeRequest{
		CandidateID: job.candidate.ID,
		Kind:        job.candidate.Kind,
		Payload:     job.payload,
	}
	var response agentapi.ProbeResponse
	var err error
	if stage == tournament.ProbeFast {
		response, err = service.Agent.ProbeFast(ctx, request)
	} else {
		response, err = service.Agent.ProbeFull(ctx, request)
	}
	return qualificationResult{
		job: job, reservation: job.reservation, response: response, err: err,
	}
}

func (service QualificationService) recordProbeResult(
	ctx context.Context,
	now time.Time,
	result qualificationResult,
	stage tournament.ProbeStage,
) (store.CandidateProbeState, error) {
	if result.reserveErr != nil {
		return store.CandidateProbeState{}, result.reserveErr
	}
	if result.reservation.Sequence == 0 {
		observationStage := store.ObservationFull
		if stage == tournament.ProbeFast {
			observationStage = store.ObservationFast
		}
		reservation, err := service.Store.ReserveCandidateObservation(
			ctx, result.job.candidate, observationStage,
		)
		if err != nil {
			return store.CandidateProbeState{}, err
		}
		result.reservation = reservation
	}
	transition := store.ProbeTransition{
		Fingerprint: result.job.candidate.Fingerprint,
		CandidateID: result.job.candidate.ID,
		SourceID:    result.job.candidate.SourceID,
		Full:        stage == tournament.ProbeFull,
		At:          now,
		ResetWindow: service.ResetWindow,
	}
	if result.err != nil || result.response.FailureClass == agentapi.FailureInfrastructure {
		transition.InfrastructureFailure = true
		transition.ErrorCode, transition.SafeErrorMessage = agentapi.ProbeFailureDetails(result.response, result.err)
		state, _, err := service.Store.CommitCandidateProbeObservation(
			ctx, result.job.candidate, result.reservation, transition, nil, nil,
		)
		return state, err
	}
	transition.Success = result.response.Success
	transition.ErrorCode = result.response.ErrorCode
	if transition.ErrorCode == "liveness_failed" {
		transition.SafeErrorMessage = safeLivenessFailureSummary(result.response.Observation)
	}
	if stage == tournament.ProbeFast {
		if service.DisallowRUEgress && sources.IsRussianEgress(result.job.candidate.Label, result.job.payload) {
			transition.Success = false
			transition.ErrorCode = "ru_egress_forbidden"
		}
		state, _, err := service.Store.CommitCandidateProbeObservation(
			ctx, result.job.candidate, result.reservation, transition, nil, nil,
		)
		return state, err
	}
	available := result.response.Success && result.response.Evaluation.TCPQualified
	score := result.response.Evaluation.Score
	tcpQualified := result.response.Evaluation.TCPQualified
	udpQualified := result.response.Evaluation.UDPQualified
	errorCode := result.response.ErrorCode
	if service.DisallowRUEgress && sources.IsRussianEgress(result.job.candidate.Label, result.job.payload) {
		available = false
		tcpQualified = false
		udpQualified = false
		score = 0
		errorCode = "ru_egress_forbidden"
	}
	candidateHealth := store.CandidateHealth{
		CandidateID:    result.job.candidate.ID,
		Score:          score,
		TCPQualified:   tcpQualified,
		UDPQualified:   udpQualified,
		Available:      available,
		LatencyMS:      float64(result.response.Metrics.Latency) / float64(time.Millisecond),
		ThroughputMbps: result.response.Metrics.ThroughputMbps,
		UpdatedAt:      now,
	}
	transition.Success = available
	transition.DeferUDPDemotion = service.QoEEnabled &&
		result.job.candidate.Kind == sources.KindVLESS && available && !udpQualified
	transition.Score = score
	transition.ErrorCode = errorCode
	if !available && result.response.Diagnostics != nil && result.job.candidate.Kind == sources.KindVLESS {
		_, transition.SafeErrorMessage = agentapi.ProbeFailureDetails(result.response, nil)
	}
	sample := store.ProbeSample{
		CandidateID:     result.job.candidate.ID,
		Success:         available,
		LatencyMS:       float64(result.response.Metrics.Latency) / float64(time.Millisecond),
		ThroughputMbps:  result.response.Metrics.ThroughputMbps,
		PacketDropRatio: result.response.Metrics.PacketDropRatio,
		CreatedAt:       now,
	}
	state, commit, err := service.Store.CommitCandidateProbeObservation(
		ctx, result.job.candidate, result.reservation, transition,
		&candidateHealth, &sample,
	)
	if err != nil {
		return state, err
	}
	if !commit.Accepted {
		return state, nil
	}
	if result.job.candidate.Kind == sources.KindVLESS &&
		result.job.candidate.FailureDomain != "" &&
		available {
		if err := service.Store.RecordFailureDomainSuccess(
			ctx, result.job.candidate.FailureDomain, now,
		); err != nil {
			return state, err
		}
	} else if result.job.candidate.Kind == sources.KindVLESS &&
		result.job.candidate.FailureDomain != "" &&
		result.response.FailureClass == agentapi.FailureCandidate &&
		result.response.ErrorCode == "full_probe_failed" {
		domainStates, err := service.Store.OpenFailureDomainStates(ctx, now)
		if err != nil {
			return state, err
		}
		for _, domainState := range domainStates {
			if domainState.Domain != result.job.candidate.FailureDomain ||
				domainState.CanaryCandidate != result.job.candidate.ID ||
				!domainState.OpenUntil.After(now) {
				continue
			}
			if _, err := service.Store.RecordFailureDomainFailure(
				ctx,
				result.job.candidate.FailureDomain,
				result.job.candidate.ID,
				now,
			); err != nil {
				return state, err
			}
			break
		}
	}
	return state, nil
}
