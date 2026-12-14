package agentapi

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/only-hydrat/hydrat/internal/qoe"
)

// ProbeDiagnostics contains only bounded operational metadata, never raw errors
// from Xray, requests, subscription payloads or response bodies.
type ProbeDiagnostics struct {
	Phase          string `json:"phase,omitempty"`
	QueueMS        int64  `json:"queue_ms,omitempty"`
	ElapsedMS      int64  `json:"elapsed_ms,omitempty"`
	RuntimeStatus  string `json:"runtime_status,omitempty"`
	RuntimeEpoch   uint64 `json:"runtime_epoch,omitempty"`
	LivenessMS     uint32 `json:"liveness_ms,omitempty"`
	GatesMS        uint32 `json:"gates_ms,omitempty"`
	MTProtoMS      uint32 `json:"mtproto_ms,omitempty"`
	UDPMS          uint32 `json:"udp_ms,omitempty"`
	SpeedHeadersMS uint32 `json:"speed_headers_ms,omitempty"`
	SpeedBodyMS    uint32 `json:"speed_body_ms,omitempty"`
}

func (d *ProbeDiagnostics) RecordStage(phase string, elapsed time.Duration) {
	ms := uint32(min(600_000, max(0, elapsed.Milliseconds())))
	switch phase {
	case "liveness":
		d.LivenessMS = ms
	case "gates":
		d.GatesMS = ms
	case "mtproto":
		d.MTProtoMS = ms
	case "udp":
		d.UDPMS = ms
	case "speed_headers":
		d.SpeedHeadersMS = ms
	case "speed_body":
		d.SpeedBodyMS = ms
	default:
		return
	}
	d.Phase = phase
}

type ProbeError struct {
	Code  string
	Phase string
	Cause error
}

func (err *ProbeError) Error() string { return safeInfrastructureCode(err.Code) }
func (err *ProbeError) Unwrap() error { return err.Cause }

func safeInfrastructureCode(code string) string {
	switch code {
	case "agent_unavailable", "agent_transport", "agent_deadline", "agent_canceled", "agent_response_invalid", "agent_http_error",
		"worker_timeout", "probe_runtime_unavailable", "probe_runtime_interrupted", "probe_setup_failed", "probe_cleanup_failed",
		"probe_infrastructure", "probe_timeout", "probe_canceled", "tor_profile_unavailable",
		"qoe_endpoint_unavailable", "qoe_endpoint_http", "qoe_endpoint_size", "qoe_endpoint_malformed",
		"qoe_dns_unavailable", "qoe_application_gates_unavailable", "qoe_measurement_canceled", "qoe_proxy_unavailable":
		return code
	default:
		return "probe_infrastructure"
	}
}

// IsProbeInfrastructureCode includes the historical fallback for old records.
func IsProbeInfrastructureCode(code string) bool {
	return code != "" && safeInfrastructureCode(code) == code
}

func safeProbePhase(phase string) string {
	switch phase {
	case "admission", "queue", "runtime", "configure", "measure", "cleanup", "transport", "response",
		"liveness", "gates", "mtproto", "udp", "speed_headers", "speed_body":
		return phase
	default:
		return "measure"
	}
}

func safeRuntimeStatus(status string) string {
	switch status {
	case "ready", "draining", "starting", "restarting", "closed", "not_started":
		return status
	default:
		return "unknown"
	}
}

func (diagnostics *ProbeDiagnostics) sanitize() {
	if diagnostics == nil {
		return
	}
	diagnostics.Phase = safeProbePhase(diagnostics.Phase)
	diagnostics.RuntimeStatus = safeRuntimeStatus(diagnostics.RuntimeStatus)
	diagnostics.QueueMS = min(600_000, max(0, diagnostics.QueueMS))
	diagnostics.ElapsedMS = min(600_000, max(0, diagnostics.ElapsedMS))
}

// ProbeFailureDetails projects failures for persistent state and logs. Unknown
// error text is deliberately discarded at this boundary.
func ProbeFailureDetails(response ProbeResponse, err error) (string, string) {
	code := safeInfrastructureCode(response.ErrorCode)
	phase := "measure"
	if err != nil {
		code = "agent_transport"
		phase = "transport"
		var probeErr *ProbeError
		switch {
		case errors.As(err, &probeErr):
			code, phase = safeInfrastructureCode(probeErr.Code), safeProbePhase(probeErr.Phase)
		case errors.Is(err, context.Canceled):
			code = "agent_canceled"
		case errors.Is(err, context.DeadlineExceeded):
			code = "agent_deadline"
		}
	}
	d := ProbeDiagnostics{Phase: phase}
	if response.Diagnostics != nil {
		d = *response.Diagnostics
	}
	d.sanitize()
	details := fmt.Sprintf("phase=%s queue_ms=%d elapsed_ms=%d runtime=%s epoch=%d",
		d.Phase, d.QueueMS, d.ElapsedMS, d.RuntimeStatus, d.RuntimeEpoch)
	if d.LivenessMS|d.GatesMS|d.MTProtoMS|d.UDPMS|d.SpeedHeadersMS|d.SpeedBodyMS != 0 {
		details += fmt.Sprintf(" liveness_ms=%d gates_ms=%d mtproto_ms=%d udp_ms=%d speed_headers_ms=%d speed_body_ms=%d",
			d.LivenessMS, d.GatesMS, d.MTProtoMS, d.UDPMS, d.SpeedHeadersMS, d.SpeedBodyMS)
	}
	if response.QoE != nil {
		details += qoe.HTTPFailureSummary(response.QoE.ApplicationChecks)
	}
	return code, details
}

func (response *ProbeResponse) sanitizeHTTPDiagnostics() {
	if response.QoE != nil {
		observation := *response.QoE
		observation.ApplicationChecks = qoe.SafeHTTPChecks(observation.ApplicationChecks)
		if observation.ComparisonPolicy != "" {
			decoded, err := hex.DecodeString(observation.ComparisonPolicy)
			if err != nil || len(decoded) != 32 {
				observation.ComparisonPolicy = ""
			}
		}
		if observation.UnconfirmedHTTP && observation.ComparisonPolicy == "" {
			observation.UnconfirmedHTTP = false
			observation.Infrastructure = true
			observation.Success = false
			observation.ErrorCode = "probe_infrastructure"
		}
		response.QoE = &observation
	}
}

func SharedProbeUnavailable(response ProbeResponse) bool {
	return response.FailureClass == FailureInfrastructure && response.ErrorCode == "probe_runtime_unavailable"
}

func (client *Client) pauseBackgroundProbes() {
	client.backgroundMu.Lock()
	defer client.backgroundMu.Unlock()
	if !client.backgroundPaused {
		client.backgroundPaused = true
		client.backgroundDelay = 5 * time.Second
		client.backgroundRetryAt = client.probeTime().Add(client.backgroundDelay)
	}
}

func (client *Client) probeTime() time.Time {
	if client.probeNow != nil {
		return client.probeNow()
	}
	return time.Now()
}

// Keep the normal backoff for ordinary traffic. A queued batch has only
// 25 seconds to resume, so check at least every five seconds while waiting.
func (client *Client) WaitForBackgroundProbes(ctx context.Context) bool {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if client.checkBackgroundProbes(ctx, 5*time.Second) {
			return true
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return false
		}
	}
	return false
}

// BackgroundProbesReady shares the recovery poll with qualification without
// blocking the QoE sweep or issuing a health RPC during normal operation.
func (client *Client) BackgroundProbesReady(ctx context.Context) bool {
	return client.checkBackgroundProbes(ctx, 5*time.Second)
}

func (client *Client) backgroundProbesReady(ctx context.Context) bool {
	return client.checkBackgroundProbes(ctx, 0)
}

func (client *Client) checkBackgroundProbes(ctx context.Context, maxWait time.Duration) bool {
	client.backgroundMu.Lock()
	defer client.backgroundMu.Unlock()
	if !client.backgroundPaused {
		return true
	}
	retryAt := client.backgroundRetryAt
	if maxWait > 0 && maxWait < client.backgroundDelay {
		retryAt = retryAt.Add(maxWait - client.backgroundDelay)
	}
	if client.probeTime().Before(retryAt) {
		return false
	}
	healthCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	snapshot, err := client.ProbeRuntimeHealth(healthCtx)
	if err == nil && (snapshot.Status == "ready" || snapshot.Status == "") {
		client.backgroundPaused = false
		client.backgroundDelay = 0
		return true
	}
	client.backgroundDelay = min(30*time.Second, 2*client.backgroundDelay)
	client.backgroundRetryAt = client.probeTime().Add(client.backgroundDelay)
	return false
}
