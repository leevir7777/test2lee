package sbx

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"
)

// Only public provider labels, fixed classifications, timings and numeric
// status codes can leave the probe. No node address, link, payload or log.
type NodeDiagnostics struct {
	Region          *RegionCheck           `json:"region,omitempty"`
	Sources         []ExitSourceDiagnostic `json:"sources,omitempty"`
	NodeTCP         bool                   `json:"node_tcp_observed,omitempty"`
	TLSStarted      bool                   `json:"tls_started,omitempty"`
	TLSVerified     bool                   `json:"tls_verified,omitempty"`
	HTTPStatus      int                    `json:"http_status,omitempty"`
	ProviderLimited bool                   `json:"provider_limited,omitempty"`
	// A second provider may be queried while the first is still pending.
	// RetryReads counts only new requests launched after all prior ones failed.
	ParallelReads  int `json:"parallel_reads,omitempty"`
	RetryReads     int `json:"retry_reads,omitempty"`
	FailedReads    int `json:"failed_reads,omitempty"`
	CancelledReads int `json:"cancelled_reads,omitempty"`
	// Events from this temporary core only. A forwarding event is not a
	// verified upstream response and does not decide whether a check passes.
	FirstNodeTCPMS int64 `json:"first_node_tcp_ms,omitempty"`
	FirstRedialMS  int64 `json:"first_redial_ms,omitempty"`
	CoreDials      int   `json:"core_dials,omitempty"`
	CoreRedials    int   `json:"core_redials,omitempty"`
	CoreForwards   int   `json:"core_forwards,omitempty"`
	FirstForwardMS int64 `json:"first_forward_ms,omitempty"`
}

// Provider is a fixed label taken from the application's echo list. Phase
// indicates how far this particular request got, not the upstream cause.
type ExitSourceDiagnostic struct {
	CountryCode string `json:"country_code,omitempty"`
	Matched     bool   `json:"matched,omitempty"`
	Provider    string `json:"provider"`
	Phase       string `json:"phase"`
	Result      string `json:"result"`
	ElapsedMS   int64  `json:"elapsed_ms"`
	HTTPStatus  int    `json:"http_status,omitempty"`
}

func (m *nodeMeasurements) sourceDiagnostic(provider string, elapsed time.Duration, err error) ExitSourceDiagnostic {
	d := ExitSourceDiagnostic{Provider: provider, Phase: "connect", ElapsedMS: elapsed.Milliseconds(), HTTPStatus: int(m.status.Load())}
	switch {
	case d.HTTPStatus != 0:
		d.Phase = "response"
	case m.verified.Load():
		d.Phase = "headers"
	case m.started.Load():
		d.Phase = "tls"
	}
	switch {
	case err == nil:
		d.Result = "ok"
	case errors.Is(err, context.Canceled):
		d.Result = ErrClassCancelled
	case errors.Is(err, context.DeadlineExceeded):
		d.Result = ErrClassTimeout
	case d.HTTPStatus == http.StatusOK:
		d.Result = "invalid_response"
	case d.HTTPStatus != 0:
		d.Result = "http_error"
	default:
		d.Result = classifyProxyTransportError(err, "")
	}
	return d
}

// httptrace callbacks may outlive request cancellation. Keep measurements
// separate from the immutable snapshot shared by callers and the UI cache.
type nodeMeasurements struct {
	region                                 *RegionCheck
	sources                                []ExitSourceDiagnostic // published only after all requests have joined
	started, verified, limited             atomic.Bool
	status                                 atomic.Int32
	parallel, retries, failures, cancelled atomic.Int32
}

func (m *nodeMeasurements) observeHTTP(status int) {
	if status == http.StatusTooManyRequests {
		m.limited.Store(true)
	}
	m.status.Store(int32(status))
}

func (m *nodeMeasurements) attach(ctx context.Context) context.Context {
	if m == nil {
		return ctx
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeStart: func() { m.started.Store(true) },
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			if err == nil && cs.HandshakeComplete && len(cs.VerifiedChains) > 0 {
				m.verified.Store(true)
			}
		},
	})
}

func (m *nodeMeasurements) snapshot(observed bool, err error) *NodeDiagnostics {
	var status exitHTTPError
	code := int(m.status.Load())
	if err == nil {
		code = http.StatusOK
	} else if errors.As(err, &status) {
		code = int(status)
	}
	return &NodeDiagnostics{
		Sources: m.sources, Region: m.region,
		NodeTCP: observed, TLSStarted: m.started.Load(), TLSVerified: m.verified.Load(),
		HTTPStatus: code, ProviderLimited: m.limited.Load(), ParallelReads: int(m.parallel.Load()),
		RetryReads: int(m.retries.Load()), FailedReads: int(m.failures.Load()), CancelledReads: int(m.cancelled.Load()),
	}
}

// All manual checks share the same providers and budget. An observation of
// TCP alone never promotes the node to healthy.
func inspectNodeExit(ctx context.Context, client *http.Client, result *EgressResult, sample func() bool) (exitInfo, error) {
	return diagnosticExitTiming(ctx).inspectNodeExit(ctx, client, result, sample)
}

func (timing sandboxExitTiming) inspectNodeExit(ctx context.Context, client *http.Client, result *EgressResult, sample func() bool) (exitInfo, error) {
	var m nodeMeasurements
	stop := func() bool { return false }
	if sample != nil {
		done := make(chan bool, 1)
		finish := make(chan struct{})
		go func() {
			ticker := time.NewTicker(450 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-finish:
					done <- false
					return
				case <-ctx.Done():
					done <- false
					return
				case <-ticker.C:
					if sample() {
						done <- true
						return
					}
				}
			}
		}()
		stop = func() bool { close(finish); return <-done }
	}
	info, n, err := timing.measure(ctx, client, &m)
	result.Attempts = n
	observed := stop()
	if ctx.Err() != nil {
		info, err = exitInfo{}, ctx.Err()
	}
	result.Diagnostics = m.snapshot(observed, err)
	return info, err
}
