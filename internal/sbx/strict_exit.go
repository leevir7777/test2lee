package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// strictExitRead checks only idempotent public IP endpoints. A hung TLS
// handshake must not consume the entire switch budget before the last
// provider gets a chance. Every request uses the same sandbox client.
// Never retry application traffic, a TLS rejection, or an auth denial.
func strictExitRead(parent context.Context, client *http.Client, delay time.Duration) (exitInfo, int, error) {
	return strictExitMeasured(parent, client, delay, nil)
}
func strictExitMeasured(parent context.Context, client *http.Client, delay time.Duration, m *nodeMeasurements) (exitInfo, int, error) {
	return readExitSet(parent, client, sandboxExitTiming{stagger: delay}, m)
}

var errConflictingExit = errors.New("同一线路的多个独立检测返回不同的出口地址")
var errSingleExit = errors.New("独立检测未能复核同一出口地址")

func readExitSet(parent context.Context, client *http.Client, timing sandboxExitTiming, m *nodeMeasurements) (exitInfo, int, error) {
	if client == nil {
		return exitInfo{}, 0, errors.New("缺少沙箱代理")
	}
	confirm := timing.confirm
	endpoints := []string{"https://ipinfo.io/json", "https://api.ipify.org", "https://ip.me/"}
	regular := len(endpoints)
	var sources []ExitSourceDiagnostic
	recovery := confirm && timing.switchRecoveryAfter > 0
	lateBrowser := timing.manualBrowser && !confirm && timing.browserRecoveryAfter > 0
	if recovery {
		endpoints = append(endpoints, "https://ifconfig.me/ip", "https://icanhazip.com/")
	} else if timing.manualBrowser && !confirm {
		endpoints = append(endpoints, "https://ifconfig.me/ip")
		if lateBrowser {
			endpoints = append(endpoints, "https://icanhazip.com/")
		}
	}
	if m != nil && (recovery || timing.manualBrowser && !confirm) {
		sources = make([]ExitSourceDiagnostic, len(endpoints))
	}
	startedAt := time.Now()
	type result struct {
		info    exitInfo
		err     error
		primary bool
		trace   *nodeMeasurements
	}
	// Traces can finish out of order. Publish TLS and HTTP from the same
	// request as the chosen result, never from a slower sibling. A deadline
	// without a selected result can only report that a handshake began.
	traces := make([]*nodeMeasurements, len(endpoints))
	var selected *nodeMeasurements
	done := make(chan result, len(endpoints))
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	attempts, pending := 0, 0
	defer func() {
		cancel()
		workers.Wait()
		if m != nil {
			if sources != nil {
				m.sources = sources[:attempts:attempts]
			}
			for _, tr := range traces {
				if tr == nil {
					continue
				}
				if tr.limited.Load() {
					m.limited.Store(true)
				}
				if selected == nil && tr.started.Load() {
					m.started.Store(true)
				}
			}
			if selected != nil {
				m.started.Store(selected.started.Load())
				m.verified.Store(selected.verified.Load())
				m.status.Store(selected.status.Load())
			}
		}
		if client.Transport != nil && client.Transport != http.DefaultTransport {
			client.CloseIdleConnections()
		}
	}()
	if err := ctx.Err(); err != nil {
		return exitInfo{}, 0, err
	}
	var timer *time.Timer
	var next <-chan time.Time
	launch := func() {
		if timer != nil {
			timer.Stop()
			next = nil
		}
		index := attempts
		if index > 0 && m != nil {
			if pending > 0 {
				m.parallel.Add(1)
			} else {
				m.retries.Add(1)
			}
		}
		attempts++
		pending++
		if m != nil {
			traces[index] = new(nodeMeasurements)
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			started := time.Now()
			body, err := fetchMeasured(ctx, client, endpoints[index], traces[index])
			var info exitInfo
			if err == nil {
				if index == 0 {
					if ip := parseEgressIP(string(body)); ip != "" && strings.HasPrefix(strings.TrimSpace(string(body)), "{") {
						_, info = parseIpinfoJSON(body)
						info.IP = ip
					}
				} else {
					info.IP = publicGuardIP(string(body))
				}
				if info.IP == "" {
					err = errors.New("出口服务未返回有效地址")
				}
			}
			if sources != nil {
				provider, _, _ := strings.Cut(strings.TrimPrefix(endpoints[index], "https://"), "/")
				sources[index] = traces[index].sourceDiagnostic(provider, time.Since(started), err)
			}
			if m != nil && err != nil {
				if errors.Is(err, context.Canceled) {
					m.cancelled.Add(1)
				} else {
					m.failures.Add(1)
				}
			}
			done <- result{info, err, index == 0, traces[index]}
		}()
		if attempts < len(endpoints) {
			delay := timing.stagger
			if recovery && attempts == regular {
				delay = max(delay, timing.switchRecoveryAfter-time.Since(startedAt))
			}
			if lateBrowser && attempts == len(endpoints)-1 {
				delay = max(delay, timing.browserRecoveryAfter-time.Since(startedAt))
			}
			timer = time.NewTimer(delay)
			next = timer.C
		}
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	launch()
	var first error
	var firstTrace *nodeMeasurements
	var geoRetry bool
	var timedOut bool
	// IPv4 and IPv6 on a dual-stack node can legitimately differ. Only a
	// second host returning the same address in the same family confirms it.
	var observed [2]*result
	// An upstream can return a timeout immediately. Do not turn that
	// into a burst of fallback requests before the recovery window.
	canAdvance := func() bool {
		if attempts >= len(endpoints) || pending != 0 {
			return false
		}
		if attempts < regular {
			return true
		}
		if recovery || (lateBrowser && attempts == len(endpoints)-1) {
			return false
		} // the stagger timer owns the extra providers
		return timedOut
	}
	for pending > 0 || ((recovery || lateBrowser) && timedOut && next != nil) {
		select {
		case <-ctx.Done():
			return exitInfo{}, attempts, ctx.Err()
		case <-next:
			if ctx.Err() == nil {
				launch()
			}
		case r := <-done:
			pending--
			if err := ctx.Err(); err != nil {
				return exitInfo{}, attempts, err
			}
			if r.err == nil {
				if confirm {
					family := 0
					if a, e := netip.ParseAddr(r.info.IP); e == nil && a.Is6() {
						family = 1
					}
					previous := observed[family]
					if previous == nil {
						copyOfResult := r
						observed[family] = &copyOfResult
						if canAdvance() {
							launch()
						}
						continue
					}
					if previous.info.IP != r.info.IP {
						selected = r.trace
						return exitInfo{}, attempts, errConflictingExit
					}
					if previous.primary {
						r.info = previous.info
					}
				}
				cancel()
				if !confirm && !r.primary && geoRetry {
					r.info = withVerifiedExitGeo(parent, client, r.info)
				}
				if err := parent.Err(); err != nil {
					return exitInfo{}, attempts, err
				}
				selected = r.trace
				return r.info, attempts, nil
			}
			if first == nil {
				first = r.err
				firstTrace = r.trace
			}
			var status exitHTTPError
			if errors.As(r.err, &status) {
				// A quota applies to this public IP service. Do not ask it
				// for metadata again. Never retry a proxy or origin denial.
				if status >= 300 && status < 500 && status != http.StatusTooManyRequests && status != http.StatusRequestTimeout {
					selected = r.trace
					return exitInfo{}, attempts, r.err
				}
				if r.primary && status >= 500 && status < 600 {
					geoRetry = true
				}
			}
			switch classifyProxyTransportError(r.err, "") {
			case ErrClassAuth, ErrClassTLS, ErrClassCancelled, ErrClassProxyAbsent:
				selected = r.trace
				return exitInfo{}, attempts, r.err
			case ErrClassTimeout:
				timedOut = true
			}
			// Additional providers are only for latency. A stagger timer
			// fires while a read is pending, or a prior request timed out.
			if canAdvance() {
				launch()
			}
		}
	}
	selected = firstTrace
	if confirm && first == nil {
		first = errSingleExit
	}
	return exitInfo{}, attempts, first
}
