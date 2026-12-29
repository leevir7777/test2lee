package sbx

import (
	"context"
	"strings"
	"time"
)

type guestExitReadResult struct {
	ip, class, firstError string
	attempts              int
	reads                 []GuestIPAttempt
}

// Scope the manual budget to the selected sandbox and route. A long caller
// deadline alone must never change a background probe's timeouts.
type regionalGuestKey struct{ sandboxID, egressID string }

const (
	regionalGuestSeconds = 40
	// First service, the two usual fallbacks and one second per WSL call.
	regionalGuestBudget = (regionalGuestSeconds + 7 + 11 + 3) * time.Second
)

func regionalGuestSecondsLeft(limit context.Context, index int) int {
	deadline, _ := limit.Deadline()
	// curl takes whole seconds. The context enforces the exact deadline.
	left := int((time.Until(deadline)+time.Second-1)/time.Second) - 1
	if index == 1 {
		// Reuse time saved by a quick failure but keep the last service's
		// normal window when possible, including its WSL startup.
		left = min(left, max(guestIPReads[1].seconds, left-guestIPReads[2].seconds-1))
	}
	return max(1, min(regionalGuestSeconds, left))
}

// The process can finish on a deadline before its timer callback runs.
func guestReadError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if end, ok := ctx.Deadline(); ok && !time.Now().Before(end) {
		return context.DeadlineExceeded
	}
	return nil
}

// Terminal and CLI run separate reads on the same authenticated route.
// The extra second bounds WSL startup per read even when curl never starts.
// ScriptContext owns the process and waits for cleanup before any fallback.
func (s *Service) readGuestExitAddress(ctx context.Context, sb *Sandbox, spec GuestProxySpec) guestExitReadResult {
	return s.readGuestExitForSurface(ctx, sb, spec, rc7SurfaceTerminal)
}

func (s *Service) readGuestExitForSurface(ctx context.Context, sb *Sandbox, spec GuestProxySpec, surface string) guestExitReadResult {
	result := guestExitReadResult{class: ErrClassUnavailable}
	if s == nil || s.runtime == nil || sb == nil || spec.Username == "" || spec.Password == "" ||
		!strings.HasPrefix(spec.HTTPURL, "http://") || strings.ContainsAny(spec.HTTPURL, "\r\n\"\\") {
		return result
	}
	budget, reads := guestReadPlan(ctx)
	regional := (surface == rc7SurfaceTerminal || surface == rc7SurfaceClaudeCLI) &&
		ctx.Value(regionalGuestKey{sb.ID, sb.CustomEgressID}) == true
	if regional {
		budget, reads = regionalGuestBudget, guestIPReads
	}
	// The CLI and terminal often run together. Use distinct first and
	// second services instead of sending both queries to the same host.
	// These are the same plain-text endpoints used by the browser check.
	if surface == rc7SurfaceClaudeCLI {
		reads[0].url = "https://ifconfig.me/ip"
		reads[1].url = "https://ifconfig.co/ip"
	}
	limit, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for index, endpoint := range reads {
		if err := guestReadError(limit); err != nil {
			result.class = guestCheckClass(err)
			return result
		}
		// An established proxy can need ~18 s for its next outbound dial.
		// After a measured TLS stall, spend the long window on the next
		// service instead of cutting it off at 7 s. Keep one short fallback
		// and the same total deadline. Reclaim unused time on a fast error.
		if regional {
			endpoint.seconds = regionalGuestSecondsLeft(limit, index)
		} else if budget > guestIPBudget && index > 0 && stalledGuestTLS(result.reads[0]) {
			deadline, _ := limit.Deadline()
			left := int(time.Until(deadline) / time.Second)
			if index == 1 && left >= reads[1].seconds+reads[2].seconds+2 {
				endpoint.seconds = reads[2].seconds
			} else if index == 2 {
				endpoint.seconds = min(endpoint.seconds, max(1, left-1))
			}
		}
		script := guestExitScript(spec, endpoint.url, endpoint.seconds)
		attempt, stop := context.WithTimeout(limit, time.Duration(endpoint.seconds+1)*time.Second)
		if err := guestReadError(attempt); err != nil {
			stop()
			result.class = guestCheckClass(err)
			return result
		}
		if result.attempts == 1 {
			result.firstError = result.class
		}
		result.attempts++
		start := time.Now()
		out, err := s.runtime.ScriptContext(attempt, sb, script)
		attemptErr := guestReadError(attempt)
		stop()
		result.reads = append(result.reads, GuestIPAttempt{
			Provider: strings.SplitN(strings.TrimPrefix(endpoint.url, "https://"), "/", 2)[0],
			Limit:    endpoint.seconds, DurationMS: time.Since(start).Milliseconds(),
		})
		row := &result.reads[len(result.reads)-1]
		if limitErr := guestReadError(limit); limitErr != nil {
			result.class = guestCheckClass(limitErr)
			row.ErrorClass = result.class
			return result
		}
		body, class, retry := guestIPReply(out, err, row)
		if class != "" && !retry {
			result.class, row.ErrorClass = class, class
			return result
		}
		if attemptErr != nil {
			class = guestCheckClass(attemptErr)
		}
		if class == "" {
			ip := publicGuardIP(body)
			if ip == "" {
				result.class = ErrClassResponseMismatch
				row.ErrorClass = result.class
				return result
			}
			result.ip, result.class = ip, ""
			return result
		}
		result.class, row.ErrorClass = class, class
	}
	return result
}

func stalledGuestTLS(first GuestIPAttempt) bool {
	tr := first.Transport
	// curl can report time_connect=0 on a TLS timeout even when the
	// authenticated CONNECT response was 200. This chooses a time limit
	// only. Successful IP responses still require full timing evidence.
	return first.ErrorClass == ErrClassTimeout && tr != nil &&
		tr.Phase == "tls_pending" && tr.Connect == 200 && tr.HTTP == 0 &&
		tr.RC == 28 && tr.TotalMS >= float64(first.Limit)*1000*0.95
}
