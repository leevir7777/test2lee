package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Only an explicit request for a single sandbox uses this plan. Location is
// optional, and may disagree even when independent hosts observe one IP.
type RegionCheck struct {
	State       string `json:"state"`
	CountryCode string `json:"country_code,omitempty"`
	Witnesses   int    `json:"witnesses"`
	Late        bool   `json:"late,omitempty"`
}

var regionSites = [...]string{
	"https://www.cloudflare.com/cdn-cgi/trace",
	"https://ipinfo.io/json",
	"https://ifconfig.co/json",
	"https://api.ipify.org",
	"https://ip.me/",
}

func regionExitTiming(ctx context.Context) sandboxExitTiming {
	t := manualVLESSSelectionTiming(ctx)
	// A short caller deadline must not compress the provider spacing into a burst.
	t.stagger = 1250 * time.Millisecond
	t.region = true
	return t
}

func regionReply(site int, b []byte) exitInfo {
	var ip, code string
	if len(b) > 8192 {
		return exitInfo{}
	}
	switch site {
	case 0:
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			name, val, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
			if !ok || name == "" || seen[name] {
				return exitInfo{}
			}
			seen[name] = true
			switch name {
			case "ip":
				ip = val
			case "loc":
				code = val
			}
		}
	case 1, 2:
		if !json.Valid(b) {
			return exitInfo{}
		}
		d := json.NewDecoder(bytes.NewReader(b))
		first, _ := d.Token()
		if first != json.Delim('{') {
			return exitInfo{}
		}
		seen := map[string]bool{}
		for d.More() {
			tok, err := d.Token()
			name, ok := tok.(string)
			if err != nil || !ok || seen[name] {
				return exitInfo{}
			}
			seen[name] = true
			switch {
			case name == "ip":
				if d.Decode(&ip) != nil {
					return exitInfo{}
				}
			case (site == 1 && name == "country") || (site == 2 && name == "country_iso"):
				if d.Decode(&code) != nil {
					return exitInfo{}
				}
			case name == "error" || name == "errors" || name == "bogon":
				return exitInfo{}
			default:
				var discard json.RawMessage
				if d.Decode(&discard) != nil {
					return exitInfo{}
				}
			}
		}
	case 3, 4:
		return exitInfo{IP: publicGuardIP(string(b))}
	default:
		return exitInfo{}
	}
	if !isTwoLetterCountry(code) {
		return exitInfo{}
	}
	flag, err := webFS.Open("web/flags/" + strings.ToLower(code) + ".svg")
	if err != nil {
		return exitInfo{}
	}
	flag.Close()
	ip = publicGuardIP(ip)
	if ip == "" {
		return exitInfo{}
	}
	return exitInfo{IP: ip, CountryCode: code}
}

type regionalObservation struct {
	info exitInfo
	diag ExitSourceDiagnostic
	err  error
}

// Only countries reported for the exact winning address count. A different
// IP of the same family is a routing conflict, not a location tie-breaker.
func summarizeRegion(obs []regionalObservation) (exitInfo, RegionCheck, error) {
	check := RegionCheck{State: "unverified"}
	type family struct {
		ip, code       string
		count, located int
		conflict       bool
	}
	var v4, v6 family
	for _, o := range obs {
		if o.err != nil || o.info.IP == "" {
			continue
		}
		addr, e := netip.ParseAddr(o.info.IP)
		if e != nil || publicGuardIP(o.info.IP) == "" {
			continue
		}
		f := &v4
		if addr.Unmap().Is6() {
			f = &v6
		}
		if f.ip != "" && f.ip != o.info.IP {
			check.State = "address_conflict"
			return exitInfo{}, check, errConflictingExit
		}
		f.ip = o.info.IP
		f.count++
		if code := o.info.CountryCode; isTwoLetterCountry(code) {
			f.located++
			if f.code != "" && f.code != code {
				f.conflict = true
			}
			f.code = code
		}
	}
	f := v4
	if v6.count >= 2 && (v4.count < 2 || v6.located > v4.located) {
		f = v6
	}
	if f.count < 2 {
		return exitInfo{}, check, errSingleExit
	}
	check.Witnesses = f.located
	check.State = "insufficient"
	switch {
	case f.conflict:
		check.State = "disputed"
	case f.located >= 2:
		check.State = "confirmed"
		check.CountryCode = f.code
	}
	return exitInfo{IP: f.ip, CountryCode: check.CountryCode}, check, nil
}

func regionalRejection(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var status exitHTTPError
	if errors.As(err, &status) {
		return status >= 300 && status < 500 && status != 429 && status != 408
	}
	switch classifyProxyTransportError(err, "") {
	case ErrClassAuth, ErrClassTLS, ErrClassProxyAbsent:
		return true
	}
	return false
}

// Original measurements and the two late IP-only supplements all share
// the verified loopback SOCKS transport. No provider is contacted twice.
func readRegionSet(parent context.Context, c *http.Client, t sandboxExitTiming, m *nodeMeasurements) (exitInfo, int, error) {
	if m == nil {
		m = new(nodeMeasurements)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var wg sync.WaitGroup
	var obs [len(regionSites)]regionalObservation
	done := make(chan int, len(regionSites))
	start := time.Now()
	var launched, complete int
	launch := func() {
		i := launched
		if launched > 0 {
			if complete < launched {
				m.parallel.Add(1)
			} else {
				m.retries.Add(1)
			}
		}
		launched++
		wg.Go(func() {
			begin := time.Now()
			var tr nodeMeasurements
			u := regionSites[i]
			raw, err := fetchMeasured(ctx, c, u, &tr)
			var answer exitInfo
			if err == nil {
				if !tr.verified.Load() {
					err = errors.New("x509: unverified diagnostic response")
				} else {
					answer = regionReply(i, raw)
					if answer.IP == "" {
						err = errors.New("出口服务未返回有效地址或地区")
					}
				}
			}
			d := tr.sourceDiagnostic(strings.Split(u, "/")[2], time.Since(begin), err)
			d.CountryCode = answer.CountryCode
			if tr.started.Load() {
				m.started.Store(true)
			}
			if tr.limited.Load() {
				m.limited.Store(true)
			}
			if errors.Is(err, context.Canceled) {
				m.cancelled.Add(1)
			} else if err != nil {
				m.failures.Add(1)
			}
			obs[i] = regionalObservation{answer, d, err}
			done <- i
		})
	}
	var completed [len(regionSites)]regionalObservation
	var hard error
	var stopEarly bool
	launch()
	tick := time.NewTimer(t.stagger)
	defer tick.Stop()
	late := time.NewTimer(21 * time.Second)
	defer late.Stop()
	var reached21 bool
	// Allow a small reserve for joining the requests, verifying the route
	// again and returning a partial location report at the caller's deadline.
	budget := time.NewTimer(max(time.Nanosecond, t.budget-500*time.Millisecond))
	defer budget.Stop()
	for !stopEarly {
		select {
		case <-ctx.Done():
			stopEarly = true
		case <-budget.C:
			stopEarly = true
		case <-late.C:
			reached21 = true
		case <-tick.C:
			if ctx.Err() != nil {
				stopEarly = true
				break
			}
			if launched < len(obs) {
				launch()
				delay := t.stagger
				if launched == 3 {
					delay = max(delay, t.switchRecoveryAfter-time.Since(start))
				}
				if launched < len(obs) {
					tick.Reset(delay)
				}
			}
		case i := <-done:
			complete++
			o := obs[i]
			completed[i] = o
			if regionalRejection(o.err) || errors.Is(o.err, context.Canceled) {
				hard = o.err
			}
		}
		_, progress, e := summarizeRegion(completed[:])
		if hard != nil || errors.Is(e, errConflictingExit) || complete == len(obs) {
			break
		}
		geoDone := completed[0].diag.Provider != "" && completed[1].diag.Provider != "" && completed[2].diag.Provider != ""
		// IP-only supplements cannot settle a country. A slow second
		// location reader can still resolve the evidence after 21 s.
		if e == nil && (geoDone || (reached21 && progress.Witnesses >= 2)) {
			break
		}
		// Once two sources agree on the IP, only pending country responses can help.
		if e == nil && launched >= 3 {
			tick.Stop()
		}
	}
	cancel()
	wg.Wait()
	info, check, err := summarizeRegion(obs[:launched])
	m.sources = make([]ExitSourceDiagnostic, launched)
	for i, o := range obs[:launched] {
		m.sources[i] = o.diag
		if regionalRejection(o.err) {
			hard = o.err
		}
		if o.info.IP != "" && o.info.IP == info.IP {
			m.sources[i].Matched = true
		}
	}
	if parent.Err() != nil {
		hard = parent.Err()
	}
	if hard != nil {
		err = hard
		check = RegionCheck{State: "unverified"}
	}
	check.Late = time.Since(start) > 21*time.Second
	m.region = &check
	if err != nil {
		if errors.Is(err, errSingleExit) && stopEarly {
			err = context.DeadlineExceeded
		}
		return exitInfo{}, launched, err
	}
	m.verified.Store(true)
	m.status.Store(http.StatusOK)
	return info, launched, nil
}

// A competing live read may own the display cache by the time our request
// finishes. Never displace it, nor attach a country to a replacement route.
func (s *Service) probeRegionalExit(ctx context.Context, sb *Sandbox) ExitIPInfo {
	ticket, ok := s.beginExitRead(ctx, sb)
	if !ok {
		return unconfirmedSandboxExit(sb, ctx.Err())
	}
	key := s.liveGeoKey(ctx, sb, *ticket)
	info := s.probeSandboxProxyWithTiming(ctx, sb, regionExitTiming)
	current, ok := s.liveRoute(ctx, sb)
	if ctx.Err() != nil || !ok || current != *ticket || key == (liveGeoKey{}) || key != s.liveGeoKey(ctx, sb, current) {
		info = unconfirmedSandboxExit(sb, ctx.Err())
	}
	s.finishExitRead(ctx, sb, ticket, info)
	return info
}
