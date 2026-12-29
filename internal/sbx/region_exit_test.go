package sbx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestRegion46Format(t *testing.T) {
	for _, tc := range []struct {
		site           int
		reply, country string
	}{
		{0, "fl=12\nip=8.8.8.8\nloc=JP\n", "JP"},
		{0, "ip=8.8.8.8\nloc=JP\nloc=JP", ""},
		{0, "ip=127.0.0.1\nloc=US", ""},
		{0, "ip=8.8.8.8\nloc=ZZ", ""},
		{0, "ip=8.8.8.8\nloc=JP\nx=" + strings.Repeat("0", 8192), ""},
		{1, `{"ip":"8.8.8.8","country":"US","other":{}}`, "US"},
		{1, `{"ip":"8.8.8.8","country":"US","country":"US"}`, ""},
		{1, `{"ip":"8.8.8.8","country":"US","error":{}}`, ""},
		{1, `{"ip":"8.8.8.8","country":"US"}{}`, ""},
		{1, `{"ip":"10.0.0.1","country":"US"}`, ""},
		{1, `{"ip":"8.8.8.8","country":"../"}`, ""},
		{2, `{"ip":"8.8.8.8","country":"GB"}`, ""},
		{2, `{"ip":"8.8.8.8","country":"Japan","country_iso":"JP"}`, "JP"},
	} {
		got := regionReply(tc.site, []byte(tc.reply))
		if got.CountryCode != tc.country || (tc.country == "") != (got.IP == "") {
			t.Fatalf("site=%d country=%s got=%v", tc.site, tc.country, got)
		}
	}
	a := regionalObservation{info: exitInfo{IP: "8.8.8.8", CountryCode: "JP"}}
	b := regionalObservation{info: exitInfo{IP: "2606:4700:4700::1111", CountryCode: "US"}}
	if _, _, err := summarizeRegion([]regionalObservation{a, b}); !errors.Is(err, errSingleExit) {
		t.Fatal("mixed families counted twice")
	}
	if v, r, err := summarizeRegion([]regionalObservation{a, b, b}); err != nil || v.CountryCode != "US" || r.Witnesses != 2 {
		t.Fatal("unrelated country")
	}
}

func TestRegion46Plan(t *testing.T) {
	for _, tc := range []struct {
		name, state, code string
		reads             int
	}{
		{"both", "confirmed", "JP", 3}, {"limited", "confirmed", "JP", 3}, {"split", "disputed", "", 3},
		{"mixed-ip", "address_conflict", "", 3}, {"one-region", "insufficient", "", 4}, {"ip-only", "insufficient", "", 5},
		{"rejected", "unverified", "", 1}, {"redirect", "unverified", "", 1}, {"no-tls", "unverified", "", 1},
		{"deadline", "unverified", "", 1}, {"late", "confirmed", "JP", 5}, {"slow-geo", "disputed", "", 5}, {"cancel-third", "confirmed", "JP", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if tc.name == "deadline" {
					short, cancel := context.WithTimeout(ctx, time.Second)
					defer cancel()
					ctx = short
				}
				var active atomic.Int32
				client := &http.Client{Transport: exitRound12(func(req *http.Request) (*http.Response, error) {
					active.Add(1)
					defer active.Add(-1)
					i := -1
					for n, u := range regionSites {
						if req.URL.String() == u {
							i = n
						}
					}
					if i < 0 || req.Method != "GET" {
						t.Error("unexpected request")
						return nil, errors.New("invalid")
					}
					if tc.name == "deadline" || tc.name == "cancel-third" && i == 2 {
						<-req.Context().Done()
						return nil, req.Context().Err()
					}
					if tc.name == "late" || tc.name == "slow-geo" && i < 2 {
						select {
						case <-time.After(30 * time.Second):
						case <-req.Context().Done():
							return nil, req.Context().Err()
						}
					}
					if tc.name == "slow-geo" && i == 3 {
						time.Sleep(2500 * time.Millisecond)
					}
					trace := httptrace.ContextClientTrace(req.Context())
					trace.TLSHandshakeStart()
					if tc.name != "no-tls" {
						trace.TLSHandshakeDone(tls.ConnectionState{HandshakeComplete: true, VerifiedChains: [][]*x509.Certificate{{}}}, nil)
					}
					ip := "8.8.8.8"
					if tc.name == "mixed-ip" && i == 2 {
						ip = "1.1.1.1"
					}
					country := "JP"
					if (tc.name == "split" || tc.name == "slow-geo") && i == 2 {
						country = "GB"
					}
					reply := []string{"ip=" + ip + "\nloc=JP\n", `{"ip":"` + ip + `","country":"JP","org":"never-publish"}`, `{"ip":"` + ip + `","country_iso":"` + country + `"}`, ip, ip}
					res, err := exitBody12(reply[i])
					switch {
					case tc.name == "rejected":
						res.StatusCode = 403
					case tc.name == "redirect":
						res.StatusCode = 302
						res.Header = http.Header{"Location": []string{"https://example.invalid/"}}
					case tc.name == "limited" && i == 1 || tc.name == "one-region" && (i == 1 || i == 2) || tc.name == "ip-only" && i < 3:
						res.StatusCode = 429
					}
					return res, err
				})}
				var m nodeMeasurements
				got, count, err := regionExitTiming(ctx).measure(ctx, client, &m)
				d := m.snapshot(false, err)
				if count != tc.reads || active.Load() != 0 || len(d.Sources) != tc.reads || d.Region == nil || d.Region.State != tc.state || got.CountryCode != tc.code {
					t.Fatalf("reads=%d active=%d region=%+v got=%+v err=%v", count, active.Load(), d.Region, got, err)
				}
				ok := tc.state != "unverified" && tc.state != "address_conflict"
				if (err == nil) != ok || (got.IP != "") != ok {
					t.Fatal("IP result")
				}
				if tc.name == "limited" && (!d.ProviderLimited || d.Sources[1].HTTPStatus != 429) {
					t.Fatal("limit hidden")
				}
				if (tc.name == "late" || tc.name == "slow-geo") && !d.Region.Late {
					t.Fatal("missed delay")
				}
				if tc.name == "cancel-third" && d.CancelledReads != 1 {
					t.Fatal("pending geo request not canceled")
				}
				data, _ := json.Marshal(d)
				if strings.Contains(string(data), "never-publish") || strings.Contains(string(data), "8.8.8.8") {
					t.Fatal("provider payload leaked")
				}
			})
		})
	}
	if diagnosticExitTiming(context.Background()).region || manualVLESSSelectionTiming(context.Background()).region {
		t.Fatal("silent geo lookup enabled")
	}
}
