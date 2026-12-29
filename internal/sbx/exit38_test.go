package sbx

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestExit38RejectSynthetic(t *testing.T) {
	for _, addr := range []string{
		"198.18.0.1", "198.19.255.254", "::ffff:198.18.1.20",
		"100.64.0.1", "100.127.255.255", "0.1.2.3", "240.1.2.3",
		"::8:1", "100::99", "2001:2::5", "fc00::1", "fe80::7%5",
	} {
		t.Run(addr, func(t *testing.T) {
			if publicGuardIP(addr) != "" || parseEgressIP(addr) != "" || verifiedBrowserIP(addr) != nil {
				t.Error("guard or browser accepted an unusable exit")
			}
			var r EgressResult
			applyExitInfo(&r, exitInfo{IP: addr, CountryCode: "JP"})
			if r.OK || r.IP != "" || r.CountryCode != "" {
				t.Error("node accepted unusable address")
			}
			d := &checkDocument{IP: addr, Status: 200, Plain: true, Locale: "en-US", Zone: "UTC"}
			result := browserCheckSummary(ExitIPInfo{OK: true, Source: "sandbox-strict", IP: addr}, []*checkDocument{d, d}, "en-US", "UTC")
			if result.OK || result.BaselineOK {
				t.Error("two copies of one unusable IP passed")
			}
			client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "ipinfo.io" {
					return exitBody12(`{"ip":"` + addr + `"}`)
				}
				return exitBody12(addr)
			})}
			info, _, err := strictExitRead(context.Background(), client, time.Millisecond)
			if err == nil || info.IP != "" {
				t.Error("invalid response marked healthy")
			}
		})
	}
	for _, valid := range []string{"198.17.255.1", "198.20.0.1", "100.63.255.255", "100.128.0.1", "::ffff:1.1.1.1", "2606:4700:4700::1111"} {
		if publicGuardIP(valid) == "" || verifiedBrowserIP(valid) == nil {
			t.Errorf("overfiltered %s", valid)
		}
	}
}
