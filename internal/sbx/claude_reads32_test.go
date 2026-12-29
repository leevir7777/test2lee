package sbx

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClaudeReads32(t *testing.T) {
	const tail = "405 200 0.002000 0.461001 0.600000 0.602000 RC=0 ERR=private-data LEE_READS="
	const first = "6 000 200 0.001000 0.000000 0.000000 6.001000 RC=28;"
	const middle = "5 000 200 0.001000 0.000000 0.000000 5.021000 RC=28;"
	for _, tc := range []struct {
		name, rows string
		n          int
		valid      bool
	}{
		{"single", first, 2, true}, {"split", first + middle + middle, 4, true},
		{"early", first + middle, 3, true}, {"standard", strings.Replace(first, "200", "000", 1) + "10" + middle[1:], 3, true},
		{"truncated", first, 4, false}, {"spoof", first + " EXTRA=secret", 2, false}, {"denial", strings.Replace(first, "200", "407", 1), 2, false},
		{"budget", first + "10" + middle[1:], 3, false}, {"malformed", strings.Repeat(first, 10), 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := parseClaudePreflight(probe23Controls + tail + tc.rows + " LEE_ATTEMPTS=" + string(rune('0'+tc.n)))
			if p.State != "proxy_ok" || p.Transport == nil || p.Transport.HTTP != 405 || p.Transport.RC != 0 || p.Attempts != tc.n {
				t.Fatal("diagnostics changed final response")
			}
			if tc.valid && (len(p.Transport.Previous) != tc.n-1 || p.Transport.Previous[0].TotalMS != 6001) || !tc.valid && len(p.Transport.Previous) != 0 {
				t.Fatal("unexpected history")
			}
			raw, _ := json.Marshal(p)
			if strings.Contains(string(raw), "private-data") || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "LEE_READS=") {
				t.Fatal("raw text escaped")
			}
		})
	}
}
