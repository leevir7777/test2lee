//go:build windows

package sbx

import (
	"strings"
	"testing"
)

func TestGuestReadPlan29WSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	// A local-only stand-in sends a real CONNECT success but never answers
	// TLS. The fourth request receives an explicit refusal. No certificate
	// exception or Internet access is used in this test.
	request := claudeCheckCommand("http://127.0.0.1:$port", "https://test.invalid/v1/messages", 13)
	request = strings.ReplaceAll(request, "'http://127.0.0.1:$port'", "\"http://127.0.0.1:$port\"")
	out, err := s.runtime.Script(sb, `set -eu
tmp=$(mktemp -d)
python3 - "$tmp" <<'PY' &
import sys,time,pathlib,http.server
root=pathlib.Path(sys.argv[1])
n=0
class Handler(http.server.BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def do_CONNECT(self):
  global n
  n+=1
  (root/'count').write_text(str(n))
  if n>3:
   self.send_response(403);self.end_headers();return
  self.send_response(200);self.end_headers()
  time.sleep(25)
sv=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
(root/'port').write_text(str(sv.server_port))
sv.serve_forever()
PY
pid=$!
trap 'kill "$pid" 2>/dev/null || true; rm -f "$tmp/port" "$tmp/count"; rmdir "$tmp"' EXIT
for i in $(seq 1 80); do if test -s "$tmp/port"; then break; fi; sleep .1; done
port=$(cat "$tmp/port")
rc=0
line=$( `+request+` 2>"$tmp/probe" ) || rc=$?
tail -c 400 "$tmp/probe"
echo
rm -f -- "$tmp/probe"
test "$rc" -ne 0
test "$(cat "$tmp/count")" = 4
case "$line" in "000 403 "*) echo expected-refusal ;; *) exit 43 ;; esac
`)
	if err != nil || !strings.Contains(out, "expected-refusal") {
		t.Fatalf("unexpected local CONNECT result %v", err)
	}
	n, msg := guestProbeAttempts(strings.TrimSpace(strings.Split(out, "expected-refusal")[0]))
	reads := previousClaudeReads(msg, n)
	if n != 4 || len(reads) != 3 {
		t.Fatal("missing history after three real stalls")
	}
	for i, r := range reads {
		if r.RC != 28 || r.Connect != 200 || r.Phase != "tls_pending" || r.Limit != []int{6, 5, 5}[i] || r.TotalMS < 4000 {
			t.Fatal("incorrect stall history")
		}
	}
	t.Log("Three actual TLS stalls after CONNECT 200, recorded 6/5/5s budgets, fourth CONNECT refused, no further read")
	for _, tc := range []struct{ name, code, want, control string }{
		{"pre-tls", "000 200 0.001000 0.000000 0.000000 6.000000", "6 5 5 13", ""},
		{"redial", "000 200 0.000000 0.000000 0.000000 6.000000", "6 5 5 20", "0"},
		{"controls-slow", "000 200 0.000000 0.000000 0.000000 6.000000", "6 5 5 15", "6"},
		{"tls-complete", "000 200 0.001000 0.100000 0.000000 6.000000", "6 10 13", "0"},
		{"partial-response", "200 200 0.001000 0.100000 0.400000 6.000000", "6", "0"},
		{"auth-denial", "000 407 0.001000 0.000000 0.000000 6.000000", "6", "0"},
		{"origin-denial", "403 200 0.001000 0.100000 0.400000 6.000000", "6", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := claudeCheckCommand("http://127.0.0.1:1", "https://test.invalid/v1/messages", 20)
			script := `set -eu
lee_control_elapsed=` + shQuote(tc.control) + `
f=$(mktemp)
trap 'rm -f -- "$f"' EXIT
curl() {
 cat >/dev/null
 printf '%s ' "$budget" >> "$f"
 printf '%s' ` + shQuote(tc.code) + `
 return 28
}
rc=0
line=$( ` + cmd + ` ) || rc=$?
test "$rc" = 28
test "$(cat "$f")" = ` + shQuote(tc.want+" ") + `
echo budget-ok`
			out, e := s.runtime.Script(sb, script)
			if e != nil || !strings.Contains(out, "budget-ok") {
				t.Fatalf("budget check failed %v", e)
			}
		})
	}
}
