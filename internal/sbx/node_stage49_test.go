package sbx

import (
	"strings"
	"testing"
	"time"
)

func TestXrayStage49(t *testing.T) {
	l := &xrayProbeEvents{start: time.Now().Add(-2 * time.Second)}
	if l.sampleTCP(nil) != nil || l.sampleTCP(func() bool { return false })() {
		t.Fatal("invented observation")
	}
	if !l.sampleTCP(func() bool { return true })() {
		t.Fatal("observation lost")
	}
	input := func(id string, dial bool) {
		event := "proxy/socks: TCP Connect request"
		if dial {
			event = "transport/internet/tcp: dialing TCP tcp:example.invalid:443"
		}
		l.Write([]byte("[Info] [" + id + "] " + event + "\n"))
	}
	d := &NodeDiagnostics{NodeTCP: true}
	for _, i := range []string{"11", "23"} {
		input(i, false)
		input(i, true)
	}
	l.annotate(d)
	if d.FirstNodeTCPMS < 2000 || d.FirstRedialMS != 0 {
		t.Fatal("parallel requests treated as redials")
	}
	firstTCP := d.FirstNodeTCPMS
	l.start = l.start.Add(-14 * time.Second)
	input("23", true)
	l.annotate(d)
	first := d.FirstRedialMS
	l.start = l.start.Add(-16 * time.Second)
	input("11", true)
	l.sampleTCP(func() bool { return true })()
	l.annotate(d)
	if first < 16000 || first != d.FirstRedialMS || d.CoreRedials != 2 || d.FirstNodeTCPMS != firstTCP || d.CoreForwards != 0 || d.TLSVerified {
		t.Fatalf("wrong observation %+v", d)
	}
}
func TestBrowserTimeoutStage49(t *testing.T) {
	a := ExitSourceDiagnostic{Phase: "tls", Result: ErrClassTimeout}
	b := ExitSourceDiagnostic{Phase: "tls", Result: ErrClassCancelled}
	for i, sources := range [][]ExitSourceDiagnostic{{a, b}, {a}, {a, {Phase: "connect", Result: ErrClassTimeout}}, {b, {Phase: "tls", Result: ErrClassTLS}}, nil} {
		d := &NodeDiagnostics{Sources: sources}
		err := browserOpenExitGate(nil, Ports{}, ExitIPInfo{ErrorClass: ErrClassTimeout, Attempts: 2, Diagnostics: d})
		if err == nil || strings.Contains(err.Error(), "均未完成 HTTPS 握手") != (i == 0) {
			t.Fatalf("test %d bad reason %v", i, err)
		}
	}
}
