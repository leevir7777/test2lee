package sbx

import (
	"errors"
	"testing"
)

func TestVerifyUnreachableIsNotReachable(t *testing.T) {
	if got := reachability("reachable\n", nil); got != ProbeOK {
		t.Fatalf("reachable -> %q", got)
	}
	if got := reachability("unreachable\n", nil); got != ProbeFail {
		t.Fatalf("unreachable must be fail, got %q", got)
	}
	if got := reachability("unreachable reachable extra", nil); got != ProbeUnknown {
		t.Fatalf("unexpected text must be unknown, got %q", got)
	}
	if got := reachability("reachable\nunreachable\n", nil); got != ProbeUnknown {
		t.Fatalf("multiple markers must be unknown, got %q", got)
	}
	if got := reachability("", nil); got != ProbeUnknown {
		t.Fatalf("empty output must be unknown, got %q", got)
	}
	if got := reachability("reachable", errors.New("timeout")); got != ProbeUnknown {
		t.Fatalf("command error must be unknown, got %q", got)
	}
	if got := reachability("unreachable", errors.New("exit status 1")); got != ProbeUnknown {
		t.Fatalf("command error must not be treated as a parsed fail, got %q", got)
	}
}
