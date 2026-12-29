package wsl2

import (
	"errors"
	"testing"
)

func TestRunningQueryMustSucceedR9(t *testing.T) {
	cause := errors.New("access denied")
	for _, out := range []string{"", "WSL failure", "valid-name"} {
		names, e := parseRunningNames(out, cause)
		if !errors.Is(e, cause) || len(names) != 0 {
			t.Fatal("failed list treated as conclusive")
		}
	}
	for _, bad := range []string{"bad\x00name", "Wsl/Service/ERROR", "wsl: access denied", "\ufffd"} {
		if _, e := parseRunningNames(bad, nil); e == nil {
			t.Fatal("malformed list accepted")
		}
	}
	if names, e := parseRunningNames("", nil); e != nil || len(names) != 0 {
		t.Fatal("valid empty list")
	}
	names, e := parseRunningNames("\ufeffLee-A\r\nLee-B\n", nil)
	if e != nil || len(names) != 2 || names[0] != "Lee-A" || names[1] != "Lee-B" {
		t.Fatal("normal list")
	}
}
