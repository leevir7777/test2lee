package main

import (
	"errors"
	"testing"
)

func TestDesktopWorkerDispatch40(t *testing.T) {
	const self = "path with spaces/LeeSandbox.exe"
	failure := errors.New("worker failed")
	for _, tc := range []struct {
		name          string
		argv          []string
		handled, call bool
		wantErr       bool
	}{
		{"SDK launch", []string{self, "worker", "--sandbox", "box-1"}, true, true, false},
		{"SDK error", []string{self, "worker", "--sandbox", "box-1"}, true, true, true},
		{"missing", []string{self, "worker"}, true, false, true},
		{"wrong flag", []string{self, "worker", "--id", "box-1"}, true, false, true},
		{"empty", []string{self, "worker", "--sandbox", " "}, true, false, true},
		{"extra", []string{self, "worker", "--sandbox", "box-1", "x"}, true, false, true},
		{"normal window", []string{self}, false, false, false},
		{"task worker", []string{self, "task-worker"}, false, false, false},
		{"locale worker", []string{self, "browser-locale-worker", "0", "0"}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			handled, err := dispatchDesktopWorker(tc.argv, func(id string) error {
				calls++
				if id != "box-1" {
					t.Fatal("wrong sandbox")
				}
				if tc.wantErr {
					return failure
				}
				return nil
			})
			if handled != tc.handled || (err != nil) != tc.wantErr || calls > 1 || (calls == 1) != tc.call {
				t.Fatal("invalid worker dispatch")
			}
			if tc.call && tc.wantErr && !errors.Is(err, failure) {
				t.Fatal("lost worker failure")
			}
		})
	}
}
