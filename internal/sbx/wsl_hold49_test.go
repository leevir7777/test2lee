package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Only the test process stands in for a live PID. Do not launch WSL or inspect
// the state of another process.
func TestWSLHold49Ownership(t *testing.T) {
	sb := NewSandbox("temporary-hold")
	pid := os.Getpid()
	real := holdOwnerRecord{PID: pid, CreatedAtMS: processCreationMS(pid), SandboxID: sb.ID, Distribution: sb.DistroName(), Command: "sleep infinity"}
	for _, tt := range []struct {
		name   string
		change func(*holdOwnerRecord)
		want   bool
	}{
		{"current", nil, true},
		{"optionalFields", func(o *holdOwnerRecord) { o.CreatedAtMS = 0; o.Command = "" }, true},
		{"caseInsensitiveDistro", func(o *holdOwnerRecord) { o.Distribution = strings.ToUpper(o.Distribution) }, true},
		{"missingDistro", func(o *holdOwnerRecord) { o.Distribution = "" }, false},
		{"missingSandbox", func(o *holdOwnerRecord) { o.SandboxID = "" }, false},
		{"otherDistro", func(o *holdOwnerRecord) { o.Distribution += "-other" }, false},
		{"otherCommand", func(o *holdOwnerRecord) { o.Command = "another command" }, false},
		{"otherSandbox", func(o *holdOwnerRecord) { o.SandboxID += "-other" }, false},
		{"badTime", func(o *holdOwnerRecord) { o.CreatedAtMS = -1 }, false},
		{"recycledPID", func(o *holdOwnerRecord) { o.CreatedAtMS++ }, false},
		{"otherPID", func(o *holdOwnerRecord) { o.PID++ }, false},
		{"legacyPlainPID", nil, true},
		{"unreadableOwner", nil, false},
		{"malformed", nil, false},
		{"overflowPID", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &Runtime{Paths: Paths{Local: t.TempDir()}}
			path := r.holdPIDPath(sb)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			text := strconv.Itoa(pid)
			if tt.name == "overflowPID" {
				text = strconv.FormatInt(int64(pid)+(1<<32), 10)
			}
			if err := os.WriteFile(path, []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			o := real
			if tt.change != nil {
				tt.change(&o)
			}
			switch tt.name {
			case "legacyPlainPID", "overflowPID":
			case "unreadableOwner":
				if err := os.Mkdir(r.holdOwnerPath(sb), 0700); err != nil {
					t.Fatal(err)
				}
			default:
				body, e := json.Marshal(o)
				if e != nil {
					t.Fatal(e)
				}
				if tt.name == "malformed" {
					body = []byte("{")
				}
				if err := os.WriteFile(r.holdOwnerPath(sb), body, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if got := r.holdSessionOwned(sb); got != tt.want {
				t.Errorf("hold owned = %t, want %t", got, tt.want)
			}
			if tt.want || tt.name == "unreadableOwner" {
				r.holdFn = func(*Sandbox) error {
					t.Fatal("duplicate hold started")
					return nil
				}
				started, err := r.ensureHoldSession(sb)
				if started || (err != nil) != (tt.name == "unreadableOwner") {
					t.Errorf("unexpected hold reuse or error, started=%t err=%v", started, err)
				}
			}
		})
	}
}

func TestWSLHold49StartupFailure(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		wasUp, unknown        bool
		wantStarts, wantStops int
	}{
		{"cold", false, false, 1, 1},
		{"repairWhileRunning", true, false, 1, 0},
		{"unknown", false, true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sb := NewSandbox("temporary-recovery")
			var starts, stops, quiesce, login int
			r := &Runtime{Paths: Paths{Local: t.TempDir()},
				runningFn: func(string) (bool, error) {
					if tc.unknown {
						return false, errors.New("private-inventory")
					}
					return tc.wasUp, nil
				},
				startFn:          func(context.Context, *Sandbox, io.Writer) error { starts++; return nil },
				stopFn:           func(*Sandbox) error { stops++; return nil },
				stopGuestAgentFn: func(*Sandbox) error { quiesce++; return nil },
				publishLoginFn:   func(*Sandbox) error { login++; return nil },
			}
			s := &Service{runtime: r, Paths: r.Paths}
			a := &startAttempt{}
			refused := errors.New("gate failed")
			err := r.startWithAttempt(t.Context(), sb, io.Discard, a, func(context.Context, *Sandbox) error {
				a.guestAgentStarted = true
				return refused
			})
			if err == nil || strings.Contains(err.Error(), "private-inventory") || (!tc.unknown && !errors.Is(err, refused)) {
				t.Fatalf("wrong result: %v", err)
			}
			if err := s.compensateFailedStart(sb, a, nil); err != nil {
				t.Fatal(err)
			}
			if login != 0 || starts != tc.wantStarts || stops != tc.wantStops || quiesce != tc.wantStops || a.startedDistribution() != (tc.wantStops == 1) || a.holdCreated != (starts == 1) {
				t.Fatalf("startup receipt incorrect: started=%d stopped=%d quiesce=%d login=%d", starts, stops, quiesce, login)
			}
		})
	}
}

func TestWSLHold49BeforeLogin(t *testing.T) {
	sb := NewSandbox("temporary-login")
	r := &Runtime{Paths: Paths{Local: t.TempDir()}}
	pid := os.Getpid()
	owner := holdOwnerRecord{PID: pid, CreatedAtMS: processCreationMS(pid), SandboxID: sb.ID, Distribution: sb.DistroName(), Command: "sleep infinity"}
	if err := writeJSONAtomic(r.holdOwnerPath(sb), owner); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONAtomic(r.holdPIDPath(sb), pid); err != nil {
		t.Fatal(err)
	}
	initial, err := r.liveHoldRecord(sb)
	if err != nil || initial != owner || r.verifyStartupHold(sb, initial) != nil {
		t.Fatal("initial receipt failed")
	}
	if err := os.Remove(r.holdOwnerPath(sb)); err != nil {
		t.Fatal(err)
	}
	if r.verifyStartupHold(sb, initial) == nil {
		t.Fatal("loss of owner made the startup a legacy success")
	}
	legacy, err := r.liveHoldRecord(sb)
	if err != nil || r.verifyStartupHold(sb, legacy) != nil {
		t.Fatal("valid plain PID cannot be reused")
	}
	if err := os.Remove(r.holdPIDPath(sb)); err != nil {
		t.Fatal(err)
	}
	if r.verifyStartupHold(sb, legacy) == nil {
		t.Fatal("lost hold accepted before SSH login")
	}
}

func TestWSLHold49StopOwnership(t *testing.T) {
	for _, tc := range []string{"foreign", "mismatchedPID", "otherDistro", "otherCommand", "replacedDuringStop", "legacy"} {
		t.Run(tc, func(t *testing.T) {
			sb := NewSandbox("temporary-stop")
			r := &Runtime{Paths: Paths{Local: t.TempDir()}}
			pid := os.Getpid()
			owner := holdOwnerRecord{PID: pid, CreatedAtMS: processCreationMS(pid), SandboxID: sb.ID, Distribution: sb.DistroName(), Command: "sleep infinity"}
			switch tc {
			case "foreign":
				owner.SandboxID += "-foreign"
			case "mismatchedPID":
				owner.PID++
			case "otherDistro":
				owner.Distribution += "-foreign"
			case "otherCommand":
				owner.Command = "other"
			}
			if tc != "legacy" {
				if err := writeJSONAtomic(r.holdOwnerPath(sb), owner); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeJSONAtomic(r.holdPIDPath(sb), pid); err != nil {
				t.Fatal(err)
			}
			var called bool
			r.stopFn = func(*Sandbox) error {
				called = true
				if tc == "replacedDuringStop" {
					owner.CreatedAtMS++
					return writeJSONAtomic(r.holdOwnerPath(sb), owner)
				}
				return nil
			}
			err := r.Stop(sb)
			if tc == "legacy" {
				if err != nil || !called {
					t.Fatal("legacy stop failed")
				}
				if _, err := os.Stat(r.holdPIDPath(sb)); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("legacy PID retained")
				}
				return
			}
			var saved holdOwnerRecord
			if err == nil || called != (tc == "replacedDuringStop") || readFile(r.holdPIDPath(sb)) != strconv.Itoa(pid) || json.Unmarshal([]byte(readFile(r.holdOwnerPath(sb))), &saved) != nil || saved != owner {
				t.Fatal("mismatched or changed hold was modified")
			}
		})
	}
}

func TestWSLHold49Publication(t *testing.T) {
	pid := os.Getpid()
	if processCreationMS(pid) <= 0 {
		t.Skip("requires Windows process creation times")
	}
	sb := NewSandbox("temporary-publication")
	first := &Runtime{Paths: Paths{Local: t.TempDir()}}
	other := &Runtime{Paths: first.Paths, holdFn: func(*Sandbox) error {
		t.Fatal("second workbench started a duplicate hold")
		return nil
	}}
	dir := first.Paths.RuntimeDir(sb.ID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pidPath, ownerPath := first.holdPIDPath(sb), first.holdOwnerPath(sb)
	if err := os.Mkdir(ownerPath, 0700); err != nil {
		t.Fatal(err)
	}
	if first.publishHoldSession(sb, pid) == nil {
		t.Fatal("published without a writable owner")
	}
	if _, e := os.Stat(pidPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("published a plain PID after an owner write failure")
	}
	if err := os.Remove(ownerPath); err != nil {
		t.Fatal(err)
	}
	foreign := holdOwnerRecord{PID: pid, SandboxID: sb.ID + "-different", Distribution: sb.DistroName()}
	if err := writeJSONAtomic(ownerPath, foreign); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(ownerPath)
	if err != nil {
		t.Fatal(err)
	}
	if first.publishHoldSession(sb, pid) == nil || readFile(ownerPath) != string(original) {
		t.Fatal("overwrote another sandbox's owner")
	}
	if err := os.Remove(ownerPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(pid)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := first.publishHoldSession(sb, pid); !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatal("legacy PID should be retained")
	}
	if _, e := os.Stat(ownerPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("overwrote valid legacy record")
	}
	if err := os.Remove(pidPath); err != nil {
		t.Fatal(err)
	}
	if err := first.publishHoldSession(sb, pid); err != nil {
		t.Fatal(err)
	}
	if readFile(pidPath) != strconv.Itoa(pid) || !other.holdSessionOwned(sb) {
		t.Fatal("second reader did not recognize the newly published pair")
	}
	if made, e := other.ensureHoldSession(sb); made || e != nil {
		t.Fatal("existing hold not reused")
	}
	original, err = os.ReadFile(ownerPath)
	if err != nil {
		t.Fatal(err)
	}
	if e := other.publishHoldSession(sb, pid); !errors.Is(e, ErrSandboxOpBusy) || readFile(ownerPath) != string(original) {
		t.Fatal("second writer changed the live owner")
	}
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(pid+1)), 0600); err != nil {
		t.Fatal(err)
	}
	if other.holdSessionOwned(sb) {
		t.Fatal("accepted a mismatched publication")
	}
	if err := os.Remove(pidPath); err != nil {
		t.Fatal(err)
	}
	if other.holdSessionOwned(sb) {
		t.Fatal("owner alone was treated as a published PID")
	}
}
