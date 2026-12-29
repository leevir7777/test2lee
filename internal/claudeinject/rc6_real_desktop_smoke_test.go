//go:build windows

package claudeinject

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestRC6RealDesktopStagedSmoke is an opt-in real-host smoke test. It stages
// the installed Claude Desktop into a temporary private copy, launches that
// copy with an isolated user-data dir, and verifies:
//   - the original install is byte-for-byte and mtime unchanged;
//   - the launched process is the staged copy, not the original exe;
//   - the real Desktop attempts to use the configured loopback SOCKS endpoint;
//   - bootstrap audit events are produced in the managed directory.
//
// It never signs in, never uses a real account, and never claims a successful
// model request. A local SOCKS observer only records the CONNECT target and
// closes the tunnel; unauthenticated/login traffic is expected to stay offline.
//
// Run with:
//
//	LEE_RC6_REAL_DESKTOP_SMOKE=1 go test ./internal/claudeinject -run TestRC6RealDesktopStagedSmoke -v -timeout 120s
func TestRC6RealDesktopStagedSmoke(t *testing.T) {
	if os.Getenv("LEE_RC6_REAL_DESKTOP_SMOKE") != "1" {
		t.Skip("set LEE_RC6_REAL_DESKTOP_SMOKE=1 to launch the real staged Claude Desktop")
	}
	install, err := Locate()
	if err != nil {
		t.Skipf("Claude Desktop not located: %v", err)
	}
	if err := VerifyOriginal(install); err != nil {
		t.Fatalf("original Claude Desktop signature invalid before smoke: %v", err)
	}
	auditBefore := AuditInstallAt(install, AuditOptions{})
	beforeExe := fileAuditSignature(install.Exe)
	beforeASAR := fileAuditSignature(install.Asar.Asar)

	root := t.TempDir()
	stageRoot := filepath.Join(root, StageDirName)
	sandboxRoot := filepath.Join(root, "browser-sandbox")
	managedDir := DefaultManagedDir(sandboxRoot)
	userData := filepath.Join(managedDir, "user-data")

	// Start a local SOCKS5 observer. It records the actual CONNECT target but
	// deliberately refuses the tunnel so the test never pretends to be logged in.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var targets []string
	var socksAccepted int
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			socksAccepted++
			go observeSOCKS5(conn, func(target string) {
				mu.Lock()
				targets = append(targets, target)
				mu.Unlock()
			})
		}
	}()

	launchID := NewLaunchID()
	split := NewSplitConfig(
		"claude",
		[]string{os.Args[0], "-test.run=^$"},
		nil,
		launchID,
		PlatformDesktopVersion,
		filepath.Join(managedDir, "usage"),
	)
	proxyURL := fmt.Sprintf("socks5://%s", ln.Addr().String())
	profile, err := NewProfile(sandboxRoot, proxyURL, launchID, split)
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}
	profile.UserDataDir = userData

	stage, err := StageInstall(install, stageRoot)
	if err != nil {
		t.Fatalf("StageInstall: %v", err)
	}
	if !stage.Prepared {
		t.Fatalf("stage not prepared")
	}
	// StageInstall must never write the original install.
	if filepath.Dir(stage.StageDir) == filepath.Dir(install.Exe) {
		t.Fatalf("stage %s is inside origin %s", stage.StageDir, filepath.Dir(install.Exe))
	}

	cmd, err := LaunchWithEnv(stage.Install, managedDir, profile,
		[]string{"CS_WORKER_GRANT=" + split.WorkerGrant},
		"--user-data-dir="+userData,
	)
	if err != nil {
		t.Fatalf("LaunchWithEnv: %v", err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		t.Fatalf("start staged Desktop: %v", err)
	}
	pid := cmd.Process.Pid
	defer func() {
		_ = stdin.Close()
		_ = exec.Command("taskkill", "/PID", fmt.Sprintf("%d", pid), "/T", "/F").Run()
		time.Sleep(2 * time.Second)
	}()

	deadline := time.Now().Add(35 * time.Second)
	sawConn := false
	for time.Now().Before(deadline) {
		mu.Lock()
		n := socksAccepted
		ts := append([]string(nil), targets...)
		mu.Unlock()
		if n > 0 {
			sawConn = true
			if len(ts) > 0 {
				break
			}
		}
		if fileExists(filepath.Join(managedDir, "audit.log")) && len(ts) > 0 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	// Give the renderer a few more seconds to finish bootstrap and attempt
	// its first network requests.
	time.Sleep(8 * time.Second)

	mu.Lock()
	finalAccepted := socksAccepted
	finalTargets := append([]string(nil), targets...)
	mu.Unlock()
	auditBytes, _ := os.ReadFile(filepath.Join(managedDir, "audit.log"))
	stageExeExists := fileExists(filepath.Join(stage.StageDir, "claude.exe"))
	stageASARPatched := stage.Install.Asar.Patched()
	auditAfter := AuditInstallAt(install, AuditOptions{})
	afterExe := fileAuditSignature(install.Exe)
	afterASAR := fileAuditSignature(install.Asar.Asar)

	evidence := map[string]any{
		"original_exe":           beforeExe,
		"original_exe_after":     afterExe,
		"original_asar":          beforeASAR,
		"original_asar_after":    afterASAR,
		"signature_valid_before": auditBefore.ExeSignatureValid,
		"signature_valid_after":  auditAfter.ExeSignatureValid,
		"stage_dir":              stage.StageDir,
		"stage_outside_origin":   filepath.Dir(stage.StageDir) != filepath.Dir(install.Exe),
		"stage_exe_exists":       stageExeExists,
		"stage_asar_patched":     stageASARPatched,
		"socks_proxy":            proxyURL,
		"socks_connections":      finalAccepted,
		"socks_targets":          finalTargets,
		"managed_dir":            managedDir,
		"user_data_dir":          userData,
		"profile_exists":         fileExists(filepath.Join(managedDir, "claude-profile.json")),
		"audit_log_exists":       len(auditBytes) > 0,
		"audit_log_bytes":        len(auditBytes),
		"user_data_dir_exists":   dirExists(userData),
		"launched_pid":           pid,
		"launched_pid_alive":     pidAlive(pid),
		"real_account_tested":    false,
		"login_request_success":  false,
	}
	if os.Getenv("LEE_RC6_SMOKE_OUT") != "" {
		b, _ := json.MarshalIndent(evidence, "", "  ")
		_ = os.WriteFile(os.Getenv("LEE_RC6_SMOKE_OUT"), b, 0o644)
	}
	b, _ := json.MarshalIndent(evidence, "", "  ")
	t.Logf("evidence=%s", string(b))
	if len(auditBytes) > 0 {
		lines := strings.Split(strings.TrimSpace(string(auditBytes)), "\n")
		if len(lines) > 12 {
			lines = lines[len(lines)-12:]
		}
		t.Logf("audit_tail=%s", strings.Join(lines, "\n"))
	}

	if beforeExe.SHA256 != afterExe.SHA256 || beforeExe.ModTime != afterExe.ModTime || beforeExe.Size != afterExe.Size {
		t.Errorf("original claude.exe changed: before=%+v after=%+v", beforeExe, afterExe)
	}
	if beforeASAR.SHA256 != afterASAR.SHA256 || beforeASAR.ModTime != afterASAR.ModTime || beforeASAR.Size != afterASAR.Size {
		t.Errorf("original app.asar changed: before=%+v after=%+v", beforeASAR, afterASAR)
	}
	if !auditAfter.ExeSignatureValid {
		t.Errorf("original signature became invalid after launch: %s", auditAfter.ExeSignatureStatus)
	}
	if !stageExeExists || !stageASARPatched {
		t.Errorf("staged launch payload missing: exe=%v asar_patched=%v", stageExeExists, stageASARPatched)
	}
	if !sawConn || finalAccepted == 0 {
		t.Errorf("real staged Desktop did not connect to the configured SOCKS endpoint %s", proxyURL)
	}
	if len(auditBytes) == 0 {
		t.Errorf("bootstrap audit log was not created under %s", managedDir)
	}
}

func observeSOCKS5(conn net.Conn, record func(string)) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	_, _ = conn.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return
	}
	target := net.JoinHostPort(host, fmt.Sprint(int(port[0])<<8|int(port[1])))
	record(target)
	if os.Getenv("LEE_RC6_SOCKS_RELAY") != "1" {
		// Refuse the tunnel explicitly: 0x05 0x04 = host unreachable.
		_, _ = conn.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	// Optional real TCP relay for the smoke harness only. This is a genuine
	// SOCKS5 relay to the target, not a mocked Anthropic response; no account
	// or credentials are supplied by the test.
	up, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
	<-done
}

type fileSig struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	SHA256  string    `json:"sha256"`
	ModTime time.Time `json:"mtime"`
}

func fileAuditSignature(path string) fileSig {
	st, err := os.Stat(path)
	out := fileSig{Path: path}
	if err != nil {
		return out
	}
	out.Size = st.Size()
	out.ModTime = st.ModTime().UTC()
	out.SHA256, _ = sha256File(path)
	return out
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func dirExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

func pidAlive(pid int) bool {
	out, _ := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/NH").Output()
	return strings.Contains(string(out), fmt.Sprintf("%d", pid))
}
