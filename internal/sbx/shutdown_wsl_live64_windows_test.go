package sbx

import (
	"archive/tar"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Opt-in only. Copy just sleep and its loader, with no boot commands, guest
// agent, firewall tooling, host drive mounts or network setup.
func sleepImage64(t *testing.T, source, out string) {
	in, err := os.Open(source)
	r34must(t, err)
	defer in.Close()
	f, err := os.Create(out)
	r34must(t, err)
	defer f.Close()
	w := tar.NewWriter(f)
	for _, dir := range []string{"etc", "bin", "lib64", "lib", "lib/x86_64-linux-gnu", "root", "tmp", "run", "proc", "sys", "dev", "mnt", "usr"} {
		r34must(t, w.WriteHeader(&tar.Header{Name: dir + "/", Mode: 0755, Typeflag: tar.TypeDir}))
	}
	conf := "[boot]\nsystemd=false\n[automount]\nenabled=false\nmountFsTab=false\n[interop]\nenabled=false\nappendWindowsPath=false\n[network]\ngenerateHosts=false\ngenerateResolvConf=false\n"
	r34must(t, w.WriteHeader(&tar.Header{Name: "etc/wsl.conf", Mode: 0644, Size: int64(len(conf))}))
	_, err = io.WriteString(w, conf)
	r34must(t, err)
	wanted := map[string]string{"usr/bin/sleep": "bin/sleep", "etc/group": "etc/group", "etc/passwd": "etc/passwd", "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2": "lib64/ld-linux-x86-64.so.2", "usr/lib/x86_64-linux-gnu/libc.so.6": "lib/x86_64-linux-gnu/libc.so.6"}
	rd := tar.NewReader(in)
	for len(wanted) > 0 {
		h, e := rd.Next()
		r34must(t, e)
		name := wanted[h.Name]
		if name == "" {
			continue
		}
		if h.Typeflag != tar.TypeReg || h.Size > 4<<20 {
			t.Fatal("invalid fixture")
		}
		r34must(t, w.WriteHeader(&tar.Header{Name: name, Size: h.Size, Mode: h.Mode & 0755}))
		_, err = io.Copy(w, rd)
		r34must(t, err)
		delete(wanted, h.Name)
	}
	r34must(t, w.Close())
}

func TestLiveShutdownWSL64(t *testing.T) {
	source := os.Getenv("LEE_QA_STOP64_SLEEP_IMAGE")
	if !filepath.IsAbs(source) || filepath.Base(filepath.Dir(source)) != "qa64wslstop" || filepath.Base(source) != "rootfs-linux-amd64.tar" {
		t.Skip("opt in with the QA rootfs tar")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	s := newFeatureService(t)
	box := NewSandbox("qa64-stop")
	box.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(box))
	before, err := wsl2.RunningContext(ctx)
	r34must(t, err)
	regs, err := wsl2.DistroRegistrations()
	r34must(t, err)
	if len(regs) == 0 {
		t.Skip("will not become the default distribution")
	}
	if _, found, e := wslRegistrationFor(regs, box); e != nil || found {
		t.Fatal("registration conflict")
	}
	temp, err := os.MkdirTemp(filepath.Dir(source), "isolated-")
	r34must(t, err)
	image := filepath.Join(temp, "sleep.tar")
	sleepImage64(t, source, image)
	r := &Runtime{Paths: s.Paths, wslStore: s.Store}
	s.runtime = r
	target := wslInstanceDir(temp, box.ID)
	_, err = wsl2.Import(box.DistroName(), target, image)
	r34must(t, err)
	p, err := r.registeredPlacement(box)
	r34must(t, err)
	if !strings.EqualFold(p.Root, temp) || p.RegistrationID == "" || p.DirectoryID == "" {
		t.Fatal("unexpected registration")
	}
	defer func() {
		if check, e := r.registeredPlacement(box); e != nil || check != p {
			t.Error("refuse changed registration")
			return
		}
		if _, e := wsl2.Unregister(box.DistroName()); e != nil {
			t.Error(e)
			return
		}
		after, e := wsl2.DistroRegistrations()
		if e != nil {
			t.Error(e)
			return
		}
		if _, found, e := wslRegistrationFor(after, box); e != nil || found {
			t.Error("unregister not confirmed")
			return
		}
		t.Log("verified isolated registration removed")
	}()
	r34must(t, r.saveWSLPlacement(box.ID, p))
	cmd := exec.CommandContext(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "wsl.exe"), "-d", box.DistroName(), "-u", "root", "--cd", "/", "--exec", "/bin/sleep", "60")
	r34must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	time.Sleep(2 * time.Second)
	select {
	case e := <-done:
		t.Fatal("sleep exited early", e)
	default:
	}
	if up, e := r.ObserveContext(ctx, box); e != nil || !up {
		t.Fatal("distro not running", e)
	}
	t.Log("registered WSL2 fixture running with sleep")
	srv := NewServer(s)
	err = srv.ExitWorkbenchWithProgress(ctx, func(line string) { t.Log(line) })
	if err != nil {
		if !strings.Contains(err.Error(), "未登记的运行中 Lee WSL") || srv.workbenchExiting.Load() {
			t.Fatal(err)
		}
		t.Log("foreign workspace protection blocked shared networking changes and GUI exit")
		retry := NewServer(s)
		if e := retry.ExitWorkbench(ctx); e == nil || !strings.Contains(e.Error(), "未登记的运行中 Lee WSL") || retry.workbenchExiting.Load() {
			t.Fatal("retry skipped pending network verification", e)
		}
		t.Log("retry after WSL stop also blocked until network verification succeeds")
	}
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("wsl client still running")
	}
	if up, e := r.ObserveContext(ctx, box); e != nil || up {
		t.Fatal("distro still up", e)
	}
	after, e := wsl2.RunningContext(ctx)
	r34must(t, e)
	for _, old := range before {
		found := false
		for _, name := range after {
			if wsl2.SameWSLDistroName(old, name) {
				found = true
			}
		}
		if !found {
			t.Fatal("previous running inventory changed")
		}
	}
	t.Log("sleep and WSL2 stopped, previous running inventory preserved")
}
