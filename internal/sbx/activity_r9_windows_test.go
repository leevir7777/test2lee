package sbx

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestRealActivityR9(t *testing.T) {
	if os.Getenv("LEE_QA_REAL_ACTIVITY") != "1" {
		t.Skip("opt-in real Chromium history and downloads")
	}
	browser := os.Getenv("LEE_SANDBOX_TEST_BROWSER")
	if browserBinary(browser) == "" {
		t.Fatal("standalone required")
	}
	s := newV030Service(t)
	sb := NewSandbox("isolated activity")
	other := NewSandbox("peer")
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, s.Store.CreateSandbox(other))
	const version = "148.0.7778.215"
	r34must(t, installEngine(s.Paths, filepath.Dir(browser), version))
	// Chromium children can keep the image mapped after the browser and
	// debugging port close. Only retry deletion of this fixture's private
	// copy, never the input browser or a file selected by a system process.
	dll := filepath.Join(s.Paths.BrowserEnginesDir(), "fingerprint-chromium", version, "chrome.dll")
	t.Cleanup(func() {
		until := time.Now().Add(10 * time.Second)
		for {
			err := os.Remove(dll)
			if err == nil || errors.Is(err, os.ErrNotExist) {
				return
			}
			retry := errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
			if !retry || time.Now().After(until) {
				t.Errorf("cannot release temporary Chromium DLL: %v", err)
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	work := s.Paths.BrowserDir(sb.ID)
	r34must(t, os.MkdirAll(work, 0700))
	r34must(t, InstallExtensions(work))
	profile := browserProfileDir(s.Paths, sb.ID)
	downloads := filepath.Join(work, "Downloads")
	r34must(t, ensureBrowserDownloadPreferences(profile, downloads))
	ctx, cancel := context.WithTimeout(context.Background(), 42*time.Second)
	defer cancel()
	payload := bookmarkHTML([]Bookmark{{Name: "Lee QA", URL: "http://lee-check.invalid/route?test=1", Root: "bookmark_bar"}})
	br, e := s.ImportBookmarks(ctx, sb.ID, payload)
	r34must(t, e)
	if br.Added != 1 {
		t.Fatal("bookmark not added")
	}
	again, e := s.ImportBookmarks(ctx, sb.ID, payload)
	r34must(t, e)
	if again.Added != 0 || again.Duplicates != 1 {
		t.Fatal("duplicate added")
	}
	t.Log("bookmark import and duplicate check passed")
	engine, e := s.selectedEngine(sb)
	r34must(t, e)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, e)
	defer ln.Close()
	target := &routeObserver{site: `<title>QA</title><a id="dl" href="data:text/plain,Lee-Sandbox-Activity" download="lee-activity.txt">file</a><script>setTimeout(()=>document.getElementById('dl').click(),400)</script>`}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go target.accept(c)
		}
	}()
	dbg, e := FreePort()
	r34must(t, e)
	ports := Ports{BrowserSocks: ln.Addr().(*net.TCPAddr).Port, Debug: dbg}
	lang, accepted := browserLanguage("zh_CN.UTF-8")
	args := buildFingerprintArgs(work, profile, dbg, "socks5://"+ln.Addr().String(), "9876", engine, lang, accepted, "Asia/Shanghai")
	args = append(args[:len(args)-len(LaunchURLs)], "http://lee-check.invalid/route?test=1")
	b, e := LaunchBrowser(ctx, engine, args, ports, work)
	r34must(t, e)
	defer func() {
		// A failed assertion may interrupt the normal close below. Stop only
		// the process handle returned for this fixture, never a PID lookup.
		if b.cmd.ProcessState == nil {
			b.Stop()
		}
	}()
	for target.hit.Load() == 0 && ctx.Err() == nil {
		time.Sleep(150 * time.Millisecond)
	}
	if target.hit.Load() == 0 {
		t.Fatal("no route")
	}
	if _, e := s.ImportBookmarks(ctx, sb.ID, payload); e == nil {
		t.Fatal("active import not blocked")
	}
	t.Log("import during live session refused")
	for i := 0; i < 10; i++ {
		if _, e := os.Stat(filepath.Join(downloads, "lee-activity.txt")); e == nil {
			break
		}
		time.Sleep(time.Second)
	}
	time.Sleep(time.Second)
	if _, e = s.browserActivity(ctx, sb.ID, "history"); e != nil {
		t.Log("checking history after browser releases profile")
	}
	oldKill := killBrowserProcess
	defer func() { killBrowserProcess = oldKill }()
	killBrowserProcess = func(pid int) error {
		t.Errorf("normal close fell back to forced termination for PID %d", pid)
		return errors.New("forced termination disabled for activity test")
	}
	r34must(t, s.CloseBrowser(ctx, sb.ID))
	// Verify the exact process has exited and reap it before profile reads.
	var status uint32
	var waitErr error
	r34must(t, b.cmd.Process.WithHandle(func(handle uintptr) {
		status, waitErr = windows.WaitForSingleObject(windows.Handle(handle), 5000)
	}))
	if waitErr != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatalf("waiting for Chromium to close: status=%d err=%v", status, waitErr)
	}
	r34must(t, b.cmd.Wait())
	var historyOK, downloadsOK, fileOK bool
	var h, d []activityEntry
	var he, de error
	for ctx.Err() == nil {
		h, he = s.browserActivity(ctx, sb.ID, "history")
		d, de = s.browserActivity(ctx, sb.ID, "downloads")
		for _, row := range h {
			if row.Name == "lee-check.invalid" && row.Stamp != "" {
				historyOK = true
			}
		}
		for _, row := range d {
			if row.Name == "lee-activity.txt" && row.Stamp != "" {
				downloadsOK = true
			}
		}
		raw, _ := os.ReadFile(filepath.Join(downloads, "lee-activity.txt"))
		fileOK = string(raw) == "Lee-Sandbox-Activity"
		if historyOK && downloadsOK && fileOK {
			break
		}
		time.Sleep(time.Second)
	}
	t.Logf("history=%t downloads=%t file=%t historyErr=%v downloadErr=%v", historyOK, downloadsOK, fileOK, he, de)
	if !historyOK || !downloadsOK || !fileOK {
		t.FailNow()
	}
	for _, kind := range []string{"history", "downloads"} {
		peer, e := s.browserActivity(ctx, other.ID, kind)
		r34must(t, e)
		if len(peer) != 0 {
			t.Fatal("peer contaminated")
		}
	}
	if strings.Contains(h[0].Name, "?") || filepath.IsAbs(d[0].Name) {
		t.Fatal("sensitive path")
	}
	report, e := s.GetBookmarks(sb.ID)
	r34must(t, e)
	if report.Count != 1 || report.Bookmarks[0].URL != "http://lee-check.invalid/route?test=1" {
		t.Fatal("bookmark readback")
	}
	t.Log("other sandbox empty, URL parameters and file path omitted, bookmarks still readable")
}
