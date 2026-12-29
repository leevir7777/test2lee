//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEngineInventorySelectionAndProtection(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("inventory")
	r34must(t, s.Store.CreateSandbox(sb))
	const provider = "fingerprint-chromium"
	folder := func(version string) string { return filepath.Join(s.Paths.BrowserEnginesDir(), provider, version) }
	add := func(v string) string {
		dir := folder(v)
		r34must(t, os.MkdirAll(dir, 0700))
		path := filepath.Join(dir, "chrome.exe")
		r34must(t, os.WriteFile(path, []byte("fixture"), 0600))
		return path
	}
	old := add("99.0.1.9")
	add("100.0.1.9")
	latest := add("100.0.1.10")
	list, err := ListEngines(s.Paths)
	r34must(t, err)
	if len(list) != 3 || list[0].Exe != latest || list[2].Exe != old || list[0].ID != "engine:fingerprint-chromium:100.0.1.10" {
		t.Fatal("inventory order/identity")
	}
	preferred, err := FindEngine(s.Paths)
	r34must(t, err)
	if preferred.Exe != latest {
		t.Fatal("wrong default")
	}
	r34must(t, s.Store.SetSetting(prefsKey, `{"default_engine_version":"99.0.1.9"}`))
	preferred, err = s.selectedEngine(sb)
	r34must(t, err)
	if preferred.Exe != old {
		t.Fatal("default preference")
	}
	_, err = s.SelectEngine(sb.ID, provider, "100.0.1.10")
	r34must(t, err)
	if s.DeleteEnvAsset(list[0].ID) == nil || s.DeleteEnvAsset(list[2].ID) == nil {
		t.Fatal("referenced version deleted")
	}
	r34must(t, s.DeleteEnvAsset(list[1].ID))
	if _, err := os.Stat(folder("100.0.1.9")); !os.IsNotExist(err) {
		t.Fatal("unreferenced version still present")
	}
	outside := filepath.Join(t.TempDir(), "chrome.exe")
	r34must(t, os.WriteFile(outside, []byte("not an installed engine"), 0600))
	entry := list[0]
	entry.Exe = outside
	data, err := json.Marshal(entry)
	r34must(t, err)
	r34must(t, s.Store.SetSetting(engineKey(sb.ID), string(data)))
	resolved, err := s.selectedEngine(sb)
	r34must(t, err)
	if resolved.Exe != latest {
		t.Fatal("trusted stale executable path")
	}
	r34must(t, os.Remove(latest))
	if _, err := s.selectedEngine(sb); err == nil {
		t.Fatal("silently changed versions")
	}
	report, err := s.Engines(sb.ID)
	r34must(t, err)
	if report.SelectionError == "" || report.Version != "" {
		t.Fatal("missing selection not visible")
	}
	_, err = s.SelectEngine(sb.ID, provider, "99.0.1.9")
	r34must(t, err)
	add("100.0.1.10")
	r34must(t, os.WriteFile(filepath.Join(folder("100.0.1.10"), "chrome.engine.exe"), []byte("foreign"), 0600))
	if s.DeleteEnvAsset(list[0].ID) == nil {
		t.Fatal("foreign content removed")
	}
	if _, err := os.Stat(latest); err != nil {
		t.Fatal("mixed directory was touched")
	}
}

func TestEngineActualSwitchWindows(t *testing.T) {
	normal, alternate := os.Getenv("LEE_SANDBOX_TEST_BROWSER"), os.Getenv("LEE_QA_SECOND_BROWSER")
	if normal == "" || alternate == "" {
		t.Skip("two explicit standalone builds required")
	}
	if browserBinary(normal) == "" || browserBinary(alternate) == "" || sameBrowserProfilePath(normal, alternate) {
		t.Fatal("invalid fixture")
	}
	s := newV030Service(t)
	sb := NewSandbox("engine-test")
	sb.FingerprintSeed = "1248"
	sb.Locale = "zh_CN.UTF-8"
	other := NewSandbox("other")
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, s.Store.CreateSandbox(other))
	const first = "148.0.7778.215"
	const second = "159.0.8154.112"
	const provider = "fingerprint-chromium"
	r34must(t, installEngine(s.Paths, filepath.Dir(normal), first))
	r34must(t, installEngine(s.Paths, filepath.Dir(alternate), second))
	_, e := s.SelectEngine(other.ID, provider, first)
	r34must(t, e)
	work := s.Paths.BrowserDir(sb.ID)
	r34must(t, os.MkdirAll(work, 0700))
	r34must(t, InstallExtensions(work))
	profile := browserProfileDir(s.Paths, sb.ID)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, e)
	defer ln.Close()
	target := &routeObserver{site: "<title>Lee Sandbox version test</title>isolated"}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go target.accept(c)
		}
	}()
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, version := range []string{first, second, first} {
		func() {
			rep, e := s.SelectEngine(sb.ID, provider, version)
			r34must(t, e)
			if rep.Version != version || len(rep.Engines) != 2 {
				t.Fatal("wrong selection")
			}
			engine, e := s.selectedEngine(sb)
			r34must(t, e)
			fixed, e := s.selectedEngine(other)
			r34must(t, e)
			if fixed.Version != first {
				t.Fatal("other sandbox changed")
			}
			dbg, e := FreePort()
			r34must(t, e)
			ports := Ports{BrowserSocks: ln.Addr().(*net.TCPAddr).Port, Debug: dbg}
			lang, accepted := browserLanguage(sb.Locale)
			args := buildFingerprintArgs(work, profile, dbg, "socks5://"+ln.Addr().String(), sb.FingerprintSeed, engine, lang, accepted, sb.Timezone)
			args = append(args[:len(args)-len(LaunchURLs)], "http://lee-check.invalid/route?version="+version)
			hits := target.hit.Load()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			b, e := LaunchBrowser(ctx, engine, args, ports, work)
			r34must(t, e)
			defer func() { b.Stop(); time.Sleep(time.Second) }()
			pid := b.cmd.Process.Pid
			if !sameBrowserProfilePath(processExecutablePath(pid), engine.Exe) || strings.Contains(rc7ProcessCommandLine(pid), "host-resolver-rules") || !processMatchesProfile(pid, profile) {
				t.Fatal("unexpected launch")
			}
			get := func(endpoint string, data any) bool {
				response, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/%s", dbg, endpoint))
				if err != nil {
					return false
				}
				defer response.Body.Close()
				return response.StatusCode == 200 && json.NewDecoder(response.Body).Decode(data) == nil
			}
			var product struct{ Browser string }
			var pages []struct{ Title, URL, Type string }
			verified := false
			for !verified && ctx.Err() == nil {
				if get("version", &product) && get("list", &pages) {
					for _, page := range pages {
						if page.Type != "page" {
							continue
						}
						if strings.Contains(page.Title, "Code Sandbox") || strings.Contains(page.URL, "codesandbox-launcher") {
							t.Fatal("external launcher")
						}
						if strings.HasSuffix(page.URL, "/route?version="+version) && page.Title == "Lee Sandbox version test" && target.hit.Load() > hits {
							verified = true
						}
					}
				}
				if !verified {
					time.Sleep(200 * time.Millisecond)
				}
			}
			if !verified || !strings.HasSuffix(product.Browser, "/"+version) {
				t.Fatalf("reported=%s expected=%s routed=%t", product.Browser, version, verified)
			}
			next := first
			if version == first {
				next = second
			}
			if _, e = s.SelectEngine(sb.ID, provider, next); e == nil {
				t.Fatal("running browser switch accepted")
			}
			check, e := s.selectedEngine(sb)
			r34must(t, e)
			if check.Version != version {
				t.Fatal("changed while running")
			}
			t.Logf("selected=%s reported=%s isolated_profile=true controlled_SOCKS_page=true running_switch_blocked=true peer=%s", version, product.Browser, fixed.Version)
		}()
	}
}
func TestEngineRouteReportLive(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 {
		t.Skip("two opt-in running sandboxes")
	}
	svc, e := OpenWorker()
	if e != nil {
		t.Fatal("local state")
	}
	defer svc.Close()
	for i, id := range ids {
		report, e := svc.Engines(id)
		if e != nil {
			t.Fatal("engine lookup failed")
		}
		primary, helper := report.ProxyKernel, report.Transport
		if helper == nil {
			t.Fatal("no VLESS component")
		}
		t.Logf("instance=%d primary=%s %s %s helper=%s %s %s browser=%s legacy_log=%t", i+1, primary.Name, primary.Version, primary.State, helper.Name, helper.Version, helper.State, report.Version, helper.LegacyAccessLog)
		if primary.Name != "Mihomo" || primary.State != "running" || helper.Name != "Xray" || helper.State != "running" || primary.Version == "" || helper.Version == "" {
			t.Error("could not verify actual running binaries")
		}
	}
}
