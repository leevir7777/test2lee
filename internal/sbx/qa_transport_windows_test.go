//go:build windows

package sbx

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"golang.org/x/net/proxy"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalTransportComparison(t *testing.T) {
	store, root := os.Getenv("LEE_QA_READONLY_STATE"), os.Getenv("LEE_TEST_RUNTIME_BIN")
	if store == "" || root == "" {
		t.Skip("needs explicit QA database and runtime")
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(store)+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		t.Fatal("read-only state")
	}
	defer db.Close()
	rows, err := db.Query("SELECT node_link FROM custom_egresses ORDER BY created_at LIMIT 8")
	if err != nil {
		t.Fatal("read-only routes")
	}
	defer rows.Close()
	var links []string
	for rows.Next() {
		var link string
		if rows.Scan(&link) != nil {
			t.Fatal("scan")
		}
		links = append(links, link)
	}
	if rows.Err() != nil {
		t.Fatal("read routes")
	}
	for k, link := range links {
		k, link := k, link
		t.Run(fmt.Sprintf("line-%d", k+1), func(t *testing.T) {
			t.Parallel()
			u, e := url.Parse(link)
			if e != nil || u.Scheme != "vless" {
				t.Skip("VLESS only")
			}
			q := u.Query()
			out, e := vlessOutbound(link)
			if e != nil {
				t.Fatal("parse failed")
			}
			isDomain := net.ParseIP(u.Hostname()) == nil
			t.Logf("line %d: domain=%v pqv=%v", k+1, isDomain, q.Get("pqv") != "")
			var wg sync.WaitGroup
			var verified atomic.Int32
			if isDomain {
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
				cancel()
				v4, v6, synthetic := 0, 0, false
				for _, i := range ips {
					if a := i.IP.To4(); a != nil {
						v4++
						synthetic = synthetic || (a[0] == 198 && (a[1] == 18 || a[1] == 19)) || i.IP.IsPrivate() || i.IP.IsLoopback()
					} else {
						v6++
					}
				}
				t.Logf("line %d node DNS: v4=%d v6=%d non-public=%v lookup_error=%v", k+1, v4, v6, synthetic, err != nil)
				if !synthetic && len(ips) > 0 {
					c, err := net.DialTimeout("tcp", net.JoinHostPort(ips[0].IP.String(), u.Port()), 4*time.Second)
					t.Logf("line %d first public address tcp=%v", k+1, err == nil)
					if c != nil {
						c.Close()
					}
				}
			}
			run := func(mode string, port int, payload []byte, core string) bool {
				dir := t.TempDir()
				args := []string{"run", "-c", "stdin:"}
				if core == "mihomo" {
					args = []string{"-d", dir, "-f", "-"}
				}
				var log proxyDiagnosticBuffer
				proc, err := startEgressProcess(t.Context(), filepath.Join(root, core+"-windows-amd64.exe"), dir, args, payload, &log)
				if err != nil {
					t.Error("start")
					return false
				}
				t.Cleanup(func() {
					proc.stop()
					s := strings.ToLower(log.String())
					for _, part := range []string{"failed to lookup", "failed to dial", "failed to connect", "failed to process", "i/o timeout", "no such host", "network is unreachable", "connection reset", "connection refused", "context deadline", "tls handshake timeout", "failed to find", "invalid", "reality: processed invalid", "failed to query", "dns error", "failed to resolve", "unexpected eof"} {
						if strings.Contains(s, part) {
							t.Logf("line %d %s core result %s (%d)", k+1, mode, part, strings.Count(s, part))
						}
					}
				})
				addr := "127.0.0.1:" + strconv.Itoa(port)
				if proc.ready(t.Context(), port, 6*time.Second) != nil {
					t.Errorf("line %d %s listener not ready", k+1, mode)
					return false
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					for _, target := range []string{"https://www.cloudflare.com/cdn-cgi/trace", "https://claude.ai/", "https://api.anthropic.com/v1/messages"} {
						u, _ := url.Parse(target)
						d, _ := proxy.SOCKS5("tcp", addr, nil, &net.Dialer{Timeout: 5 * time.Second})
						tr := &http.Transport{DialContext: d.(proxy.ContextDialer).DialContext, TLSHandshakeTimeout: 10 * time.Second, DisableKeepAlives: true}
						client := &http.Client{Transport: tr, Timeout: 14 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
						start := time.Now()
						r, e := client.Get(target)
						code := 0
						state := "unavailable"
						region := "--"
						tls := false
						if e != nil {
							for _, what := range []string{"socks connect", "SOCKS", "TLS handshake timeout", "deadline exceeded", "EOF", "refused", "reset", "x509", "timeout", "unreachable"} {
								if strings.Contains(e.Error(), what) {
									state = what
									break
								}
							}
						} else {
							code = r.StatusCode
							tls = r.TLS != nil && len(r.TLS.VerifiedChains) > 0
							state = "HTTP"
							if r.Header.Get("cf-mitigated") == "challenge" {
								state = "challenge"
							}
							if u.Hostname() == "www.cloudflare.com" {
								buf, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
								for _, line := range strings.Split(string(buf), "\n") {
									if len(line) == 6 && strings.HasPrefix(line, "loc=") {
										region = line[4:]
									}
								}
							}
							r.Body.Close()
						}
						if mode == "Mihomo+Xray" && tls && code > 0 && code < 500 {
							verified.Add(1)
						}
						t.Logf("line %d %s %s state=%s verified_tls=%v http=%d region=%s in=%dms", k+1, mode, u.Hostname(), state, tls, code, region, time.Since(start).Milliseconds())
					}
				}()
				return true
			}
			xp, _ := FreePort()
			payload := renderXrayConfig(xp, out)
			payload = bytes.Replace(payload, []byte("\"warning\""), []byte("\"debug\""), 1)
			if !run("Xray", xp, payload, "xray") {
				return
			}
			startMH := func(tag string, node map[string]any) {
				p, _ := FreePort()
				node["name"] = "proxy-out"
				raw, _ := json.Marshal(map[string]any{"log-level": "warning", "socks-port": p, "allow-lan": false, "bind-address": "127.0.0.1", "proxies": []any{node}, "rules": []string{"MATCH,proxy-out"}})
				run(tag, p, raw, "mihomo")
			}
			startMH("Mihomo+Xray", map[string]any{"type": "socks5", "server": "127.0.0.1", "port": xp})
			if isDomain && os.Getenv("LEE_DOH_COMPARE") == "1" {
				hc := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				req, _ := http.NewRequest("GET", "https://1.1.1.1/dns-query?name="+url.QueryEscape(u.Hostname())+"&type=A", nil)
				req.Header.Set("Accept", "application/dns-json")
				if reply, e := hc.Do(req); e == nil {
					var m struct {
						Answer []struct {
							Type int
							Data string
						}
					}
					json.NewDecoder(io.LimitReader(reply.Body, 32768)).Decode(&m)
					reply.Body.Close()
					for _, a := range m.Answer {
						ip := net.ParseIP(a.Data)
						if a.Type != 1 || ip.To4() == nil || ip.IsPrivate() || !ip.IsGlobalUnicast() || strings.HasPrefix(a.Data, "198.18.") || strings.HasPrefix(a.Data, "198.19.") {
							continue
						}
						if target, err := vlessOutbound(link); err == nil {
							target["settings"].(map[string]any)["address"] = ip.String()
							p, _ := FreePort()
							run("Xray-DoH-A", p, renderXrayConfig(p, target), "xray")
						}
						break
					}
				}
			}
			if q.Get("pqv") == "" {
				if cfg, ok := egressClashProxy(&Egress{ID: "local", NodeLink: link}); ok {
					startMH("Mihomo", cfg)
				}
			}
			wg.Wait()
			if verified.Load() == 0 {
				t.Error("no verified TLS response from the combined transport")
			}
		})
	}
}
