package sbx

import (
	"bytes"
	"context"
	"github.com/leevir7777/Lee-sandbox/internal/managedproxy"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testURI27 = "vless://00000000-0000-4000-8000-000000000001@test.invalid:443?"

func TestShareContract27Reject(t *testing.T) {
	for name, q := range map[string]string{
		"duplicate_tls":            "security=tls&security=none",
		"duplicate_port_option":    "type=ws&type=tcp",
		"encoded_collision":        "type=ws&t%79pe=grpc",
		"alias_conflict":           "security=tls&peer=other.invalid&sni=app.invalid",
		"invalid_escape":           "security=tls&path=%zz",
		"duplicate_path":           "type=ws&path=%2Fx&path=%2Fy",
		"duplicate_id":             "security=reality&pbk=redacted&sid=01&sid=02",
		"encoded_password":         "security=none&encryption=none&encryption=bad",
		"raw_key_without_security": "security=none&pbk=redacted",
		"old_h2":                   "type=h2&security=tls&host=app.invalid&path=%2Fdocs",
		"old_http":                 "type=http&security=tls",
		"unknown_type":             "type=unsupported",
	} {
		t.Run(name, func(t *testing.T) {
			raw := testURI27 + q + "#secret-label"
			_, a := NewEgress("", raw)
			_, _, b := ParseVLESSLink(raw)
			_, c := vlessOutbound(raw)
			for _, err := range []error{a, b, c} {
				if err == nil {
					t.Error("inconsistent import and launch acceptance")
					continue
				}
				if strings.Contains(err.Error(), "redacted") || strings.Contains(err.Error(), "secret-label") || strings.Contains(err.Error(), "@") {
					t.Error("raw import material in diagnostic")
				}
			}
			cs, err := parseCandidates(raw + "\n" + testURI27 + "security=tls#normal")
			if err != nil || len(cs) != 2 || cs[0].OK || cs[0].Text != "" || !cs[1].OK {
				t.Error("batch must preserve next valid row and reject this one")
			}
		})
	}
}

func TestShareContract27Valid(t *testing.T) {
	for _, network := range []string{"tcp", "raw", "ws", "httpupgrade", "grpc"} {
		t.Run(network, func(t *testing.T) {
			q := "type=" + network + "&security=tls&peer=app.invalid"
			if network == "ws" || network == "httpupgrade" {
				q += "&host=web.invalid&path=%2Fdoc%3Fx%3D1%26lang%3Dja"
			}
			if network == "grpc" {
				q += "&serviceName=service"
			}
			link := testURI27 + q + "#Test"
			eg, err := NewEgress("", link)
			if err != nil || eg.NodeLink != link {
				t.Fatal("input rejected or rewritten")
			}
			cfg, _, err := ParseVLESSLink(link)
			if err != nil || cfg["tls"].(map[string]any)["server_name"] != "app.invalid" {
				t.Fatal("legacy export lost peer")
			}
			nodes, err := managedproxy.Parse([]byte(link+"\n"), "test")
			if err != nil || len(nodes) != 1 || nodes[0].Config["servername"] != "app.invalid" {
				t.Fatal("selector lost peer")
			}
			ob, err := vlessOutbound(link)
			if err != nil {
				t.Fatal("render failed")
			}
			ss := ob["streamSettings"].(map[string]any)
			want := network
			if want == "raw" {
				want = "tcp"
			}
			if ss["network"] != want || ss["tlsSettings"].(map[string]any)["serverName"] != "app.invalid" {
				t.Fatal("outbound mismatch")
			}
			if network == "httpupgrade" || network == "ws" {
				opts := ss[network+"Settings"].(map[string]any)
				if opts["path"] != "/doc?x=1&lang=ja" {
					t.Fatal("query escaping changed")
				}
				if network == "httpupgrade" && (opts["host"] != "web.invalid" || nodes[0].Config["ws-opts"].(map[string]any)["v2ray-http-upgrade"] != true) {
					t.Fatal("upgrade mismatch")
				}
			}
			if network == "grpc" && ss["grpcSettings"].(map[string]any)["serviceName"] != "service" {
				t.Fatal("missing grpc service")
			}
			if os.Getenv("LEE_CHECK_CORE27") != "1" {
				return
			}
			core := filepath.Join(os.Getenv("LEE_TEST_RUNTIME_BIN"), "xray-windows-amd64.exe")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, core, "run", "-test", "-c", "stdin:")
			cmd.Stdin = bytes.NewReader(renderXrayConfig(20412, ob))
			if cmd.Run() != nil {
				t.Fatal("bundled core rejected configuration")
			}
			t.Log("bundled runtime configuration accepted")
		})
	}
}
