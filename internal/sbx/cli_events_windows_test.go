package sbx

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestCLI68EventCorrelation(t *testing.T) {
	start := time.Date(2026, 12, 28, 13, 12, 43, 0, time.UTC)
	w := cliDropWindow{"172.24.115.233", "172.24.112.1", 52136, start, start.Add(3 * time.Second)}
	const event = `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>5152</EventID><TimeCreated SystemTime="2026-12-28T13:12:44.0210700Z"/></System>
	<EventData><Data Name="Protocol">6</Data><Data Name="Application">private.exe</Data>
	<Data Name="SourceAddress">172.24.115.233</Data><Data Name="DestAddress">172.24.112.1</Data>
	<Data Name="DestPort">52136</Data><Data Name="FilterOrigin">private-rule</Data></EventData></Event>`
	for _, id := range []string{"5152", "5157"} {
		result := w.parse(strings.Replace(event, "5152", id, 1))
		if !result.matched || !strings.Contains(result.text, id) || strings.Contains(result.text, "private") {
			t.Fatal("incorrect event correlation or unredacted output", id)
		}
	}
	for old, newText := range map[string]string{
		"13:12:44": "13:12:42", "44.021": "46.102", "52136": "52135", ">6<": ">17<", "5152": "5156", "115.233": "115.234", "112.1": "112.2", "Security-Auditing": "Other", "</EventData>": "<Data Name=\"Protocol\">6</Data></EventData>",
	} {
		if w.parse(strings.Replace(event, old, newText, 1)).matched {
			t.Fatal("accepted unrelated or ambiguous event", old)
		}
	}
	if w.query() == "" {
		t.Fatal("valid window rejected")
	}
	for _, invalid := range []string{"", "127.0.0.1", "8.8.8.8", "172.24.112.1", "172.24.115.233' or *"} {
		w.source = invalid
		if w.query() != "" {
			t.Fatal("unsafe query", invalid)
		}
	}
}

func TestCLI68PolicyReason(t *testing.T) {
	g := fixtureGrant67()
	for code, want := range map[string]string{
		"inventory:ActiveStore:denied": "拒绝", "inventory:Application:missing": "未返回",
		"inventory:ProtocolPort:identity": "标识", "inventory:Address:multiple": "数量",
		"inventory:blocks:read": "无法读取", "exists": "已有", "provider": "无法连接", "policy": "不允许",
	} {
		grant, msg := cliEvaluatePolicy(g, code)
		if grant != nil || !strings.Contains(msg, want) {
			t.Fatal(code, msg)
		}
	}
	grant, _ := cliEvaluatePolicy(g, "eligible:private")
	if grant == nil || grant.profiles != "private" || grant.guest != g.guest || grant.port != g.port {
		t.Fatal("profile or target changed")
	}
}

func TestLiveCLI68EventReader(t *testing.T) {
	if os.Getenv("LEE_QA_CLI68_EVENTS") != "readonly" {
		t.Skip("read-only local audit query")
	}
	end := time.Now()
	e := cliDropEvidence(t.Context(), "172.24.115.233", GuestProxySpec{Host: "172.24.112.1", Port: 52136}, end.Add(-3*time.Second), end)
	t.Log(e.text)
	if !strings.Contains(e.text, "无权") && !strings.Contains(e.text, "未查到") && !e.matched {
		t.Fatal("unexpected audit provider result")
	}
	t.Log(cliPolicy2Summary(t.Context()), cliHyperVSummary(t.Context()))
}
