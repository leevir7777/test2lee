package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	private51 = "SyntheticOnlyMarker51"
	node51    = "vless://" + private51 + "@example.invalid:443?security=reality&pbk=public#example"
	auth51    = "Proxy-Authorization: Basic " + private51
)

func checkPrivate51(t *testing.T, label, out string) {
	t.Helper()
	if strings.Contains(out, private51) {
		t.Fatalf("synthetic credential still present in %s", label)
	}
}

func TestPrivacy51Text(t *testing.T) {
	for name, input := range map[string]string{
		"node":          "节点连接失败 " + node51 + "，请检查线路",
		"escaped":       "vless:\\/\\/" + private51 + "@example.invalid",
		"encoded":       "VLESS%3A%2F%2F" + private51 + "%40example.invalid",
		"other schemes": "trojan://" + private51 + "@example.invalid ss://" + private51 + " vmess://" + private51,
		"basic":         auth51,
		"cookie":        "Cookie: lang=zh; sid=" + private51 + "\r\n",
		"kv":            "LEE_TASK_TOKEN='" + private51 + "' ANTHROPIC_API_KEY=" + private51,
		"json":          `{"password":"contains spaces ` + private51 + `","token":"` + private51 + `"}`,
		"user":          "https://" + private51 + "@example.invalid/data",
		"proxy":         "socks5://user:" + private51 + "@example.invalid:10000",
		"query":         "https://example.invalid/sub?token=" + private51 + "&lang=zh",
	} {
		t.Run(name, func(t *testing.T) {
			out := redactCredentials(input)
			checkPrivate51(t, name, out)
			if out == "" || redactCredentials(out) != out {
				t.Fatal("redaction must be stable when displayed again")
			}
		})
	}
	for _, safe := range []string{
		"启动失败，检测超时。请检查沙箱线路。",
		"cd /workspace && git status --short && echo $PWD",
		"curl -fsS https://example.invalid:8443/team/@lee?lang=zh&theme=dark#top",
		"查询 8 个 token，HTTP 429，出口尚未确认",
		`C:\Users\Demo\Documents\Lee Sandbox\build.log`,
		"ssh -F config workspace@localhost",
		"请输入 vless:// 分享链接",
	} {
		if got := redactCredentials(safe); got != safe {
			t.Errorf("changed ordinary message %q", safe)
		}
	}
}

func TestPrivacy51PublicViews(t *testing.T) {
	task := AITask{ID: "task_qa51", Title: node51, Command: "echo " + node51, Output: auth51 + "\n" + private51,
		CancelToken: private51, GuestRuntimeID: "internal-marker", KillError: node51, EventError: auth51, SessionID: node51}
	pub := task.Public()
	if task.CancelToken != private51 || task.Command != "echo "+node51 || task.Output != auth51+"\n"+private51 ||
		pub.GuestRuntimeID != "" || pub.CancelToken != "" {
		t.Fatal("public copy altered worker data or exposed identity")
	}
	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	checkPrivate51(t, "task", string(raw))
	normal := AITask{Command: "pwd && ls -la", Title: "查看工作区", Output: "构建完成\n", SessionID: "s_1"}
	if normal.Public() != normal {
		t.Fatal("normal task changed")
	}
	rec := httptest.NewRecorder()
	(&Server{}).stream(rec, httptest.NewRequest("POST", "/test", nil), func(_ context.Context, log func(string)) (map[string]any, error) {
		log("检查开始 " + node51)
		return nil, errors.New("认证失败 " + auth51)
	})
	checkPrivate51(t, "live log and error", rec.Body.String())
	if !strings.Contains(rec.Body.String(), "检查开始") || !strings.Contains(rec.Body.String(), "认证失败") {
		t.Fatal("lost error context")
	}
	checkPrivate51(t, "last error", sandboxView(&Sandbox{LastError: node51}).LastError)
}

func TestPrivacy51Journals(t *testing.T) {
	s := newFeatureService(t)
	s.Paths.Roaming = t.TempDir()
	read := func(key string) string {
		t.Helper()
		value, err := s.Store.Setting(key)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	id := s.BeginOp("check", node51, "检查 "+node51)
	s.FinishOp(id, errors.New(auth51), node51)
	s.AddNotice("error", node51, "检查失败 "+auth51, "sb_qa")
	checkPrivate51(t, "new operations", read(opJournalKey))
	checkPrivate51(t, "new notices", read(noticesKey))
	if err := s.Store.SetSetting(opJournalKey, `[{"status":"failed","error":"`+node51+`"}]`); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.SetSetting(noticesKey, `[{"title":"`+node51+`","body":"`+auth51+`"}]`); err != nil {
		t.Fatal(err)
	}
	oldOps, oldNotices := read(opJournalKey), read(noticesKey)
	if err := s.appendTaskEvent("task_qa51", "kill_failed", "failed", auth51); err != nil {
		t.Fatal(err)
	}
	oldEvents, err := os.ReadFile(s.taskEventsPath("task_qa51"))
	if err != nil {
		t.Fatal(err)
	}
	events, err := s.TaskEvents("task_qa51")
	if err != nil || len(events) != 1 {
		t.Fatal("missing event")
	}
	views, err := json.Marshal([]any{s.Operations(), s.Notices(0), events})
	if err != nil {
		t.Fatal(err)
	}
	checkPrivate51(t, "old records on read", string(views))
	currentEvents, err := os.ReadFile(s.taskEventsPath("task_qa51"))
	if err != nil || string(currentEvents) != string(oldEvents) || read(opJournalKey) != oldOps || read(noticesKey) != oldNotices {
		t.Fatal("display rewrote stored history")
	}
}

func TestPrivacy51Archive(t *testing.T) {
	s := newFeatureService(t)
	s.Paths.Roaming = t.TempDir()
	p := DefaultPrefs()
	p.DefaultEngineVersion = node51
	p.Theme = private51
	data, _ := json.Marshal(p)
	if err := s.Store.SetSetting(prefsKey, string(data)); err != nil {
		t.Fatal(err)
	}
	if err := s.updateTask(AITask{ID: "task_qa51", Kind: "shell", Status: "failed", SessionID: node51, Output: auth51}); err != nil {
		t.Fatal(err)
	}
	rep := DiagnosticsReport{Components: []DiagComponent{{Name: "QA", Status: "error", Detail: auth51}}}
	first, _, err := s.writeDiagnosticBundle(rep)
	if err != nil {
		t.Fatal(err)
	}
	again, _, err := s.writeDiagnosticBundle(rep)
	if err != nil || first == again {
		t.Fatal("successive exports collided")
	}
	files, err := os.ReadDir(filepath.Dir(first))
	if err != nil || len(files) != 4 {
		t.Fatal("expected only two archives and their checksum manifests")
	}
	for _, path := range []string{first, again} {
		reader, err := diagnosticTestZIP(t, path)
		if err != nil {
			t.Fatal(err)
		}
		if len(reader.File) != 6 {
			t.Fatal("incomplete archive")
		}
		for _, f := range reader.File {
			in, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(in)
			in.Close()
			if err != nil {
				t.Fatal(err)
			}
			checkPrivate51(t, f.Name, string(body))
			if f.Name == "tasks.json" && (!strings.Contains(string(body), "task_qa51") || strings.Contains(string(body), "session_id")) {
				t.Fatal("task projection")
			}
			if f.Name == "prefs.json" && (!strings.Contains(string(body), "zh-CN") || strings.Contains(string(body), "default_engine_version")) {
				t.Fatal("preference projection")
			}
		}
	}
}
