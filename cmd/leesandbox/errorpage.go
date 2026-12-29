package main

import (
	"fmt"
	"html"
	"net/http"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// errorPage is the page the window shows when the host service could not be
// opened: what went wrong and what to do, in the workbench's own look.
func errorPage(err error) http.Handler {
	page := `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lee Sandbox</title>
<style>
:root { color-scheme: light dark; --bg: #f4f5f7; --panel: #ffffff; --line: #e2e4e8; --text: #1f2329; --muted: #6b7280; --err: #dc2626; }
@media (prefers-color-scheme: dark) { :root { --bg: #111418; --panel: #1a1f26; --line: #2b323c; --text: #e6e8eb; --muted: #98a1ad; --err: #f87171; } }
body { margin: 0; height: 100vh; display: flex; align-items: center; justify-content: center; background: var(--bg); color: var(--text);
  font: 13px/1.5 -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", "Noto Sans SC", sans-serif; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 22px 26px; width: min(640px, 90vw); box-shadow: 0 1px 2px rgba(0,0,0,.06), 0 4px 16px rgba(0,0,0,.06); }
h1 { font-size: 16px; margin: 0 0 10px; }
p { margin: 0 0 8px; }
pre { margin: 0; padding: 10px 12px; border-radius: 6px; background: var(--bg); color: var(--err); white-space: pre-wrap; word-break: break-all; font: 12px/1.5 ui-monospace, Consolas, monospace; }
.muted { color: var(--muted); }
</style>
</head>
<body>
<div class="card">
<h1>Lee Sandbox 无法启动</h1>
<p>宿主服务没有打开，工作台暂不可用：</p>
<pre>` + html.EscapeString(err.Error()) + `</pre>
<p class="muted">请确认 WSL2 已启用（在管理员终端运行 <code>wsl --install</code> 后重启），然后重新打开 Lee Sandbox。</p>
<p class="muted">` + fmt.Sprintf("数据目录：%s", html.EscapeString(dataRoot())) + `</p>
</div>
</body>
</html>`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(page))
	})
}

// dataRoot is the Local data root, for the message.
func dataRoot() string {
	paths, err := sbx.DefaultPaths()
	if err != nil {
		return ""
	}
	return paths.Local
}
