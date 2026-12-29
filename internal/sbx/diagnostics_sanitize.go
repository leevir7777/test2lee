package sbx

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// B04: 诊断包隐私白名单与原子导出。
//
// 旧实现把 operations/notices/prefs 原样写入 ZIP，而这些结构的自由文本字段
// （error/detail/title/body/command/output）可能包含用户提示词、命令、代理
// URL userinfo、token 等。这里只导出明确的结构化字段，逐文件在内存计算摘要，
// ZIP 先写临时文件，校验成功后才原子发布，任一
// 写失败都返回错误且不把操作标记为成功。

var (
	reShareURI     = regexp.MustCompile(`(?i)\b(?:vless|vmess|trojan(?:-go)?|ssr?|hysteria2?|hy2|tuic|anytls|wireguard)(?:://|:\\/\\/|%3a%2f%2f)[^\s"'<>，。；）]+`)
	reBearer       = regexp.MustCompile(`(?i)\bbearer[ \t]+[A-Za-z0-9._~+/=\-]{8,}`)
	reAuthHeader   = regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization[ \t]*[:=][ \t]*)(?:basic|bearer)[ \t]+[^\s"';,]+`)
	reCookieHeader = regexp.MustCompile(`(?i)(\b(?:set-)?cookie[ \t]*:[ \t]*)[^\r\n]+`)
	reJWT          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	reURLUser      = regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)[^/\s?#"']+@`)
	reKeyToken     = regexp.MustCompile(`(?i)\b(?:(?:sk|pk|rk)-|(?:ghp|gho|ghu|ghs|github_pat)[_-])[A-Za-z0-9_\-]{12,}`)
	reKVSecret     = regexp.MustCompile(`(?i)(\b(?:[a-z0-9]+[_-])*(?:access[_-]?token|refresh[_-]?token|api[_-]?key|secret|password|passwd|pwd|token|authorization|cookie|private[_-]?key)["']?[ \t]*[:=][ \t]*)(?:"(?:\\.|[^"\\\r\n])*(?:"|$)|'(?:\\.|[^'\\\r\n])*(?:'|$)|[^\s"';,}&]+)`)
	reHomeWin      = regexp.MustCompile(`(?i)([a-z]:\\Users\\)[^\\/]+`)
	reHomeNix      = regexp.MustCompile(`(/home/)[^/]+`)
	reHomeMnt      = regexp.MustCompile(`(?i)(/mnt/[a-z]/Users/)[^/]+`)
)

// redactCredentials runs only on diagnostic and presentation text. Keep
// useful file paths, normal URLs and command text intact on local surfaces.
func redactCredentials(in string) string {
	if in == "" {
		return in
	}
	// A single task list can contain several MiB of ordinary terminal
	// output. Skip each regex unless its required literal is present.
	lower := strings.ToLower(in)
	has := func(parts ...string) bool {
		for _, p := range parts {
			if strings.Contains(lower, p) {
				return true
			}
		}
		return false
	}
	out := in
	if has("://", `:\/\/`, "%3a%2f%2f") {
		out = reShareURI.ReplaceAllString(out, "[REDACTED_LINK]")
		if strings.Contains(out, "@") {
			out = reURLUser.ReplaceAllString(out, "${1}[REDACTED]@")
		}
	}
	if has("authorization") {
		out = reAuthHeader.ReplaceAllString(out, "${1}[REDACTED]")
	}
	if has("cookie") {
		out = reCookieHeader.ReplaceAllString(out, "${1}[REDACTED]")
	}
	if has("bearer") {
		out = reBearer.ReplaceAllString(out, "Bearer [REDACTED]")
	}
	if strings.Contains(out, "eyJ") {
		out = reJWT.ReplaceAllString(out, "[REDACTED_JWT]")
	}
	if has("sk-", "pk-", "rk-", "ghp", "gho", "ghu", "ghs", "github_pat") {
		out = reKeyToken.ReplaceAllString(out, "[REDACTED_TOKEN]")
	}
	if strings.ContainsAny(in, ":=") && has("token", "key", "pass", "pwd", "secret", "authorization", "cookie") {
		out = reKVSecret.ReplaceAllString(out, "${1}[REDACTED]")
	}
	return out
}

// CleanStartupMessage shares the diagnostic redactor with the native
// logger. Do not write or display an unfiltered task or connection error.
func CleanStartupMessage(in string) string {
	if len(in) > 64<<10 || strings.Contains(strings.ToUpper(in), "PRIVATE KEY-----") {
		return "[omitted]"
	}
	return redactSecretText(in)
}

func redactSecretText(in string) string {
	out := redactCredentials(in)
	out = reHomeWin.ReplaceAllString(out, "${1}~")
	out = reHomeNix.ReplaceAllString(out, "${1}~")
	out = reHomeMnt.ReplaceAllString(out, "${1}~")
	return out
}

// DiagnosticsFile 是 ZIP 内一个文件的清单摘要。
type DiagnosticsFile struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// DiagnosticsManifest 记录导出包内每个载荷文件的字节数与摘要。清单自身的
// 摘要通过 ZIP 旁挂的 .manifest.json 提供（清单不能在写入前对自身求摘要）。
type DiagnosticsManifest struct {
	GeneratedAt string            `json:"generated_at"`
	Version     string            `json:"version"`
	FileCount   int               `json:"file_count"`
	Files       []DiagnosticsFile `json:"files"`
}

// safeOperation 只保留排障所需的结构化字段；title/detail/error 等自由文本
// 可能含命令、提示词或机密，默认不导出。
type safeOperation struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Target     string `json:"target,omitempty"`
	Status     string `json:"status"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
}

// safeNotice 不导出 title/body/message：通知正文可能来自用户提示词。
type safeNotice struct {
	ID        string `json:"id"`
	Level     string `json:"level"`
	CreatedAt string `json:"created_at"`
	SandboxID string `json:"sandbox_id,omitempty"`
	Read      bool   `json:"read"`
}

// Commands, output, paths and session identifiers are not needed for triage.
type safeTask struct {
	ID          string `json:"id"`
	SandboxID   string `json:"sandbox_id"`
	Kind        string `json:"kind"`
	Status      string `json:"status"`
	ExitCode    int    `json:"exit_code"`
	StartedAt   string `json:"started_at"`
	CreatedAt   string `json:"created_at"`
	EndedAt     string `json:"ended_at,omitempty"`
	OutputBytes int64  `json:"output_bytes"`
}

func toSafeOperations(ops []Operation) []safeOperation {
	out := make([]safeOperation, 0, len(ops))
	for _, o := range ops {
		out = append(out, safeOperation{
			ID: o.ID, Kind: o.Kind, Target: "",
			Status: o.Status, StartedAt: o.StartedAt, FinishedAt: o.FinishedAt,
		})
	}
	return out
}

func toSafeNotices(ns []Notice) []safeNotice {
	out := make([]safeNotice, 0, len(ns))
	for _, n := range ns {
		out = append(out, safeNotice{
			ID: n.ID, Level: n.Level, CreatedAt: n.CreatedAt,
			SandboxID: n.SandboxID, Read: n.Read,
		})
	}
	return out
}

func toSafeTasks(ts []AITask) []safeTask {
	out := make([]safeTask, 0, len(ts))
	for _, t := range ts {
		out = append(out, safeTask{
			ID: t.ID, SandboxID: t.SandboxID, Kind: t.Kind, Status: t.Status,
			ExitCode:  t.ExitCode,
			StartedAt: t.StartedAt, CreatedAt: t.CreatedAt, EndedAt: t.EndedAt,
			OutputBytes: t.OutputBytes,
		})
	}
	return out
}

// sanitizedReport 把完整诊断报告转成脱敏 JSON 树（根目录等绝对路径中的
// 用户名会被替换），不保留任何机密键。
func sanitizedReport(rep DiagnosticsReport) any {
	// Omit user names, paths, last errors and suggestions from exported files.
	counts := map[string]int{}
	for _, sb := range rep.Sandboxes {
		counts[string(sb.Status)]++
	}
	components := make([]map[string]string, 0, len(rep.Components))
	for _, c := range rep.Components {
		components = append(components, map[string]string{"name": c.Name, "status": c.Status})
	}
	return map[string]any{"generated_at": rep.GeneratedAt, "version": rep.Version, "os": rep.OS, "components": components, "sandbox_counts": counts, "suggestion_count": len(rep.Suggestions)}
}

// buildSafeDiagnosticPayload 汇总默认导出的白名单数据。
func buildSafeDiagnosticPayload(ops []Operation, notices []Notice, tasks []AITask, prefs *Prefs, rep DiagnosticsReport) map[string]any {
	payload := map[string]any{
		"generated_at": now(),
		"version":      BuildVersion,
		"report":       sanitizedReport(rep),
		"operations":   toSafeOperations(ops),
		"notices":      toSafeNotices(notices),
		"tasks":        toSafeTasks(tasks),
	}
	if prefs != nil {
		// Never copy arbitrary saved strings (including the engine version)
		// or future preference fields into a shareable report by default.
		p := map[string]any{
			"launch_at_login":     prefs.LaunchAtLogin,
			"confirm_destructive": prefs.ConfirmDestructive,
		}
		switch prefs.CloseBehavior {
		case "ask", "tray", "exit":
			p["close_behavior"] = prefs.CloseBehavior
		}
		switch prefs.Language {
		case "zh-CN", "en-US":
			p["language"] = prefs.Language
		}
		switch prefs.Theme {
		case "light", "dark", "auto":
			p["theme"] = prefs.Theme
		}
		payload["prefs"] = p
	}
	return payload
}

// exportDiagnosticsSafe 是 B04 的真实导出实现：
//  1. 仅收集白名单结构化字段；
//  2. 在内存中逐项计算 sha256，不落地额外的 JSON 副本；
//  3. 生成清单后打包 ZIP，ZIP 与旁挂清单都校验通过才原子发布；
//  4. 任何失败清理暂存并返回错误，调用方不得标记成功。
func (s *Service) exportDiagnosticsSafe(ctx context.Context) (string, DiagnosticsReport, error) {
	return s.writeDiagnosticBundle(s.Diagnostics(ctx))
}

// Collection is separate so archive validation never needs a live guest.
func (s *Service) writeDiagnosticBundle(rep DiagnosticsReport) (string, DiagnosticsReport, error) {
	op := s.BeginOp("diagnostics-export", "", "导出脱敏诊断包")

	dir := filepath.Join(s.Paths.Local, "diagnostics")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.FinishOp(op, err, "")
		return "", rep, fmt.Errorf("创建诊断目录失败：%w", err)
	}

	ops := s.Operations()
	notices := s.Notices(200)
	tasks := s.ListTasks("", false)
	prefs := s.Prefs()
	payload := buildSafeDiagnosticPayload(ops, notices, tasks, &prefs, rep)

	type payloadFile struct {
		name string
		data []byte
	}
	files := []payloadFile{
		{name: "report.json", data: mustMarshalIndent(payload["report"])},
		{name: "operations.json", data: mustMarshalIndent(payload["operations"])},
		{name: "notices.json", data: mustMarshalIndent(payload["notices"])},
		{name: "tasks.json", data: mustMarshalIndent(payload["tasks"])},
		{name: "prefs.json", data: mustMarshalIndent(payload["prefs"])},
	}

	manifest := DiagnosticsManifest{GeneratedAt: now(), Version: BuildVersion, Files: []DiagnosticsFile{}}
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		manifest.Files = append(manifest.Files, DiagnosticsFile{
			Name: f.name, Bytes: int64(len(f.data)), SHA256: hex.EncodeToString(sum[:]),
		})
	}
	manifest.FileCount = len(manifest.Files)
	manifestData := mustMarshalIndent(manifest)

	name := "lee-diagnostics-" + nowCompact() + "-" + randomHex(8) + ".zip"
	var payloadZip bytes.Buffer
	zw := zip.NewWriter(&payloadZip)
	allEntries := append([]payloadFile{}, files...)
	allEntries = append(allEntries, payloadFile{name: "diagnostics-manifest.json", data: manifestData})
	sort.Slice(allEntries, func(i, j int) bool { return allEntries[i].name < allEntries[j].name })
	for _, f := range allEntries {
		w, err := zw.Create(f.name)
		if err == nil {
			_, err = w.Write(f.data)
		}
		if err != nil {
			_ = zw.Close()
			s.FinishOp(op, err, "")
			return "", rep, err
		}
	}
	if err := zw.Close(); err != nil {
		s.FinishOp(op, err, "")
		return "", rep, err
	}
	raw := payloadZip.Bytes()
	defer clear(raw)
	if err := verifyDiagnosticZip(raw, manifest); err != nil {
		s.FinishOp(op, err, "")
		return "", rep, fmt.Errorf("诊断包校验失败：%w", err)
	}
	sum := sha256.Sum256(raw)
	side := diagnosticSidecar{DiagnosticsManifest: manifest, ZipSHA256: hex.EncodeToString(sum[:]), ZipBytes: int64(len(raw))}
	finalPath := filepath.Join(dir, name)
	sidecar := finalPath + ".manifest.json"
	// Publish the archive last so it is never offered without its manifest.
	if err := saveDiagnosticFile(sidecar, mustMarshalIndent(side)); err != nil {
		s.FinishOp(op, err, "")
		return "", rep, err
	}
	if err := saveDiagnosticFile(finalPath, raw); err != nil {
		_ = os.Remove(sidecar)
		s.FinishOp(op, err, "")
		return "", rep, err
	}
	s.FinishOp(op, nil, finalPath)
	return finalPath, rep, nil
}

func verifyDiagnosticZip(data []byte, manifest DiagnosticsManifest) error {
	if len(data) > diagnosticArchiveLimit || manifest.FileCount != 5 || len(manifest.Files) != 5 {
		return os.ErrInvalid
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	names := map[string]bool{"report.json": true, "operations.json": true, "notices.json": true, "tasks.json": true, "prefs.json": true}
	remaining := int64(diagnosticArchiveLimit)
	for _, f := range manifest.Files {
		if !names[f.Name] || f.Bytes < 0 || f.Bytes > remaining {
			return os.ErrInvalid
		}
		delete(names, f.Name)
		remaining -= f.Bytes
	}
	byName := map[string]*zip.File{}
	for _, f := range zr.File {
		if !f.Mode().IsRegular() {
			return os.ErrInvalid
		}
		if _, duplicate := byName[f.Name]; duplicate {
			return fmt.Errorf("重复的诊断文件 %s", f.Name)
		}
		byName[f.Name] = f
	}
	if len(byName) != len(manifest.Files)+1 || manifest.FileCount != len(manifest.Files) {
		return fmt.Errorf("诊断清单数量不符")
	}
	meta := byName["diagnostics-manifest.json"]
	if meta == nil {
		return fmt.Errorf("缺少诊断清单")
	}
	file, err := meta.Open()
	if err != nil {
		return err
	}
	expected := mustMarshalIndent(manifest)
	encoded, readErr := io.ReadAll(io.LimitReader(file, int64(len(expected))+1))
	file.Close()
	if readErr != nil || !bytes.Equal(encoded, expected) {
		return fmt.Errorf("诊断清单内容不符")
	}
	delete(byName, meta.Name)
	for _, want := range manifest.Files {
		f, ok := byName[want.Name]
		delete(byName, want.Name)
		if !ok {
			return fmt.Errorf("缺少文件 %s", want.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		sum := sha256.New()
		n, err := io.Copy(sum, io.LimitReader(rc, want.Bytes+1))
		rc.Close()
		if err != nil {
			return err
		}
		if n != want.Bytes {
			return fmt.Errorf("%s 大小不一致", want.Name)
		}
		if hex.EncodeToString(sum.Sum(nil)) != want.SHA256 {
			return fmt.Errorf("%s 摘要不一致", want.Name)
		}
	}
	return nil
}

func mustMarshalIndent(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte(`{"error":"marshal_failed"}`)
	}
	return append(b, '\n')
}
