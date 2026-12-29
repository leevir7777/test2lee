package sbx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// Expose only fixed labels and codes. A nested error can include a local
// path, a sandbox name or a debugging URL. Keep it available to errors.Is
// and errors.As without rendering it to stdout, stderr or the HTTP client.
type browserCheckFailure struct {
	report BrowserCheck
	cause  error
}

func (e *browserCheckFailure) Error() string { return e.report.Error }
func (e *browserCheckFailure) Unwrap() error { return e.cause }

var browserCheckSteps = map[string]struct{ class, reason string }{
	"check":            {ErrClassUnavailable, "未能完成浏览器检查"},
	"platform":         {"unsupported", "浏览器页面实测仅支持 Windows"},
	"sandbox":          {"sandbox_unavailable", "无法读取沙箱，请核对名称或使用沙箱 ID"},
	"busy":             {"busy", "当前沙箱正在实测浏览器，请稍后再试"},
	"ports":            {"ports_unavailable", "无法读取沙箱端口"},
	"settings":         {"not_running", "请先启动已配置出口的沙箱"},
	"engine":           {"engine_unavailable", "无法确认所选 Chromium 内核，请检查安装和版本"},
	"route":            {ErrClassProxyUnverified, "无法核对沙箱代理和所选线路"},
	"egress":           {ErrClassUnavailable, "当前线路不可用"},
	"relay":            {ErrClassProxyUnverified, "无法核对所选线路的转发进程"},
	"profile":          {"profile_failed", "无法建立或读取浏览器临时资料目录"},
	"extensions":       {"profile_failed", "无法初始化临时浏览器扩展"},
	"preferences":      {"profile_failed", "无法初始化临时浏览器偏好设置"},
	"launch_settings":  {"settings_invalid", "临时浏览器启动参数校验失败，请核对语言、时区和代理设置"},
	"before_launch":    {"binding_changed", "启动前无法复核沙箱设置或线路"},
	"launch":           {"launch_failed", "未能启动独立检查窗口，请核对浏览器内核和沙箱设置"},
	"ownership":        {"owner_unverified", "无法确认临时浏览器归属"},
	"after_launch":     {"binding_changed", "启动后无法复核沙箱设置或线路"},
	"navigation":       {"navigation_failed", "未能完成检测页导航"},
	"retry":            {"navigation_failed", "检测页复测未完成"},
	"baseline":         {ErrClassUnavailable, "未能完成独立代理检测"},
	"after_navigation": {"binding_changed", "导航后无法复核沙箱设置或线路"},
	"locale":           {"locale_unavailable", "无法确认临时浏览器的语言和时区服务"},
	"snapshot":         {"inspection_failed", "无法读取最终检测页面"},
	"before_report":    {"binding_changed", "生成报告前无法复核沙箱设置或线路"},
	"report":           {"invalid_report", "浏览器检查结果不完整，未能生成可信报告"},
}

// Fail closed, even if some navigation or baseline results were available.
// Partial observations must never appear to be measurements on a changed route.
func failedBrowserCheck(start time.Time, phase string, cause error) (BrowserCheck, error) {
	step, ok := browserCheckSteps[phase]
	if !ok {
		phase, step = "check", browserCheckSteps["check"]
	}
	class, reason := step.class, step.reason
	var network net.Error
	switch {
	case errors.Is(cause, context.DeadlineExceeded) || errors.As(cause, &network) && network.Timeout():
		class = ErrClassTimeout
		reason = "浏览器检查超时。" + reason
	case errors.Is(cause, context.Canceled):
		class = ErrClassCancelled
		reason = "浏览器检查已取消"
	case errors.Is(cause, errCheckDocumentChanged):
		class, reason = "document_changed", "实测页面已关闭、跳转或被替换，请重新检查"
	case errors.Is(cause, errCheckBrowserExited):
		class, reason = "browser_exited", "临时浏览器提前退出"
	case errors.Is(cause, os.ErrPermission):
		class = "access_denied"
		reason = "访问被拒绝。" + reason
	}
	result := BrowserCheck{State: "incomplete", Phase: phase, ErrorClass: class,
		CheckedAt: now(), ElapsedMS: max(0, time.Since(start).Milliseconds()), Pages: []BrowserCheckPage{}}
	var issue *browserDocumentIssue
	if class == "document_changed" && errors.As(cause, &issue) && issue != nil {
		reason = issue.describe(&result, reason)
	}
	result.Error = fmt.Sprintf("%s（阶段 %s，类别 %s，耗时 %d ms）", reason, phase, class, result.ElapsedMS)
	return result, &browserCheckFailure{report: result, cause: cause}
}

var errCheckBrowserExited = errors.New("临时浏览器提前退出")
