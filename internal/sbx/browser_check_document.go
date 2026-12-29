package sbx

import (
	"fmt"
	"strings"
)

// Store only a fixed page number and bounded enums. Never carry a debug
// session, an observed URL, a document or a Chromium error string into a report.
type browserDocumentIssue struct {
	page   int // 1-based position in browserCheckTargets, zero if not pinned
	reason documentIssueReason
	code   uint8
	ms     int64
}

func (*browserDocumentIssue) Error() string { return errCheckDocumentChanged.Error() }
func (*browserDocumentIssue) Unwrap() error { return errCheckDocumentChanged }

type documentIssueReason uint8

const (
	docTargetMissing documentIssueReason = iota + 1
	docTargetChanged
	docDuplicateTarget
	docTargetReplaced
	docErrorPageUnverified
	docErrorPage
	docHTTPStatusChanged
	docInvalid
	docChanged
	docNavigationConflict
)

var documentIssueDescriptions = map[documentIssueReason]struct{ code, text string }{
	docTargetMissing:       {"target_missing", "原检测标签页已消失"},
	docTargetChanged:       {"target_changed", "原检测标签页已离开指定地址"},
	docDuplicateTarget:     {"duplicate_target", "检测标签或指定地址重复，无法确认页面归属"},
	docTargetReplaced:      {"target_replaced", "指定地址出现在另一标签页，原检测标签已被替换"},
	docErrorPageUnverified: {"error_page_unverified", "浏览器显示错误页，无法核实原始地址或导航结果"},
	docErrorPage:           {"error_page", "浏览器显示错误页"},
	docHTTPStatusChanged:   {"http_status_changed", "同一检测页的 HTTP 响应状态发生变化"},
	docInvalid:             {"document_invalid", "无法核实检测文档的创建时间"},
	docChanged:             {"document_changed", "检测文档的创建时间或内容发生变化"},
	docNavigationConflict:  {"navigation_conflict", "导航结果与检测页的文档或响应证据冲突"},
}

// These classes require a corresponding failed navigation. Timeout is
// handled by the existing single-retry policy, never inferred from a URL.
var documentNavigationReasons = map[uint8]string{
	pageNoResponse:   "未收到有效响应",
	pageCertificate:  "TLS 证书验证失败",
	pageTLS:          "TLS 连接失败",
	pageProxy:        "代理连接失败",
	pageProxyAuth:    "代理认证失败",
	pageDNS:          "域名解析失败",
	pageDisconnected: "网络连接失败或被中断",
	pageBlocked:      "导航被阻止",
	pageCancelled:    "导航已取消",
	pageHTTP:         "HTTP 响应失败",
}

func (w *browserDocumentWatch) pinnedIndex(id string) int {
	if id != "" {
		for i, pinned := range w.ids {
			if i < len(w.targets) && pinned == id {
				return i
			}
		}
	}
	return -1
}

func (w *browserDocumentWatch) documentIssue(i int, reason documentIssueReason) *browserDocumentIssue {
	issue := &browserDocumentIssue{reason: reason}
	if i >= 0 && i < len(w.targets) && isBrowserCheckSet(w.targets) && w.ids[i] != "" {
		issue.page = i + 1
	}
	return issue
}

// Called only after a unique pinned error frame identified its original
// unreachable URL. A failed event is diagnostic only, never retry evidence.
func (w *browserDocumentWatch) errorPageIssue(i int) error {
	e := w.events[i]
	if e.Index == i && e.ElapsedMS > 0 && e.ElapsedMS <= 70000 {
		if e.Code == pageCommitted {
			return w.documentIssue(i, docNavigationConflict)
		}
		if documentNavigationReasons[e.Code] != "" {
			issue := w.documentIssue(i, docErrorPage)
			issue.code, issue.ms = e.Code, e.ElapsedMS
			return issue
		}
	}
	return w.documentIssue(i, docErrorPageUnverified)
}

func (issue *browserDocumentIssue) describe(result *BrowserCheck, fallback string) string {
	desc, known := documentIssueDescriptions[issue.reason]
	if !known {
		return fallback
	}
	result.DocumentReason = desc.code
	reason := desc.text
	targets := browserCheckTargets(true)
	if issue.page > 0 && issue.page <= len(targets) {
		result.FailedPage = issue.page
		site, _, _ := strings.Cut(strings.TrimPrefix(targets[issue.page-1], "https://"), "/")
		reason = fmt.Sprintf("第 %d 个检测页（%s）%s", issue.page, site, reason)
		if cause := documentNavigationReasons[issue.code]; issue.reason == docErrorPage && cause != "" && issue.ms > 0 && issue.ms <= 70000 {
			result.NavigationErrorClass = browserPageFailures[issue.code].class
			result.NavigationMS = issue.ms
			reason += fmt.Sprintf("，%s（导航耗时 %d ms）", cause, issue.ms)
		}
	}
	return reason + "，请重新检查"
}
