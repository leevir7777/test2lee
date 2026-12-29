package sbx

// i18n.go 提供原生 SBX 页面的语言资源与后端契约。
//
// 历史问题：偏好里的 language 只被写进 <html lang>，没有真实资源与消费。
// 这里给出最小可用的键值字典（设置页/通用动作），前端通过
// GET /api/i18n/{lang} 拉取并对带 data-i18n 的元素生效；未覆盖的历史
// 文案保持中文原文，不伪装成已全量翻译。

var i18nResources = map[string]map[string]string{
	"zh-CN": {
		"settings.title":               "偏好设置",
		"settings.close_behavior":      "关闭窗口时",
		"settings.close.ask":           "每次询问",
		"settings.close.tray":          "最小化到托盘（后台运行）",
		"settings.close.exit":          "退出并停止沙箱",
		"settings.launch_at_login":     "开机自动启动",
		"settings.autostart_effective": "注册表实际状态",
		"settings.autostart_mismatch":  "配置与系统注册表不一致，请重新保存或检查权限",
		"settings.language":            "界面语言",
		"settings.theme":               "外观主题",
		"settings.theme.light":         "浅色",
		"settings.theme.auto":          "跟随系统",
		"settings.theme.dark":          "深色",
		"settings.confirm":             "危险操作前二次确认",
		"settings.default_timezone":    "新建沙箱默认时区",
		"settings.default_locale":      "新建沙箱默认语言区域",
		"settings.save":                "保存设置",
		"settings.saved":               "设置已保存",
		"settings.save_failed":         "设置保存失败",
		"common.confirm":               "确认",
		"common.cancel":                "取消",
		"common.refresh":               "刷新",
		"common.search":                "搜索",
		"common.archive":               "归档",
		"common.archived":              "已归档",
		"common.include_archived":      "显示已归档",
		"tasks.title":                  "后台任务",
		"tasks.status":                 "状态",
		"tasks.logs":                   "日志",
		"tasks.cancel":                 "取消任务",
		"tasks.cancel_failed":          "无法确认任务已退出，未标记为已取消",
	},
	"en-US": {
		"settings.title":               "Preferences",
		"settings.close_behavior":      "When closing the window",
		"settings.close.ask":           "Ask every time",
		"settings.close.tray":          "Minimize to tray (keep running)",
		"settings.close.exit":          "Exit and stop sandboxes",
		"settings.launch_at_login":     "Launch at login",
		"settings.autostart_effective": "Actual registry state",
		"settings.autostart_mismatch":  "Configuration does not match the system registry. Re-save or check permissions.",
		"settings.language":            "Language",
		"settings.theme":               "Theme",
		"settings.theme.light":         "Light",
		"settings.theme.auto":          "Follow system",
		"settings.theme.dark":          "Dark",
		"settings.confirm":             "Confirm destructive actions",
		"settings.default_timezone":    "Default timezone for new sandboxes",
		"settings.default_locale":      "Default locale for new sandboxes",
		"settings.save":                "Save",
		"settings.saved":               "Settings saved",
		"settings.save_failed":         "Failed to save settings",
		"common.confirm":               "Confirm",
		"common.cancel":                "Cancel",
		"common.refresh":               "Refresh",
		"common.search":                "Search",
		"common.archive":               "Archive",
		"common.archived":              "Archived",
		"common.include_archived":      "Show archived",
		"tasks.title":                  "Background tasks",
		"tasks.status":                 "Status",
		"tasks.logs":                   "Logs",
		"tasks.cancel":                 "Cancel task",
		"tasks.cancel_failed":          "Could not confirm the task exited; it was not marked cancelled",
	},
}

// NormalizeLang 把任意语言标签归一到受支持的语言；未知值回退 zh-CN。
func NormalizeLang(lang string) string {
	switch lang {
	case "en-US", "en", "en_US":
		return "en-US"
	case "zh-CN", "zh", "zh_CN", "zh-Hans":
		return "zh-CN"
	default:
		return "zh-CN"
	}
}

// Translate 返回指定语言的键值；语言或键缺失时依次回退 zh-CN、键本身。
func Translate(lang, key string) string {
	lang = NormalizeLang(lang)
	if m, ok := i18nResources[lang]; ok {
		if v, ok := m[key]; ok && v != "" {
			return v
		}
	}
	if m, ok := i18nResources["zh-CN"]; ok {
		if v, ok := m[key]; ok && v != "" {
			return v
		}
	}
	return key
}

// I18nResource 是 GET /api/i18n/{lang} 的响应。
type I18nResource struct {
	Lang     string            `json:"lang"`
	Fallback string            `json:"fallback"`
	Strings  map[string]string `json:"strings"`
}

func i18nResourceFor(lang string) I18nResource {
	norm := NormalizeLang(lang)
	// Start from zh-CN so untranslated keys still render Chinese instead of
	// raw keys, then overlay the requested language.
	merged := map[string]string{}
	for k, v := range i18nResources["zh-CN"] {
		merged[k] = v
	}
	if norm != "zh-CN" {
		for k, v := range i18nResources[norm] {
			merged[k] = v
		}
	}
	return I18nResource{Lang: norm, Fallback: "zh-CN", Strings: merged}
}
