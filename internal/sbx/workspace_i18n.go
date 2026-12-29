package sbx

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

//go:embed english/*.json
var englishUI embed.FS

var translatedWorkspace sync.Map

// Translate only trusted, embedded UI sources before serving them. No loaded
// user text, terminal output, logs, identifiers or request values enter this
// function. Each page has its own vocabulary and longer phrases win.
func workspaceAsset(name, language string) ([]byte, error) {
	if language != "en-US" {
		return webFS.ReadFile("web/" + name)
	}
	if old, ok := translatedWorkspace.Load(name); ok {
		return old.([]byte), nil
	}
	source, err := webFS.ReadFile("web/" + name)
	if err != nil {
		return nil, err
	}
	data, err := englishUI.ReadFile("english/" + name + ".json")
	if err != nil {
		return nil, err
	}
	labels := map[string]string{}
	if err = json.Unmarshal(data, &labels); err != nil {
		return nil, err
	}
	var lineMessages []byte
	if name == "detail.js" {
		messages, err := englishUI.ReadFile("english/line-switch.json")
		if err != nil {
			return nil, err
		}
		var dictionary map[string]string
		if err := json.Unmarshal(messages, &dictionary); err != nil {
			return nil, err
		}
		for key, value := range dictionary {
			if prev, exists := labels[key]; exists && prev != value {
				return nil, fmt.Errorf("conflicting translation for %q", key)
			}
			labels[key] = value
		}
		lineMessages, err = json.Marshal(dictionary)
		if err != nil {
			return nil, err
		}
	}
	if name == "index.html" {
		labels[`<html lang="zh-CN">`] = `<html lang="en-US">`
		for _, script := range []string{"app.js", "detail.js", "admin.js"} {
			labels[`src="/`+script+`"`] = `src="/` + script + `?lang=en-US"`
		}
	} else {
		for key, v := range labels {
			if key == "" || strings.ContainsAny(v, "'\"\x60<>\\\r\n") || strings.Contains(v, "${") {
				return nil, fmt.Errorf("invalid UI text for %s: %q", name, key)
			}
		}
		if lineMessages != nil {
			labels["/*line-switch-messages*/{}"] = string(lineMessages)
		}
		// Keep exact server messages separate from UI source replacements.
		// Only compiled-in dictionaries are inserted as JSON expressions.
		if name == "app.js" {
			for _, catalogue := range []string{"wsl-storage", "browser-launch"} {
				messages, err := englishUI.ReadFile("english/" + catalogue + ".json")
				if err != nil {
					return nil, err
				}
				var dictionary map[string]string
				if err := json.Unmarshal(messages, &dictionary); err != nil {
					return nil, err
				}
				encoded, err := json.Marshal(dictionary)
				if err != nil {
					return nil, err
				}
				labels["/*"+catalogue+"-messages*/{}"] = string(encoded)
			}
		}
		// Local diagnostics are compared with the original server response.
		for _, s := range []string{"身份", "复用", "仍存活", "尚未确认退出", "凭据", "令牌", "已结束", "已取消", "探测中"} {
			code := ".includes('" + s + "')"
			labels[code] = code
		}
		for k, v := range map[string]string{"，": ", ", "：": ": ", "（": " (", "）": ")", "。": ".", "；": ". ", "？": "?", "、": ", ", "！": "!", "「": "“", "」": "”", "【": "[", "】": "]", "《": "“", "》": "”"} {
			if _, ok := labels[k]; !ok {
				labels[k] = v
			}
		}
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	pairs := make([]string, 0, 2*len(keys))
	for _, k := range keys {
		pairs = append(pairs, k, labels[k])
	}
	result := []byte(strings.NewReplacer(pairs...).Replace(string(source)))
	translatedWorkspace.Store(name, result)
	return result, nil
}
