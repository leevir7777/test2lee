package sbx

import (
	"encoding/json"
	"errors"
	"strings"
)

// A launch record is a local description of the settings we supplied. It is
// never authority to attach to, stop, or trust a process. The live image,
// profile, controller, command line and owner are verified separately.
type desktopStartRecord struct {
	Sandbox   string `json:"sandbox"`
	PID       int    `json:"pid"`
	CreatedMS int64  `json:"created_ms"`
	Language  string `json:"language"`
	Timezone  string `json:"timezone"`
	SOCKS     int    `json:"socks"`
	RouteKey  string `json:"route_key,omitempty"`
}

func desktopStartKey(id string) string   { return "desktop-start:" + id }
func desktopChangedKey(id string) string { return "desktop-settings-changed:" + id }

func (s *Service) rememberDesktopStart(id string, launch *desktopLaunchSettings, pid int, started int64) error {
	if id == "" || launch == nil || pid <= 0 || started <= 0 || launch.socks <= 0 || launch.socks > 65535 || launch.lang == "" {
		return errors.New("客户端启动信息不完整")
	}
	data, err := json.Marshal(desktopStartRecord{Sandbox: id, PID: pid, CreatedMS: started, Language: launch.lang, Timezone: launch.timezone, SOCKS: launch.socks, RouteKey: launch.routeKey})
	if err != nil {
		return err
	}
	return s.Store.SetSetting(desktopStartKey(id), string(data))
}

// The Windows inventory deliberately looks at the selected executable only.
// An update can put a different executable beside the running version. A
// matching old launch record can veto a second launch, never authorize reuse.
func (s *Service) desktopLaunchOwner(id, exe string, ev desktopRouteEvidence, started func(int) int64) error {
	if !sameBrowserProfilePath(ev.observedExe, exe) {
		return errDesktopInventoryChanged
	}
	if ev.Running || ev.Unavailable {
		return nil // The caller handles these exclusively via the restore path.
	}
	raw, err := s.Store.Setting(desktopStartKey(id))
	if err != nil {
		return errDesktopInventoryChanged
	}
	var record desktopStartRecord
	if raw != "" && json.Unmarshal([]byte(raw), &record) == nil && record.Sandbox == id &&
		record.PID > 0 && record.CreatedMS > 0 {
		seen := started(record.PID)
		if seen < 0 {
			return errDesktopInventoryChanged
		}
		if seen == record.CreatedMS {
			return errDesktopOwnerActive
		}
	}
	return nil
}

func (s *Service) applyDesktopStart(sb *Sandbox, p Ports, ev *desktopRouteEvidence) {
	if !ev.Running || ev.Unavailable || ev.Conflict || ev.MainPID <= 0 || ev.MainStarted <= 0 {
		return
	}
	raw, err := s.Store.Setting(desktopStartKey(sb.ID))
	if err != nil {
		ev.Unavailable = true
		return
	}
	var rec desktopStartRecord
	if raw != "" {
		if json.Unmarshal([]byte(raw), &rec) != nil || rec.Sandbox != sb.ID || rec.CreatedMS <= 0 || rec.PID <= 0 || rec.Language == "" || rec.SOCKS <= 0 || rec.SOCKS > 65535 {
			ev.Unavailable = true
			return
		}
		if rec.PID == ev.MainPID && rec.CreatedMS == ev.MainStarted {
			if rec.SOCKS != p.BrowserSocks || !strings.EqualFold(ev.Locale, rec.Language) {
				ev.Conflict = true
				return
			}
			ev.StartTimezone = rec.Timezone
			ev.recordedRoute = rec.RouteKey
			ev.SettingsChanged = rec.Timezone != sb.Timezone
			return
		}
	}
	// A client from an older release may have no record at all. Never infer
	// its launch timezone from the sandbox's current settings.
	stamp, e := s.Store.Setting(desktopChangedKey(sb.ID))
	if e != nil {
		ev.Unavailable = true
		return
	}
	if stamp != "" {
		var changed int64
		if json.Unmarshal([]byte(stamp), &changed) != nil || changed <= 0 {
			ev.Unavailable = true
			return
		}
		ev.SettingsChanged = changed >= ev.MainStarted
	}
}

var errDesktopLegacyWebRTC = errors.New("当前 Claude Desktop 窗口未启用 WebRTC 非代理 UDP 限制。请保存工作，完全退出此沙箱的客户端后重新打开。")

func desktopLaunchCheck(ev desktopRouteEvidence, sb *Sandbox) error {
	if ev.Unavailable {
		return errors.New("无法完整核对 Claude Desktop 进程和代理，请稍后重试")
	}
	if ev.LegacyWebRTC {
		return errDesktopLegacyWebRTC
	}
	if ev.SettingsChanged {
		return errors.New("此窗口启动后，沙箱的时区或语言已更改。请保存工作并完全退出该沙箱的 Claude Desktop 后重开")
	}
	if ev.recordedRoute != "" && ev.recordedRoute != ev.observedRoute {
		return errDesktopPriorRoute
	}
	lang, _ := browserLanguage(sb.Locale)
	if ev.Conflict || ev.Outside > 0 || ev.OtherLocal > 0 || !strings.EqualFold(ev.Locale, lang) {
		return errors.New("旧的 Claude Desktop 仍在运行，语言或代理设置可能已更改，请保存后关闭该窗口并重新打开")
	}
	return nil
}
