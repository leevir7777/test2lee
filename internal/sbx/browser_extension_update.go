package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

// A prompt can authorize a normal close of only the exact old windows that
// were listed when it appeared. The browser generation is an equality check,
// not a credential. Loopback token and origin checks are still mandatory.
type browserUpdateWindow struct {
	Handle uintptr
	Thread uint32
}
type browserExtensionPrompt struct {
	generation string
	count      int
}

func (e *browserExtensionPrompt) Error() string { return errBrowserExtensionUpdate.Error() }
func (e *browserExtensionPrompt) Unwrap() error { return errBrowserExtensionUpdate }

var errUpdateWindowsChanged = errors.New("浏览器窗口或配置已变化，请重新点击浏览器获取更新提示")
var errUpdateWindowsOpen = errors.New("旧窗口尚未退出，未强制关闭或覆盖资料。请保存工作并正常关闭旧窗口后重试")

func browserUpdateGeneration(sb *Sandbox, req browserLocaleRequest, stamp string, views []browserUpdateWindow) string {
	if sb == nil || len(views) == 0 || stamp == "" || req.PID <= 0 || req.Created <= 0 || req.Debug <= 0 {
		return ""
	}
	raw, err := json.Marshal([]any{sb.ID, sb.CreatedAt, sb.Name, sb.ManagedEgressID, sb.ManagedConfigRevision, sb.CustomEgressID, sb.BrowserProfileJSON, req.PID, req.Created, req.Debug, req.Exe, req.Want, stamp, views})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func extensionPrompt(sb *Sandbox, req browserLocaleRequest, stamp string) error {
	views, err := browserUpdateWindows(req)
	if err != nil {
		return errBrowserExtensionUpdate
	}
	generation := browserUpdateGeneration(sb, req, stamp, views)
	if generation == "" {
		return errBrowserExtensionUpdate
	}
	return &browserExtensionPrompt{generation, len(views)}
}

func browserRecoveryData(dst map[string]any, err error) {
	if errors.Is(err, errUpdateWindowsChanged) || errors.Is(err, errUpdateWindowsOpen) {
		dst["browser_recovery"] = "review_windows"
		return
	}
	if !errors.Is(err, errBrowserExtensionUpdate) {
		return
	}
	dst["browser_recovery"] = "update_extensions"
	var e *browserExtensionPrompt
	if errors.As(err, &e) && e.count > 0 && e.count <= 4096 && validBrowserGeneration(e.generation) {
		dst["browser_generation"] = e.generation
		dst["browser_windows"] = e.count
	}
}

func validBrowserGeneration(v string) bool {
	if len(v) != sha256.Size*2 {
		return false
	}
	b, err := hex.DecodeString(v)
	return err == nil && hex.EncodeToString(b) == v
}

// Require one affirmative, unambiguous JSON request. Neither a legacy
// open call nor an arbitrary string that looks like an error is sufficient.
func browserUpdateRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
	v, err := d.Token()
	if err != nil || v != json.Delim('{') {
		return "", false
	}
	var gen string
	var yes bool
	for d.More() {
		key, e := d.Token()
		if e != nil {
			return "", false
		}
		item, e := d.Token()
		if e != nil {
			return "", false
		}
		switch key {
		case "confirm":
			if yes || item != true {
				return "", false
			}
			yes = true
		case "generation":
			str, ok := item.(string)
			if gen != "" || !ok || !validBrowserGeneration(str) {
				return "", false
			}
			gen = str
		default:
			return "", false
		}
	}
	if v, err = d.Token(); err != nil || v != json.Delim('}') {
		return "", false
	}
	_, err = d.Token()
	return gen, err == io.EOF && yes && gen != ""
}

func (s *Service) UpdateBrowserExtensions(ctx context.Context, id, generation string, log func(string)) (Ports, error) {
	if !validBrowserGeneration(generation) {
		return Ports{}, ErrInvalid
	}
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	return s.openBrowserWithUpdateLocked(ctx, id, log, generation)
}

func (s *Service) confirmExtensionWindows(sb *Sandbox, p Ports, dir, generation string) (browserLocaleRequest, []browserUpdateWindow, error) {
	req, stamp, ok := s.staleBrowserIdentity(sb, p, dir)
	if !ok || generation == "" {
		return req, nil, errUpdateWindowsChanged
	}
	views, e := browserUpdateWindows(req)
	if e != nil || browserUpdateGeneration(sb, req, stamp, views) != generation {
		return req, nil, errUpdateWindowsChanged
	}
	return req, views, nil
}

// A slow or unavailable node must fail before asking any browser to exit.
// The normal open path keeps both lifecycle and profile locks for the entire
// action, including installation, the post-exit checks and relaunch.
func (s *Service) finishOldBrowser(ctx context.Context, sb *Sandbox, p Ports, dir, generation string, log func(string)) error {
	req, views, e := s.confirmExtensionWindows(sb, p, dir, generation)
	if e != nil {
		return e
	}
	if log != nil {
		log("网络核验通过，正在请求本沙箱的旧浏览器正常退出…")
	}
	bounded, done := context.WithTimeout(ctx, 15*time.Second)
	defer done()
	if err := requestBrowserUpdateExit(bounded, req, views); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if req.ownsPipe() {
		return errUpdateWindowsChanged
	}
	if pid, birth := browserRecord(dir); pid > 0 && (pid != req.PID || birth != req.Created/1000) {
		return errUpdateWindowsChanged
	}
	if log != nil {
		log("旧浏览器已退出，正在保留原资料并更新扩展…")
	}
	return nil
}
