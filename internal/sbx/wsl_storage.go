package sbx

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

const (
	wslDefaultRootKey  = "wsl:default-root"
	wslPlacementPrefix = "wsl:placement:"
	minWSLFree         = uint64(1 << 30)
)

// WithWSLRoot overrides the default for one newly created sandbox. Existing
// installations (including a restore to an existing sandbox) never consult it.
type wslRootContextKey struct{}

func WithWSLRoot(ctx context.Context, root string) context.Context {
	if root == "" {
		return ctx
	}
	return context.WithValue(ctx, wslRootContextKey{}, root)
}

type wslPlacement struct {
	Root           string `json:"root"`
	DirectoryID    string `json:"directory_id,omitempty"`
	RegistrationID string `json:"registration_id,omitempty"`
}
type wslDrive struct {
	Root      string `json:"root"`
	Path      string `json:"path"`
	Free      uint64 `json:"free_bytes"`
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
}
type wslInstallation struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Path       string `json:"path"`
	Registered bool   `json:"registered"`
	Reason     string `json:"reason"`
}
type wslStorageView struct {
	Default       string            `json:"default_root"`
	Builtin       string            `json:"builtin_root"`
	Drives        []wslDrive        `json:"drives"`
	Installations []wslInstallation `json:"installations"`
	MinFree       uint64            `json:"min_free_bytes"`
}

func wslInstanceDir(root, id string) string {
	return filepath.Join(root, id, "wsl-instances", "instance-0")
}

func wslWithin(base, path string) bool {
	if base == "" || path == "" {
		return false
	}
	rel, err := filepath.Rel(strings.ToLower(filepath.Clean(base)), strings.ToLower(filepath.Clean(path)))
	return err == nil && filepath.IsLocal(rel)
}

func (s *Service) defaultWSLRoot() (string, error) {
	if usesLima {
		return wsl2.LimaHome()
	}
	root, err := s.Store.Setting(wslDefaultRootKey)
	if root == "" {
		root = s.Paths.RuntimesDir()
	}
	return root, err
}

func (p Paths) validateWSLRoot(input string, need uint64) wslDrive {
	d := wslDrive{Path: input}
	path, err := localWSLPath(input, true)
	if err != nil {
		d.Reason = err.Error()
		return d
	}
	if usesLima {
		home, e := wsl2.LimaHome()
		if e != nil || home != path {
			d.Reason = "请使用工作台专用的 Lima 数据目录"
			return d
		}
		d.Root, d.Path = home, home
	} else {
		if len(path) < 3 {
			d.Reason = "存储路径无效"
			return d
		}
		d.Root, d.Path = path[:3], path
	}
	if !strings.EqualFold(path, p.RuntimesDir()) {
		for _, reserved := range []string{p.RuntimesDir(), p.PersistentDataDir(), p.BrowsersDir(), p.SSHAccessDir(), p.RootfsDir()} {
			if wslWithin(reserved, path) {
				d.Reason = "不能在 Lee Sandbox 管理的运行或清理目录中另建 WSL 存储"
				return d
			}
		}
	}
	d.Free, err = probeWSLRoot(path)
	if err != nil {
		d.Reason = err.Error()
		return d
	}
	if d.Free < need {
		d.Reason = fmt.Sprintf("安装磁盘空间不足，需要至少 %d MiB，当前可用 %d MiB", (need+1048575)>>20, d.Free>>20)
		return d
	}
	d.Available = true
	return d
}

// Existing installations may share a parent, including the built-in runtime
// root. Only the registered directory itself and its descendants are off
// limits. The new sandbox's own directory is checked by wslDestinationVacant.
func (d wslDrive) withRegistrations(all []wsl2.Distro, err error) wslDrive {
	if !d.Available {
		return d
	}
	if err != nil {
		d.Available, d.Reason = false, "无法核实 WSL 的实际注册位置"
		return d
	}
	for _, entry := range all {
		if wslWithin(entry.BasePath, d.Path) {
			d.Available, d.Reason = false, "WSL 存储与其他发行版重叠，未改动磁盘"
			break
		}
	}
	return d
}

func (r *Runtime) storageRegistrations() ([]wsl2.Distro, error) {
	if r == nil || r.wslStore == nil && r.wslRegistrationsFn == nil && r.createHook != nil {
		return nil, nil
	}
	all, err := r.registrations()
	// Windows may not have created the per-user Lxss key before the first
	// installation. An unreadable key is not an empty one.
	if r.wslRegistrationsFn == nil && errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return all, err
}

func (s *Service) checkWSLRoot(root string) wslDrive {
	d := s.Paths.validateWSLRoot(root, minWSLFree)
	if !d.Available {
		return d
	}
	return d.withRegistrations(s.runtime.storageRegistrations())
}

func (s *Service) selectedWSLRoot(ctx context.Context) (string, error) {
	root, _ := ctx.Value(wslRootContextKey{}).(string)
	if root == "" {
		var err error
		root, err = s.defaultWSLRoot()
		if err != nil {
			return "", err
		}
	}
	d := s.checkWSLRoot(root)
	if !d.Available {
		return "", fmt.Errorf("%w: %s", ErrInvalid, d.Reason)
	}
	return d.Path, nil
}

// The selected root and the row are one commit. A failed import still has
// the same destination when it is retried, irrespective of default changes.
func (s *Service) createSandboxRecord(ctx context.Context, sb *Sandbox) error {
	return s.createSandboxRecordFrom(ctx, sb, "")
}

func (s *Service) createSandboxRecordFrom(ctx context.Context, sb *Sandbox, sourceID string) error {
	return s.insertSandboxRecord(ctx, sb, sourceID, false)
}

// Only ordinary creation can opt a full guest into a first-boot retry.
// Restore and clone also insert new rows but must never start an empty VM.
func (s *Service) insertSandboxRecord(ctx context.Context, sb *Sandbox, sourceID string, firstFullLima bool) error {
	features, _ := ctx.Value(sandboxFeaturesKey{}).([]string)
	var err error
	if sourceID == "" && features != nil {
		if features, err = normalizeFeatures(features); err != nil {
			return err
		}
		if e := checkNewDesktopSelection(features, nil, macDesktopIsolationAvailable); e != nil {
			return e
		}
		if usesLima && len(features) == 1 && features[0] == "browser" {
			sb.Mode = ModeWebOnly
		}
	}
	if !loginIdentifier.MatchString(sb.ID) {
		return ErrInvalid
	}
	var key, value string
	if sb.webOnly() {
		if !usesLima || sourceID == "" && (len(features) != 1 || features[0] != "browser") {
			return ErrInvalid
		}
		key, value = firstLimaPrefix+sb.ID, proxyGeneration(sb)
	} else {
		root, err := s.selectedWSLRoot(ctx)
		if err != nil {
			return err
		}
		if err := wslDestinationVacant(s.Paths, root, sb.ID); err != nil {
			return err
		}
		if firstFullLima {
			if sourceID != "" || sb.Mode != ModeSandbox || sb.CreatedAt == "" {
				return ErrInvalid
			}
			// Lima keeps the actual placement in its owner lease. Until
			// that exists, persist only the single-use creation marker.
			key, value = firstLimaPrefix+sb.ID, proxyGeneration(sb)
		} else {
			key, value = wslPlacementPrefix+sb.ID, jsonText(wslPlacement{Root: root})
		}
	}
	store := s.Store
	safe, err := store.saveLoginCopy(sb)
	if err != nil {
		return err
	}
	if err := store.beginStateWrite(); err != nil {
		return err
	}
	defer store.endStateWrite()
	tx, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "INSERT INTO sandboxes ("+columns(sandboxFields)+") VALUES ("+placeholders(len(sandboxFields))+")", values(sandboxFields, safe)...); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)", key, value, now()); err != nil {
		return err
	}
	if sourceID != "" {
		var sourceMode string
		if err := tx.QueryRowContext(ctx, "SELECT mode FROM sandboxes WHERE id=?", sourceID).Scan(&sourceMode); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if (sourceMode == ModeWebOnly) != sb.webOnly() {
			return ErrLineRevisionConflict
		}
		if sb.webOnly() {
			var raw string
			if err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", sandboxFeaturesPrefix+sourceID).Scan(&raw); err != nil || raw != jsonText([]string{"browser"}) {
				return ErrInvalid
			}
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO settings(key,value,updated_at) SELECT ?,value,? FROM settings WHERE key=?", sandboxFeaturesPrefix+sb.ID, now(), sandboxFeaturesPrefix+sourceID); err != nil {
			return err
		}
		if err := cloneResourceAdmission(ctx, tx, sourceID, sb.ID); err != nil {
			return err
		}
	} else if features != nil {
		if _, err := tx.ExecContext(ctx, "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)", sandboxFeaturesPrefix+sb.ID, jsonText(features), now()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *Runtime) storedWSLPlacement(id string) (wslPlacement, bool, error) {
	if !loginIdentifier.MatchString(id) {
		return wslPlacement{}, false, ErrInvalid
	}
	p := wslPlacement{Root: r.Paths.RuntimesDir()}
	if r.wslStore == nil {
		return p, false, nil
	}
	raw, err := r.wslStore.Setting(wslPlacementPrefix + id)
	if err != nil || raw == "" {
		return p, false, err
	}
	var saved wslPlacement
	if json.Unmarshal([]byte(raw), &saved) != nil || saved.Root == "" {
		return p, true, errors.New("WSL 安装位置记录损坏，请先核实原目录")
	}
	clean, err := localWSLPath(saved.Root, true)
	if err != nil || !strings.EqualFold(saved.Root, clean) {
		return p, true, errors.New("WSL 安装位置记录无效")
	}
	return saved, true, nil
}

func (r *Runtime) registrations() ([]wsl2.Distro, error) {
	if r.wslRegistrationsFn != nil {
		return r.wslRegistrationsFn()
	}
	if usesLima && r.limaService != nil {
		home, err := wsl2.LimaHome()
		if err != nil {
			return nil, err
		}
		live, err := limaList(context.Background())
		if err != nil {
			return nil, err
		}
		out := make([]wsl2.Distro, 0, len(live))
		for name := range live {
			out = append(out, wsl2.Distro{Name: name, BasePath: filepath.Join(home, name)})
		}
		return out, nil
	}
	return wsl2.DistroRegistrations()
}

func wslRegistrationFor(all []wsl2.Distro, sb *Sandbox) (wsl2.Distro, bool, error) {
	var found wsl2.Distro
	seen := false
	for _, entry := range all {
		if !wsl2.SameWSLDistroName(entry.Name, sb.DistroName()) {
			continue
		}
		if seen || entry.BasePath == "" {
			return found, true, errors.New("WSL 注册记录不唯一或没有安装路径")
		}
		found = entry
		seen = true
	}
	return found, seen, nil
}

func (s *Service) storageLocations() (wslStorageView, error) {
	view := wslStorageView{Builtin: s.Paths.RuntimesDir(), Drives: []wslDrive{}, Installations: []wslInstallation{}, MinFree: minWSLFree}
	def, err := s.defaultWSLRoot()
	if err != nil {
		return view, err
	}
	view.Default = def
	if usesLima {
		view.Builtin = def
	}
	all, regErr := s.runtime.storageRegistrations()
	for _, root := range wslFixedVolumes() {
		d := s.Paths.validateWSLRoot(root, minWSLFree)
		view.Drives = append(view.Drives, d.withRegistrations(all, regErr))
	}
	boxes, err := s.Store.ListSandboxes()
	if err != nil {
		return view, err
	}
	if len(boxes) == 0 {
		return view, nil
	}
	if s.runtime == nil {
		return view, errors.New("无法读取 WSL 运行时")
	}
	for _, sb := range boxes {
		p, bound, err := s.runtime.storedWSLPlacement(sb.ID)
		item := wslInstallation{ID: sb.ID, Name: sb.Name, Path: wslInstanceDir(p.Root, sb.ID)}
		actual, registered, lookupErr := wslRegistrationFor(all, sb)
		item.Registered = registered
		if registered && actual.BasePath != "" {
			item.Path = actual.BasePath
		}
		switch {
		case err != nil:
			item.Reason = err.Error()
		case regErr != nil || lookupErr != nil:
			item.Reason = "无法核实 WSL 的实际注册位置"
		case !registered:
			item.Reason = "未注册，显示为此沙箱保留的位置"
		case usesLima:
			if _, e := s.runtime.limaPlacement(sb); e != nil {
				item.Reason = e.Error()
			}
		default:
			if _, e := checkWSLRegistration(sb, p, bound, actual, all); e != nil {
				item.Reason = e.Error()
			}
		}
		view.Installations = append(view.Installations, item)
	}
	return view, nil
}

func (srv *Server) storageLocationsAPI(w http.ResponseWriter, r *http.Request) {
	s, ok := srv.backend.(*Service)
	if !ok || s.Store == nil {
		writeError(w, 503, "存储设置暂不可用")
		return
	}
	if r.Method == "POST" {
		var req struct {
			Root *string `json:"wsl_root"`
		}
		if !decode(w, r, &req) {
			return
		}
		if req.Root == nil {
			writeError(w, 400, "缺少 wsl_root 参数")
			return
		}
		check := strings.HasSuffix(r.URL.Path, "/check")
		root := *req.Root
		if root == "" {
			root = s.Paths.RuntimesDir()
			if check {
				def, err := s.defaultWSLRoot()
				if err != nil {
					adminErr(w, err)
					return
				}
				root = def
			}
		}
		d := s.checkWSLRoot(root)
		if check {
			writeJSON(w, 200, d)
			return
		}
		if !d.Available {
			writeError(w, 400, d.Reason)
			return
		}
		value := d.Path
		if strings.EqualFold(value, s.Paths.RuntimesDir()) {
			value = ""
		}
		if err := s.Store.SetSettingsAtomic(map[string]string{wslDefaultRootKey: value}); err != nil {
			adminErr(w, err)
			return
		}
	}
	view, err := s.storageLocations()
	if err != nil {
		adminErr(w, err)
		return
	}
	writeJSON(w, 200, view)
}

func wslDestinationVacant(p Paths, root, id string) error {
	if !loginIdentifier.MatchString(id) {
		return ErrInvalid
	}
	// Never adopt a pre-existing custom sandbox directory. The builtin
	// directory also holds ports and the WSL keep-alive pid.
	path := filepath.Join(root, id)
	if usesLima {
		path = filepath.Join(root, DistroPrefix+SafeName(id))
	} else if strings.EqualFold(root, p.RuntimesDir()) {
		path = filepath.Join(path, "wsl-instances", "instance-0")
	}
	if _, err := inspectWSLDirectory(path); err != nil {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("目标 WSL 沙箱目录已存在，未覆盖任何文件")
	}
	return nil
}
