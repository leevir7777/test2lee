package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 这里对应 Code Sandbox「目录与密钥」页：
//   - 宿主 ~/.ssh 里的公钥列表；勾上「同步」就把这把公钥写进沙箱 workspace 的
//     authorized_keys，宿主机就能拿对应私钥直接 ssh -p <端口> workspace@127.0.0.1 进沙箱；
//   - 宿主 ~/.ssh/config 可以整份抄进沙箱 ~/.ssh/config；
//   - Git 全局身份（user.name / user.email）写进沙箱 workspace 的 git 全局配置。
// 同步选择存在 settings 表 sshkeys:<id>，Git 身份存在 Sandbox.GitIdentityJSON。

// SSHKeyInfo 是宿主 ~/.ssh 里的一把公钥。
type SSHKeyInfo struct {
	File        string `json:"file"` // 文件名（id_ed25519.pub）
	Name        string `json:"name"` // 注释（claude-code@WIN-…），没有就用文件名
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Source      string `json:"source"`
	Synced      bool   `json:"synced"`
	Active      bool   `json:"active"` // 沙箱在跑且确实写进了 authorized_keys
	line        string // 公钥原文
}

// SSHConfigInfo 是宿主 ~/.ssh/config。
type SSHConfigInfo struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Synced bool   `json:"synced"`
	Active bool   `json:"active"`
}

// GitIdentity 是 Git 全局身份。
type GitIdentity struct {
	UserName  string `json:"user_name"`
	UserEmail string `json:"user_email"`
}

// SSHReport 是「目录与密钥」页的完整状态。
type SSHReport struct {
	Keys         []SSHKeyInfo  `json:"keys"`
	SyncedCount  int           `json:"synced_count"`
	MissingCount int           `json:"missing_count,omitempty"`
	Config       SSHConfigInfo `json:"config"`
	Git          GitIdentity   `json:"git"`
	Pending      bool          `json:"pending,omitempty"`
}

type sshSyncState struct {
	Keys    []string    `json:"keys"`
	Config  bool        `json:"config"`
	Pending bool        `json:"pending,omitempty"`
	Applied *sshReceipt `json:"applied,omitempty"`
	Writing *sshReceipt `json:"writing,omitempty"`
}

const (
	sshSyncKey = "sshkeys:"
	// 沙箱里 workspace 的家目录不是 /home/workspace 而是 /workspace（rootfs 里 passwd 写的），
	// sshd 的 AuthorizedKeysFile 是相对家目录的 .ssh/authorized_keys——写错地方就是
	// Permission denied (publickey)。所以一律现查 `getent passwd workspace`。
	workspaceHomeCmd = "getent passwd " + WorkspaceUser + " | cut -d: -f6"
)

// hostSSHDir 返回宿主机的 ~/.ssh；环境变量 LEE_SANDBOX_HOST_SSH 可覆盖（自测用）。
func hostSSHDir() string {
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_HOST_SSH")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".ssh")
}

// keyFingerprint 算 OpenSSH 风格的指纹：SHA256:<base64 去填充>。
func keyFingerprint(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// listHostSSHKeys 读宿主机的公钥。只认 .pub，按文件名排序。
func listHostSSHKeys() []SSHKeyInfo {
	dir := hostSSHDir()
	out := []SSHKeyInfo{}
	if dir == "" {
		return out
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(strings.ToLower(e.Name()), ".pub") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		line := strings.TrimSpace(string(data))
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.ContainsAny(line, "\r\n\x00") {
			continue
		}
		name := strings.TrimSpace(strings.Join(fields[2:], " "))
		if name == "" {
			name = strings.TrimSuffix(e.Name(), ".pub")
		}
		// 一条注释可能带多个词，但显示成一行就够。
		out = append(out, SSHKeyInfo{
			File: e.Name(), Name: name, Type: fields[0], Fingerprint: keyFingerprint(fields[1]),
			Source: "Windows 宿主机", line: line,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out
}

func (s *Service) readSSHSync(id string) (sshSyncState, bool, error) {
	var st sshSyncState
	raw, err := s.Store.Setting(sshSyncKey + id)
	if err != nil {
		return st, false, err
	}
	if raw == "" {
		return st, false, nil
	}
	if !strings.HasPrefix(strings.TrimSpace(raw), "{") || json.Unmarshal([]byte(raw), &st) != nil {
		return sshSyncState{}, false, errors.New("SSH 同步记录损坏，请检查后重试")
	}
	return st, true, nil
}

func (s *Service) loadSSHSync(id string) sshSyncState {
	st, _, _ := s.readSSHSync(id)
	return st
}

func (s *Service) saveSSHSync(id string, st sshSyncState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.Store.SetSetting(sshSyncKey+id, string(data))
}

// sshIdentityFiles 返回已同步进沙箱、且宿主机上确有对应私钥的密钥路径，
// 写进沙箱的 ssh config 并按需以 -i 传给 ssh：点「SSH」直接免密进沙箱。
func (s *Service) sshIdentityFiles(sb *Sandbox) []string {
	st := s.loadSSHSync(sb.ID)
	home := hostSSHDir()
	var out []string
	for _, f := range st.Keys {
		if filepath.Base(f) != f || !strings.HasSuffix(f, ".pub") {
			continue
		}
		priv := filepath.Join(home, strings.TrimSuffix(f, ".pub"))
		if fi, err := os.Stat(priv); err == nil && !fi.IsDir() {
			out = append(out, priv)
		}
	}
	return out
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// SSHKeys 返回宿主公钥、SSH config 与 Git 身份，以及哪些已经真的写进了沙箱。
func (s *Service) SSHKeys(id string) (SSHReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return SSHReport{}, err
	}
	st, exists, err := s.readSSHSync(sb.ID)
	if err != nil {
		return SSHReport{}, err
	}
	report := SSHReport{Keys: listHostSSHKeys(), Git: gitIdentityOf(sb), Pending: st.Pending}
	cfgPath := filepath.Join(hostSSHDir(), "config")
	info, e := os.Lstat(cfgPath)
	report.Config = SSHConfigInfo{Path: cfgPath, Exists: e == nil && info.Mode().IsRegular(), Synced: st.Config}
	var body string
	if exists {
		up, err := s.runtime.ObserveContext(context.Background(), sb)
		if err != nil {
			return SSHReport{}, errors.New("无法核实来宾 SSH 同步状态，请稍后重试")
		}
		if up {
			snap, err := s.readSSHFiles(context.Background(), sb)
			if err != nil {
				return SSHReport{}, err
			}
			block, _, err := splitSSHBlock(snap.authorized)
			if err != nil {
				return SSHReport{}, err
			}
			if st.Applied == nil {
				st.Applied = legacySSHReceipt(st, report.Keys)
			}
			st.recognizeLegacyEmpty(snap, report.Keys)
			if block != "" && st.ownsKeys(sshDigest(block)) {
				body = block
			}
			if snap.marker == sshDigest("") && st.ownsConfig(snap.config, snap.original) {
				data, err := readHostSSHConfig()
				report.Config.Active = err == nil && sshDigest(data) == snap.config
			}
		}
	}
	missing := make(map[string]bool, len(st.Keys))
	for _, file := range st.Keys {
		missing[file] = true
	}
	for i := range report.Keys {
		k := &report.Keys[i]
		delete(missing, k.File)
		k.Synced = containsString(st.Keys, k.File)
		k.Active = managedKeyPresent(body, k.line)
		if k.Synced {
			report.SyncedCount++
		}
	}
	report.MissingCount = len(missing)
	return report, nil
}

// SetSSHSync 保存勾选并立刻写进沙箱（沙箱没跑就只存着，下次启动生效）。
func (s *Service) SetSSHSync(id string, keys []string, config bool) (SSHReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return SSHReport{}, err
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "ssh-sync", "")
	if err != nil {
		return SSHReport{}, err
	}
	defer unlock()
	st, exists, err := s.readSSHSync(sb.ID)
	if err != nil {
		return SSHReport{}, err
	}
	hostKeys := listHostSSHKeys()
	if st.Applied == nil {
		if exists {
			st.Applied = legacySSHReceipt(st, hostKeys)
		} else {
			st.Applied = &sshReceipt{}
		}
	}
	known := map[string]bool{}
	for _, k := range hostKeys {
		known[k.File] = true
	}
	clean := []string{}
	for _, f := range keys {
		f = strings.TrimSpace(f)
		if f == "" || !known[f] {
			return SSHReport{}, fmt.Errorf("宿主机 ~/.ssh 里没有这把公钥：%s", f)
		}
		if !containsString(clean, f) {
			clean = append(clean, f)
		}
	}
	st.Keys, st.Config, st.Pending = clean, config, true
	if err := s.saveSSHSync(sb.ID, st); err != nil {
		return SSHReport{}, err
	}
	up, err := s.runtime.ObserveContext(context.Background(), sb)
	if err != nil {
		return SSHReport{}, errors.New("已保存 SSH 同步请求，无法核实运行状态，将在启动时重试")
	}
	if up {
		if err := s.syncSSHBeforeLogin(context.Background(), sb); err != nil {
			return SSHReport{}, err
		}
		if err := s.refreshSSHAccess(sb); err != nil {
			return SSHReport{}, fmt.Errorf("更新 SSH 访问配置失败：%w", err)
		}
	}
	return s.SSHKeys(sb.ID)
}

// refreshSSHAccess 重写宿主机的 ssh-access config，把刚同步的公钥对应的
// IdentityFile 立刻写进去（否则要点一次「SSH」要等下次重启沙箱才免密）。
func (s *Service) refreshSSHAccess(sb *Sandbox) error {
	ports, err := s.Paths.LookupPorts(sb.ID)
	if err != nil {
		return err
	}
	hostKey, err := s.runtime.HostKey(sb)
	if err != nil {
		return err
	}
	_, err = s.Paths.WriteSSHAccess(sb, ports.SSH, hostKey, s.sshIdentityFiles(sb)...)
	return err
}

// SetGitIdentity 保存 Git 全局身份并写进沙箱的全局 git 配置。
func (s *Service) SetGitIdentity(id, userName, userEmail string) (SSHReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return SSHReport{}, err
	}
	name, email := strings.TrimSpace(userName), strings.TrimSpace(userEmail)
	if email != "" && !strings.Contains(email, "@") {
		return SSHReport{}, errors.New("user.email 不像一个邮箱地址")
	}
	g := GitIdentity{UserName: name, UserEmail: email}
	sb.GitIdentityJSON = jsonText(g)
	if err := s.Store.SaveSandbox(sb); err != nil {
		return SSHReport{}, err
	}
	if s.runtime.Running(sb) {
		if err := s.applyGitIdentity(sb, g); err != nil {
			return SSHReport{}, err
		}
	}
	return s.SSHKeys(sb.ID)
}

func gitIdentityOf(sb *Sandbox) GitIdentity {
	var g GitIdentity
	json.Unmarshal([]byte(sb.GitIdentityJSON), &g)
	return g
}

// applyGitIdentity 写 workspace 的 git 全局配置（git config --global）。
func (s *Service) applyGitIdentity(sb *Sandbox, g GitIdentity) error {
	var b strings.Builder
	b.WriteString("git config --global --replace-all user.name " + shQuote(g.UserName) + "\n")
	b.WriteString("git config --global --replace-all user.email " + shQuote(g.UserEmail) + "\n")
	if out, err := s.runtime.Script(sb, b.String()); err != nil {
		return fmt.Errorf("写入 Git 身份失败：%s", strings.TrimSpace(out+" "+err.Error()))
	}
	return nil
}

// SSH is reconciled before opening the login socket. Git remains optional.
func (s *Service) applyIdentityOnStart(sb *Sandbox, log func(string)) {
	g := gitIdentityOf(sb)
	if g.UserName != "" || g.UserEmail != "" {
		if err := s.applyGitIdentity(sb, g); err != nil {
			log("Git 身份：" + err.Error())
		}
	}
}
