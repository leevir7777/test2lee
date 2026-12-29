package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Receipts contain only digests. An in-flight receipt lets a retry recognize
// the new files even when the application was interrupted before DB commit.
type sshReceipt struct {
	Keys        string `json:"keys,omitempty"`
	Config      string `json:"config,omitempty"`
	Original    string `json:"original,omitempty"`
	LegacyEmpty bool   `json:"legacy_empty,omitempty"`
}

const (
	sshAbsent = "-"
	sshBegin  = "# Lee managed keys begin\n"
	sshEnd    = "# Lee managed keys end\n"
)

var errSSHChanged = errors.New("来宾 SSH 文件已被修改或归属不明，已保留原文件和同步请求。请检查 workspace 的 .ssh 后重试")

func sshDigest(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }

func (st sshSyncState) ownsKeys(digest string) bool {
	return st.Applied != nil && st.Applied.Keys == digest || st.Writing != nil && st.Writing.Keys == digest
}

func (st sshSyncState) ownsConfig(current, original string) bool {
	for _, r := range []*sshReceipt{st.Applied, st.Writing} {
		// Legacy versions left an empty marker but did not record a digest
		// for the original. Never discard the original on restoration.
		if r != nil && r.Config != "" && r.Config == current && (r.Original == original || r.Original == "") {
			return true
		}
	}
	return false
}

func readHostSSHConfig() (string, error) {
	path := filepath.Join(hostSSHDir(), "config")
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return "", errors.New("请检查宿主 SSH config，需为 1 MiB 以内的普通文件")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 1<<20 {
		return "", errors.New("无法读取宿主 SSH config")
	}
	return string(data), nil
}

func sshBlock(keys []SSHKeyInfo, selection []string) (string, error) {
	if len(selection) == 0 {
		return "", nil
	}
	var lines []string
	for _, k := range keys {
		if !containsString(selection, k.File) {
			continue
		}
		_, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(k.line))
		if err != nil || len(options) != 0 || len(rest) != 0 || strings.ContainsAny(k.line, "\n\r\x00") {
			return "", errors.New("SSH 同步只接受单行公钥")
		}
		lines = append(lines, k.line)
	}
	if len(lines) != len(selection) {
		return "", errors.New("所选 SSH 公钥文件缺失，请重新选择")
	}
	return sshBegin + strings.Join(lines, "\n") + "\n" + sshEnd, nil
}

func legacySSHReceipt(st sshSyncState, keys []SSHKeyInfo) *sshReceipt {
	r := &sshReceipt{LegacyEmpty: len(st.Keys) == 0 && !st.Config}
	if block, e := sshBlock(keys, st.Keys); e == nil && block != "" {
		r.Keys = sshDigest(block)
	}
	if st.Config {
		if data, e := readHostSSHConfig(); e == nil {
			r.Config = sshDigest(data)
		}
	}
	return r
}

// An older stopped-save could have already dropped the last filenames.
// Recover proof only when a previously stored empty selection, exact Lee
// delimiters and complete current host key lines all agree. No guessing by
// filename, substring, or key comment. A config needs its marker and hash.
func (st *sshSyncState) recognizeLegacyEmpty(f sshFiles, keys []SSHKeyInfo) {
	if st.Applied == nil || !st.Applied.LegacyEmpty {
		return
	}
	if block, _, err := splitSSHBlock(f.authorized); err == nil && block != "" {
		var selected []string
		for _, k := range keys {
			if strings.Contains(block, "\n"+k.line+"\n") {
				selected = append(selected, k.File)
			}
		}
		if candidate, e := sshBlock(keys, selected); e == nil && candidate == block {
			st.Applied.Keys = sshDigest(block)
		}
	}
	if f.marker == sshDigest("") {
		if data, err := readHostSSHConfig(); err == nil && sshDigest(data) == f.config {
			st.Applied.Config = f.config
		}
	}
}

// Remove at most one complete marked block. Bytes outside it (including
// CRLF and a missing final newline) are never re-encoded or normalized.
func splitSSHBlock(raw string) (block, rest string, err error) {
	start, end := -1, -1
	for at := 0; at < len(raw); {
		n := strings.IndexByte(raw[at:], '\n')
		if n < 0 {
			n = len(raw) - at
		} else {
			n++
		}
		line := raw[at : at+n]
		switch strings.TrimRight(line, "\r\n") {
		case strings.TrimSuffix(sshBegin, "\n"):
			if start != -1 || line != sshBegin {
				return "", "", errSSHChanged
			}
			start = at
		case strings.TrimSuffix(sshEnd, "\n"):
			if start < 0 || end != -1 || line != sshEnd {
				return "", "", errSSHChanged
			}
			end = at + n
		}
		at += n
	}
	if start < 0 {
		return "", raw, nil
	}
	if end < 0 {
		return "", "", errSSHChanged
	}
	return raw[start:end], raw[:start] + raw[end:], nil
}

func managedKeyPresent(block, line string) bool {
	expected := strings.Fields(line)
	if len(expected) < 2 {
		return false
	}
	for _, entry := range strings.Split(block, "\n") {
		f := strings.Fields(entry)
		if len(f) >= 2 && f[0] == expected[0] && f[1] == expected[1] {
			return true
		}
	}
	return false
}

type sshFiles struct {
	auth, config, original, marker string
	authorized                     string
}

func (f sshFiles) stamp() string {
	return strings.Join([]string{f.auth, f.config, f.original, f.marker}, "|")
}

// Run as workspace, never root. Only public authorized_keys and digests of
// config/backup/marker cross the boundary. No target contents enter logs.
const sshFilesPrelude = `set -euo pipefail
umask 077
home=$(` + workspaceHomeCmd + `)
test -n "$home" && test -d "$home" || exit 1
test ! -L "$home/.ssh"
stamp() {
 for f in authorized_keys config .lee-original-config .lee-config-managed; do
  test ! -L "$f" || exit 1
  if test -e "$f"; then
   test -f "$f" && test "$(stat -c %h "$f")" = 1 || exit 1
   test "$f" = .lee-config-managed || test -O "$f" || exit 1
   test "$(stat -c %s "$f")" -le 1048576 || exit 1
   if test "$f" = .lee-config-managed && test "$(stat -c %s "$f")" = 0; then
    # Older empty markers were root:root 0600. No need for privileged reads.
    value=$(printf '%s' '' | sha256sum) || exit 1
   else
    value=$(sha256sum -- "$f") || exit 1
   fi
   printf '%s' "${value%% *}"
  else
   printf '-'
  fi
  if test "$f" != .lee-config-managed; then printf '|'; fi
 done
}
`

const sshFilesRead = sshFilesPrelude + `if ! test -e "$home/.ssh"; then printf '%s' '-|-|-|-|'; exit 0; fi
cd "$home/.ssh"
exec 9<.
flock -sn 9
stamp
printf '|'
if test -f authorized_keys; then base64 -w0 authorized_keys; fi
`

func (s *Service) readSSHFiles(ctx context.Context, sb *Sandbox) (sshFiles, error) {
	query, cancel := context.WithTimeout(ctx, guestQueryBudget)
	defer cancel()
	out, err := s.runtime.ScriptContext(query, sb, sshFilesRead)
	if err != nil {
		return sshFiles{}, errSSHChanged
	}
	items := strings.Split(strings.TrimSpace(out), "|")
	if len(items) != 5 {
		return sshFiles{}, errSSHChanged
	}
	for _, value := range items[:4] {
		if value == sshAbsent {
			continue
		}
		if _, err := hex.DecodeString(value); err != nil || len(value) != sha256.Size*2 {
			return sshFiles{}, errSSHChanged
		}
	}
	data, err := base64.StdEncoding.DecodeString(items[4])
	if err != nil {
		return sshFiles{}, errSSHChanged
	}
	f := sshFiles{items[0], items[1], items[2], items[3], string(data)}
	if (f.auth == sshAbsent && f.authorized != "") || (f.auth != sshAbsent && f.auth != sshDigest(f.authorized)) {
		return sshFiles{}, errSSHChanged
	}
	return f, nil
}

type sshSyncPlan struct {
	before, after sshFiles
	current, next sshReceipt
	newConfig     string
}

func planSSHSync(st sshSyncState, f sshFiles, desired, config string) (sshSyncPlan, error) {
	p := sshSyncPlan{before: f, after: f, newConfig: config}
	block, rest, err := splitSSHBlock(f.authorized)
	if err != nil {
		return p, err
	}
	if block != "" {
		p.current.Keys = sshDigest(block)
		if !st.ownsKeys(p.current.Keys) {
			return p, errSSHChanged
		}
	}
	if desired != "" {
		p.next.Keys = sshDigest(desired)
	}
	if desired != block {
		p.after.authorized = desired + rest
		if len(p.after.authorized) > 1<<20 {
			return p, errors.New("来宾 authorized_keys 超过 1 MiB，已取消同步")
		}
		p.after.auth = sshDigest(p.after.authorized)
	}
	if f.marker != sshAbsent {
		if f.marker != sshDigest("") || !st.ownsConfig(f.config, f.original) {
			return p, errSSHChanged
		}
		p.current.Config, p.current.Original = f.config, f.original
	} else if st.Applied != nil && st.Applied.Config != "" && f.config == st.Applied.Config && f.config != st.Applied.Original {
		// A vanished marker is not permission to replace an existing file.
		return p, errSSHChanged
	}
	if st.Config {
		if f.marker == sshAbsent {
			if f.original != sshAbsent {
				return p, errSSHChanged
			}
			p.after.original = f.config
			p.after.marker = sshDigest("")
		}
		p.after.config = sshDigest(config)
		p.next.Config, p.next.Original = p.after.config, p.after.original
	} else if f.marker != sshAbsent {
		p.after.config, p.after.original, p.after.marker = f.original, sshAbsent, sshAbsent
	}
	return p, nil
}

// Interrupted configuration publication can leave the original safely
// parked, or a completed restore with its empty marker still present.
// Recover only the exact intermediate states recorded before the write.
func interruptedSSHConfig(st sshSyncState, f sshFiles) string {
	if !st.Pending || st.Applied == nil || st.Writing == nil || (f.marker != sshAbsent && f.marker != sshDigest("")) {
		return ""
	}
	var repair string
	switch {
	case st.Applied.Config == "" && st.Writing.Config != "" && f.config == sshAbsent && f.original == st.Writing.Original:
		if f.marker != sshAbsent {
			repair += "rm -- .lee-config-managed\n"
		}
		if f.original != sshAbsent {
			repair += "mv -nT -- .lee-original-config config\ntest ! -e .lee-original-config\n"
		}
	case st.Applied.Config != "" && st.Writing.Config == "" && f.original == sshAbsent && f.config == st.Applied.Original && f.marker != sshAbsent:
		repair = "rm -- .lee-config-managed\n"
	}
	if repair == "" {
		return ""
	}
	return sshFilesPrelude + "cd \"$home/.ssh\"\nexec 9<.\nflock -n 9\ntest \"$(stamp)\" = " + shQuote(f.stamp()) + "\n" + repair
}

func (p sshSyncPlan) script() string {
	var b strings.Builder
	writeConfig := p.next.Config != "" && (p.before.config != p.after.config || p.before.marker == sshAbsent)
	b.WriteString(sshFilesPrelude)
	b.WriteString(`if ! test -d "$home/.ssh"; then mkdir -m 0700 -- "$home/.ssh"; fi
cd "$home/.ssh"
exec 9<.
flock -n 9
`)
	fmt.Fprintf(&b, "test \"$(stamp)\" = %s\n", shQuote(p.before.stamp()))
	b.WriteString(`tmp=$(mktemp .lee-keys.XXXXXXXX)
cfg=$(mktemp .lee-conf.XXXXXXXX)
trap 'rm -f -- "$tmp" "$cfg"' EXIT
`)
	if p.after.auth != p.before.auth {
		fmt.Fprintf(&b, "printf '%%s' '%s' | base64 -d >\"$tmp\"\n", base64.StdEncoding.EncodeToString([]byte(p.after.authorized)))
	}
	if writeConfig {
		fmt.Fprintf(&b, "printf '%%s' '%s' | base64 -d >\"$cfg\"\n", base64.StdEncoding.EncodeToString([]byte(p.newConfig)))
	}
	fmt.Fprintf(&b, "test \"$(stamp)\" = %s\n", shQuote(p.before.stamp()))
	if p.after.auth != p.before.auth {
		if p.before.auth == sshAbsent {
			b.WriteString("mv -nT -- \"$tmp\" authorized_keys\ntest ! -e \"$tmp\"\n")
		} else {
			b.WriteString("mv -fT -- \"$tmp\" authorized_keys\n")
		}
		mid := p.before
		mid.auth = p.after.auth
		fmt.Fprintf(&b, "test \"$(stamp)\" = %s\n", shQuote(mid.stamp()))
	}
	if writeConfig {
		if p.before.marker == sshAbsent {
			if p.before.config != sshAbsent {
				b.WriteString("mv -nT -- config .lee-original-config\ntest ! -e config\n")
			}
			b.WriteString("(set -C; : > .lee-config-managed)\n")
			b.WriteString("mv -nT -- \"$cfg\" config\ntest ! -e \"$cfg\"\n")
		} else {
			b.WriteString("mv -fT -- \"$cfg\" config\n")
		}
	} else if p.next.Config == "" && p.before.marker != sshAbsent {
		if p.before.original == sshAbsent {
			b.WriteString("rm -- config\n")
		} else {
			b.WriteString("mv -fT -- .lee-original-config config\n")
		}
		b.WriteString("rm -- .lee-config-managed\n")
	}
	fmt.Fprintf(&b, "test \"$(stamp)\" = %s\n", shQuote(p.after.stamp()))
	return b.String()
}

// The previous release had no boot gate. Close its managed listener first
// when reconciling an existing SSH synchronization request at startup.
func (s *Service) prepareSSHLogin(ctx context.Context, sb *Sandbox) error {
	st, exists, err := s.readSSHSync(sb.ID)
	if err != nil || !exists {
		return err
	}
	if !st.Pending && st.Applied != nil && st.Writing == nil && len(st.Keys) == 0 && !st.Config {
		return nil
	}
	check, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if usesLima && s.runtime.limaService != nil {
		if _, err := s.runtime.RootExecContext(check, sb, "systemctl stop lee-login.service"); err != nil {
			return err
		}
		return s.syncSSHBeforeLogin(ctx, sb)
	}
	if _, err := s.runtime.RootExecContext(check, sb, `set -eu
test -f /etc/systemd/system/ssh.socket.d/sandbox.conf
rm -f -- /run/lee-sandbox-ssh-ready
systemctl stop ssh.socket ssh.service
`); err != nil {
		return errors.New("无法暂停来宾 SSH，已取消启动并保留同步请求")
	}
	return s.syncSSHBeforeLogin(ctx, sb)
}

// Called under the sandbox operation lock, both on explicit edits and before
// enabling the SSH listener. Leave the pending request durable on failure.
func (s *Service) syncSSHBeforeLogin(ctx context.Context, sb *Sandbox) error {
	st, exists, err := s.readSSHSync(sb.ID)
	if err != nil || !exists {
		return err
	}
	if !st.Pending && st.Applied != nil && st.Writing == nil && len(st.Keys) == 0 && !st.Config {
		return nil
	}
	if !st.Pending {
		st.Pending = true
		if err := s.saveSSHSync(sb.ID, st); err != nil {
			return err
		}
	}
	keys := listHostSSHKeys()
	if st.Applied == nil {
		st.Applied = legacySSHReceipt(st, keys)
	}
	desired, err := sshBlock(keys, st.Keys)
	if err != nil {
		return err
	}
	var config string
	if st.Config {
		config, err = readHostSSHConfig()
		if err != nil {
			return err
		}
	}
	f, err := s.readSSHFiles(ctx, sb)
	if err != nil {
		return err
	}
	if recovery := interruptedSSHConfig(st, f); recovery != "" {
		repair, cancel := context.WithTimeout(ctx, guestQueryBudget)
		defer cancel()
		if _, err := s.runtime.ScriptContext(repair, sb, recovery); err != nil {
			return errSSHChanged
		}
		f, err = s.readSSHFiles(ctx, sb)
		if err != nil {
			return err
		}
	}
	st.recognizeLegacyEmpty(f, keys)
	p, err := planSSHSync(st, f, desired, config)
	if err != nil {
		return err
	}
	if p.before.stamp() != p.after.stamp() {
		st.Applied, st.Writing = &p.current, &p.next
		if err := s.saveSSHSync(sb.ID, st); err != nil {
			return err
		}
		write, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if _, err := s.runtime.ScriptContext(write, sb, p.script()); err != nil {
			return errors.New("来宾 SSH 同步未完成，已保留请求。请检查文件权限和内容后重试")
		}
	}
	st.Applied, st.Writing, st.Pending = &p.next, nil, false
	return s.saveSSHSync(sb.ID, st)
}
