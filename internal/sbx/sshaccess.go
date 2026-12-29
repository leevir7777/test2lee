package sbx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SSHAlias is the host alias a sandbox is reached under: the distribution
// name, which keeps the id's underscore (lee-sandbox-sbx_ab12...).
func (s *Sandbox) SSHAlias() string { return DistroPrefix + s.ID }

// SSHAccessConfig is a rendered ssh config of a sandbox, with the files it
// names.
type SSHAccessConfig struct {
	Alias   string
	Config  string // path of the config file
	Command string // ssh command line that enters the sandbox
	Port    int
	User    string
	HostKey string // the guest's public host key, as known_hosts records it
}

// renderSSHConfig writes the Host block of a sandbox. The host key is pinned
// to the guest's own key under an alias specific to the sandbox, its identity
// epoch and its port, so that a rebuilt sandbox is noticed rather than
// silently trusted.
func renderSSHConfig(alias string, epoch, port int, user, knownHosts string, passwordAuth bool, identityFiles ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Host %s\n", alias)
	b.WriteString("  HostName 127.0.0.1\n")
	fmt.Fprintf(&b, "  Port %d\n", port)
	fmt.Fprintf(&b, "  User %s\n", user)
	for _, idf := range identityFiles {
		if strings.TrimSpace(idf) != "" {
			fmt.Fprintf(&b, "  IdentityFile \"%s\"\n", idf)
		}
	}
	methods := "publickey"
	if passwordAuth {
		methods = "publickey,password"
	}
	fmt.Fprintf(&b, "  PreferredAuthentications %s\n", methods)
	b.WriteString("  PubkeyAuthentication yes\n")
	// The guest sshd explicitly accepts these variables; SendEnv is harmless
	// when the local process does not define them and is supplemented by the
	// explicit remote `env` prefix for non-interactive `ssh host cmd`.
	b.WriteString("  SendEnv LANG LC_*\n")
	fmt.Fprintf(&b, "  PasswordAuthentication %s\n", yesNo(passwordAuth))
	b.WriteString("  StrictHostKeyChecking accept-new\n")
	fmt.Fprintf(&b, "  UserKnownHostsFile \"%s\"\n", knownHosts)
	fmt.Fprintf(&b, "  HostKeyAlias %s-%d-%d\n", alias, epoch, port)
	b.WriteString("  IdentitiesOnly yes\n")
	return b.String()
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// hostKeyAlias is the name a sandbox's host key is stored under.
func hostKeyAlias(alias string, epoch, port int) string {
	return fmt.Sprintf("%s-%d-%d", alias, epoch, port)
}

// WriteSSHAccess writes ssh-access/<alias>/{config,known_hosts} of a sandbox
// and the aliases.config that includes them all. hostKey is the guest's
// public host key line (type and key, without a host name).
func (p Paths) WriteSSHAccess(sb *Sandbox, port int, hostKey string, identityFiles ...string) (SSHAccessConfig, error) {
	if !loginIdentifier.MatchString(sb.ID) || strings.ContainsAny(strings.TrimSpace(hostKey), "\r\n") {
		return SSHAccessConfig{}, ErrInvalid
	}
	dir := filepath.Join(p.SSHAccessDir(), sb.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return SSHAccessConfig{}, err
	}
	knownHosts := filepath.Join(dir, "known_hosts")
	alias := sb.SSHAlias()
	var config strings.Builder
	opt := accessOf(sb)
	for _, user := range []string{"workspace", "root"} {
		if user == "root" && !opt.RootLogin {
			continue
		}
		ids := []string{}
		key := accountFile(p, sb, user)
		if _, err := os.Stat(key); err == nil {
			ids = append(ids, filepath.ToSlash(key))
		}
		if user == "workspace" {
			for _, f := range identityFiles {
				ids = append(ids, filepath.ToSlash(f))
			}
		}
		for _, str := range append(ids, knownHosts) {
			if strings.ContainsAny(str, "\r\n\"%") {
				return SSHAccessConfig{}, ErrInvalid
			}
		}
		block := renderSSHConfig(alias, sb.IdentityEpoch, port, user, filepath.ToSlash(knownHosts), opt.Enabled && opt.PasswordAuthentication, ids...)
		host := alias
		if user == "root" {
			host += "-root"
		}
		if a := loginAlias(sb, user); a != host {
			host += " " + a
		}
		block = strings.Replace(block, "Host "+alias+"\n", "Host "+host+"\n", 1)
		block = strings.Replace(block, "StrictHostKeyChecking accept-new", "StrictHostKeyChecking yes\n  HostKeyAlgorithms ssh-ed25519\n  ConnectTimeout 8", 1)
		config.WriteString(block)
	}
	configPath := filepath.Join(dir, "config")
	if err := writeLoginFile(configPath, []byte(config.String()), 0o600); err != nil {
		return SSHAccessConfig{}, err
	}
	line := hostKeyAlias(alias, sb.IdentityEpoch, port) + " " + strings.TrimSpace(hostKey) + "\n"
	if err := writeLoginFile(knownHosts, []byte(line), 0o600); err != nil {
		return SSHAccessConfig{}, err
	}
	if err := p.refreshAliasesConfig(); err != nil {
		return SSHAccessConfig{}, err
	}
	return SSHAccessConfig{
		Alias:   alias,
		Config:  configPath,
		Command: fmt.Sprintf("ssh -F \"%s\" %s", configPath, alias),
		Port:    port,
		User:    "workspace",
		HostKey: line,
	}, nil
}

// refreshAliasesConfig rewrites ssh-access/aliases.config: one Include line
// per sandbox that has a config, so that a single Include of this file in the
// user's ~/.ssh/config admits every sandbox.
func (p Paths) refreshAliasesConfig() error {
	dir := p.SSHAccessDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, e := range entries {
		config := filepath.Join(dir, e.Name(), "config")
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(config); err != nil {
			continue
		}
		fmt.Fprintf(&b, "Include \"%s\"\n", config)
	}
	return writeLoginFile(filepath.Join(dir, "aliases.config"), []byte(b.String()), 0o600)
}

// sshRemoteCommandLine builds a single remote shell command that explicitly
// exports the sandbox locale/timezone before executing a non-interactive SSH
// command. SSH sends the final argument as one remote command string; quoting
// the whole bash -lc script preserves spaces and shell metacharacters.
func sshRemoteCommandLine(sb *Sandbox, remoteCommand string) string {
	env := guestLocaleEnvironment(sb)
	var b strings.Builder
	b.WriteString("env")
	for _, key := range []string{"LANG", "LC_ALL", "LANGUAGE", "TZ"} {
		fmt.Fprintf(&b, " %s=%s", key, shQuote(env[key]))
	}
	fmt.Fprintf(&b, " bash -lc %s", shQuote(remoteCommand))
	return b.String()
}

// sshRemoteCommandArgs returns the host ssh argv for a non-interactive remote
// command. The remote command is passed as one quoted shell string.
func sshRemoteCommandArgs(access SSHAccessConfig, sb *Sandbox, remoteCommand string) []string {
	return []string{
		"ssh",
		"-F", access.Config,
		access.Alias,
		sshRemoteCommandLine(sb, remoteCommand),
	}
}

// SSHAccess returns the rendered access of a sandbox, or an error saying why
// the sandbox cannot be entered yet.
func (p Paths) SSHAccess(sb *Sandbox) (SSHAccessConfig, error) {
	ports, err := p.LookupPorts(sb.ID)
	if err != nil {
		return SSHAccessConfig{}, err
	}
	alias := sb.SSHAlias()
	configPath := filepath.Join(p.SSHAccessDir(), sb.ID, "config")
	if _, err := os.Stat(configPath); err != nil {
		return SSHAccessConfig{}, fmt.Errorf("sbx: sandbox %s has not been started yet; start it to create its SSH access", sb.Name)
	}
	return SSHAccessConfig{
		Alias:   alias,
		Config:  configPath,
		Command: fmt.Sprintf("ssh -F \"%s\" %s", configPath, alias),
		Port:    ports.SSH,
		User:    "workspace",
	}, nil
}
