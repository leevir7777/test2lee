package sbx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Where the guest agent lives inside a sandbox's distribution, mirroring Code
// Sandbox's /usr/local/libexec/code-sandbox/guestd, its unit and its
// /run/code-sandbox/guest-runtime/config.json.
const (
	GuestAgentInstallPath  = "/usr/local/libexec/lee-sandbox/guestd"
	GuestAgentUnitName     = "lee-sandbox-guestd.service"
	GuestAgentUnitPath     = "/etc/systemd/system/" + GuestAgentUnitName
	GuestAgentCommandAlias = "/usr/local/bin/lee-sandboxd"
	GuestAgentUnitAlias    = "/etc/systemd/system/lee-sandboxd.service"
	GuestRuntimeDir        = "/run/lee-sandbox/guest-runtime"
	GuestRuntimeConfigPath = GuestRuntimeDir + "/config.json"
	// GuestClearMarkerPath is a tmpfs marker written only by an explicit
	// destroy/stop (renderGuestAgentRemove). The unit's ExecStopPost runs
	// `guestd firewall-clear --if-stopped`, which removes nftables/DNS only
	// when this file exists. Restart, crash and bad-config exits leave the
	// firewall and local DNS in place so a later start can reconcile.
	GuestClearMarkerPath = "/run/lee-sandbox/allow-clear"
	// guestClearMarkerRemoveCmd removes a stale one-shot marker before a
	// restart so the restart's stop-post does not tear down the firewall.
	guestClearMarkerRemoveCmd = "rm -f " + GuestClearMarkerPath
)

// GuestAgentUnit is the systemd unit of the guest agent, the same text as
// scripts/sbx-guestd.service: Code Sandbox's unit with our paths. It only
// starts once the host has written the runtime configuration.
const GuestAgentUnit = `[Unit]
Description=Lee Sandbox Guest Runtime
Wants=network-online.target
After=network-online.target
ConditionPathExists=/run/lee-sandbox/guest-runtime/config.json

[Service]
Type=simple
User=root
Group=root
UMask=0077
StateDirectory=lee-sandbox/guest-runtime
StateDirectoryMode=0700
ExecStartPre=/usr/local/libexec/lee-sandbox/guestd firewall-sync --config /run/lee-sandbox/guest-runtime/config.json
ExecStart=/usr/local/libexec/lee-sandbox/guestd daemon --config /run/lee-sandbox/guest-runtime/config.json
ExecStopPost=/usr/local/libexec/lee-sandbox/guestd firewall-clear --if-stopped
Restart=on-failure
RestartSec=2s
TimeoutStopSec=30s

[Install]
WantedBy=multi-user.target
`

// GuestAgentPath is where the compiled guest agent is kept on the host.
func guestArch() string {
	if usesLima {
		return runtime.GOARCH
	}
	return "amd64"
}
func (p Paths) GuestAgentPath() string {
	return filepath.Join(p.Local, "host-tools", "guestd", "guestd-linux-"+guestArch())
}

// An explicit override wins. Otherwise select the version shipped with this
// release, including on rollback. A host-tools copy may predate the upgrade.
func findGuestAgent(p Paths) (path, source string, ok bool) {
	return selectGuestAgent(p, bundledAsset("guestd-linux-"+guestArch()))
}

func selectGuestAgent(p Paths, bundled string) (path, source string, ok bool) {
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_GUESTD")); v != "" {
		if st, err := os.Stat(v); err == nil && st.Mode().IsRegular() {
			return v, "env", true
		}
		return "", "", false
	}
	if bundled != "" {
		return bundled, "bundled", true
	}
	if path := p.GuestAgentPath(); fileExists(path) {
		return path, "data", true
	}
	return "", "", false
}

// GuestAgent cross-compiles into host-tools only on a source installation
// with no selected binary and no explicit override.
func (p Paths) GuestAgent() (string, error) {
	if path, _, ok := findGuestAgent(p); ok {
		return path, nil
	}
	if strings.TrimSpace(os.Getenv("LEE_SANDBOX_GUESTD")) != "" {
		return "", errors.New("sbx: LEE_SANDBOX_GUESTD must point to an existing regular file")
	}
	if err := buildGuestAgent(p); err != nil {
		return "", err
	}
	return p.GuestAgentPath(), nil
}

// buildGuestAgent cross-compiles cmd/sbx-guestd for the guest (Linux, amd64,
// no cgo) into host-tools. It needs the go toolchain and this repository's
// source on the host; a release build ships the file instead.
func buildGuestAgent(p Paths) error {
	root, err := sourceRoot()
	if err != nil {
		return err
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		return fmt.Errorf("sbx: guest agent %s is missing and there is no go toolchain to build it; set LEE_SANDBOX_GUESTD: %w", p.GuestAgentPath(), err)
	}
	path := p.GuestAgentPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	cmd := exec.Command(goTool, "build", "-trimpath", "-ldflags", "-s -w", "-o", path, "./cmd/sbx-guestd")
	cmd.SysProcAttr = hideWindow()
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+guestArch(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("sbx: build guest agent: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// sourceRoot finds this repository's root: LEE_SANDBOX_SOURCE, the directory
// this file was compiled from, or the working directory.
func sourceRoot() (string, error) {
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_SOURCE")); v != "" {
		return v, nil
	}
	var candidates []string
	if _, file, _, ok := runtime.Caller(0); ok {
		candidates = append(candidates, filepath.Join(filepath.Dir(file), "..", ".."))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd)
	}
	for _, dir := range candidates {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && strings.Contains(string(data), "module github.com/leevir7777/Lee-sandbox") {
			return dir, nil
		}
	}
	return "", errors.New("sbx: cannot find the Lee-sandbox source to build the guest agent; set LEE_SANDBOX_SOURCE or LEE_SANDBOX_GUESTD")
}

// InstallGuestAgent copies the compiled agent into the distribution at
// /usr/local/libexec/lee-sandbox/guestd (mode 0755) and writes its systemd unit.
// The binary travels base64-encoded on the script's standard input through
// wsl.exe; it is only copied when the installed copy differs, which Code
// Sandbox records as already_present. The unit is not started here: it starts
// once the runtime configuration exists.
func (r *Runtime) InstallGuestAgent(sb *Sandbox) error {
	return r.installGuestAgentContext(context.Background(), sb)
}

func (r *Runtime) installGuestAgentContext(ctx context.Context, sb *Sandbox) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := r.Paths.GuestAgent()
	if err != nil {
		return err
	}
	bin, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("sbx: read guest agent: %w", err)
	}
	if limaARMGuest {
		// Verify the very bytes being transferred, even after setup or an
		// explicit path override. Leave the installed guestd intact on error.
		if err := checkLimaARMGuest(bytes.NewReader(bin), int64(len(bin))); err != nil {
			return err
		}
	}
	sum := sha256.Sum256(bin)
	script := renderGuestAgentInstall(bin, hex.EncodeToString(sum[:]))
	if usesLima && r.limaService != nil {
		_, err := (limaBootstrap{r: r, sb: sb}).step(ctx, "安装虚拟机服务", script, 90)
		return err
	}
	if out, err := wsl2.RunAsRoot(sb.DistroName(), script); err != nil {
		return fmt.Errorf("sbx: install guest agent: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// renderGuestAgentInstall is the root script that installs the agent and its
// unit. Values are hex or constants and need no quoting.
//
// The binary is unpacked next to the installed one and renamed over it: a
// running daemon keeps its old inode, and writing into the running executable
// directly fails with ETXTBSY ("Text file busy"), which would leave every
// already-started sandbox with the old agent after an upgrade.
func renderGuestAgentInstall(bin []byte, sha256Hex string) string {
	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	b.WriteString("install -d -m 0755 /usr/local/libexec/lee-sandbox\n")
	fmt.Fprintf(&b, "if [ \"$(sha256sum %s 2>/dev/null | cut -d' ' -f1)\" != '%s' ]; then\n", GuestAgentInstallPath, sha256Hex)
	fmt.Fprintf(&b, "base64 -d >%s.new <<'LEE_SANDBOX_GUESTD'\n", GuestAgentInstallPath)
	b.WriteString(base64.StdEncoding.EncodeToString(bin))
	b.WriteString("\nLEE_SANDBOX_GUESTD\n")
	fmt.Fprintf(&b, "test \"$(sha256sum %s.new | cut -d' ' -f1)\" = '%s'\n", GuestAgentInstallPath, sha256Hex)
	fmt.Fprintf(&b, "chmod 0755 %s.new\n", GuestAgentInstallPath)
	fmt.Fprintf(&b, "mv -f %s.new %s\nfi\n", GuestAgentInstallPath, GuestAgentInstallPath)
	fmt.Fprintf(&b, "cat >%s <<'LEE_SANDBOX_UNIT'\n%sLEE_SANDBOX_UNIT\n", GuestAgentUnitPath, GuestAgentUnit)
	fmt.Fprintf(&b, "chmod 0644 %s\n", GuestAgentUnitPath)
	b.WriteString("mkdir -p /usr/local/bin\n")
	writeGuestAliases(&b, false)
	b.WriteString("systemctl daemon-reload\n")
	return b.String()
}

// Never replace a file, directory, or unrelated symlink at an alias path.
// The service always executes its managed path, even on a name collision.
func writeGuestAliases(b *strings.Builder, remove bool) {
	for _, link := range [][2]string{{GuestAgentInstallPath, GuestAgentCommandAlias}, {GuestAgentUnitPath, GuestAgentUnitAlias}} {
		source, alias := link[0], link[1]
		if remove {
			fmt.Fprintf(b, "if [ -L %s ] && [ \"$(readlink %s)\" = %s ]; then rm -f -- %s; fi\n", alias, alias, source, alias)
		} else {
			fmt.Fprintf(b, "if [ ! -e %s ] && [ ! -L %s ]; then ln -sT -- %s %s; fi\n", alias, alias, source, alias)
		}
	}
}

// GuestHostAddress resolves the VM proxy endpoint. Only mirrored networking
// can use loopback. Other guest-reported addresses must belong to Windows'
// active WSL virtual adapter before any credentials are published.
func (r *Runtime) GuestHostAddress(sb *Sandbox) (string, error) {
	return r.GuestHostAddressContext(context.Background(), sb)
}

// Synthetic guests have a separate host inventory set by the route tests.
// Never let a synthetic probe depend on this machine's network interfaces.
var fixtureGuestBindings []string

// GuestHostAddressContext queries the running distribution on each call.
// Neither a failed probe nor an empty route proves a loopback path exists.
func (r *Runtime) GuestHostAddressContext(parent context.Context, sb *Sandbox) (string, error) {
	if r == nil || sb == nil {
		return "", errors.New("sbx: guest runtime unavailable")
	}
	if usesLima && r.limaService != nil {
		return limaGuestHost(parent, r, sb)
	}
	if r.guestContextFn == nil && (runtime.GOOS != "windows" || r.rootExecFn != nil) {
		return "", errors.New("sbx: WSL network probe unavailable")
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, guestQueryBudget)
	defer cancel()
	out, err := r.RootExecContext(ctx, sb, guestNetworkProbe)
	if err != nil {
		return "", fmt.Errorf("sbx: probe guest network: %w", err)
	}
	mode, gateway := parseNetworkProbe(out)
	if mode == "mirrored" {
		return "127.0.0.1", nil
	}
	// Older WSL installations may lack wslinfo. Their candidates still
	// require independent proof of ownership from the host.
	if mode != "" && mode != "nat" && mode != "virtioproxy" && mode != "consomme" {
		return "", errors.New("sbx: 无法确认 WSL 网络模式，请检查沙箱网络")
	}
	if gateway == "" {
		return "", errors.New("sbx: WSL 未提供可用的宿主网关，请检查沙箱网络")
	}
	var hosts []string
	if r.guestContextFn != nil {
		hosts = fixtureGuestBindings
	} else {
		hosts = guestBindAddresses()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	for candidate := range strings.FieldsSeq(gateway) {
		ip := net.ParseIP(candidate)
		if ip.To4() == nil || !ip.IsPrivate() || ip.String() != candidate || candidate == "10.255.255.254" {
			continue // Includes loopback, IPv6 and the WSL DNS tunnel.
		}
		if slices.Contains(hosts, candidate) {
			return candidate, nil
		}
	}
	return "", errors.New("sbx: WSL 网关与 Windows 的 WSL 网卡不匹配，已阻止使用未经确认的代理地址")
}

// A failed query and a successful query with no default route must remain
// distinguishable. Mirrored networking needs no gateway lookup.
const guestNetworkProbe = `mode=
# Non-interactive WSL shells may omit the directory with the bundled
# networking helper. Prefer it over inferring NAT from a router address.
if [ -x /usr/lib/wsl/lib/wslinfo ]; then
    PATH="/usr/lib/wsl/lib:$PATH"
fi
if command -v wslinfo >/dev/null 2>&1; then
    mode="$(wslinfo --networking-mode 2>/dev/null)" || exit 1
    mode="${mode%$'\r'}"
    mode="${mode,,}"
fi
gateway=
if [ "$mode" != mirrored ]; then
    routes="$(ip -4 route show default 2>/dev/null)" || exit 1
    # Keep kernel order across VPN, on-link and multipath defaults.
    gateway="$(awk '
        $1 == "default" || $1 == "nexthop" {
            for (i=2; i<NF; ++i) if ($i == "via") {
                printf "%s%s", sep, $(i+1); sep=" "
            }
        }' <<< "$routes")" || exit 1
    # A resolver is only a hint. Windows verifies every candidate.
    if { [ "$mode" = nat ] || [ -z "$mode" ]; } && [ -z "$gateway" ] && [ -f /etc/resolv.conf ] && [ -r /etc/resolv.conf ]; then
        gateway="$(awk '$1 == "nameserver" {print $2; exit}' /etc/resolv.conf)" || exit 1
    fi
fi
printf 'mode=%s\ngateway=%s\n' "$mode" "$gateway"
`

// parseNetworkProbe reads the mode= and gateway= lines of the probe.
func parseNetworkProbe(out string) (mode, gateway string) {
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(out, "\r\n", "\n"), "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "mode=") || !strings.HasPrefix(lines[1], "gateway=") {
		return "", ""
	}
	return strings.TrimPrefix(lines[0], "mode="), strings.TrimPrefix(lines[1], "gateway=")
}

// NewGuestConfig is the runtime configuration of a sandbox: its identity, and
// the host proxy endpoint the guest is allowed to reach with the credentials
// of the vm-socks-in inbound. host is GuestHostAddress's result.
//
// peerPorts are the vm-socks ports of the other running sandboxes. WSL2
// distributions share one network namespace and one nftables, so the agent of
// each running sandbox renders the same table: its own endpoint and every
// peer's, or two sandboxes would overwrite each other's rules on heartbeat.
func NewGuestConfig(sb *Sandbox, ports Ports, host string, peerPorts ...int) sbxguest.Config {
	user, password := vmSocksCredential(sb)
	cfg := sbxguest.Config{
		SchemaVersion:  sbxguest.SchemaVersion,
		SandboxID:      sb.ID,
		Hostname:       hostnameFor(sb),
		WorkspaceUser:  WorkspaceUser,
		StateDirectory: sbxguest.DefaultStateDir,
		Timezone:       sb.Timezone,
		Locale:         sb.Locale,
		ProxyHost:      host,
		ProxyPort:      ports.VMSocks,
		ProxyUsername:  user,
		ProxyPassword:  password,
	}
	seen := map[int]bool{ports.VMSocks: true}
	for _, p := range peerPorts {
		if p < 1 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		cfg.PeerProxyPorts = append(cfg.PeerProxyPorts, p)
	}
	return cfg
}

// WriteGuestRuntimeConfig writes cfg as config.json into
// /run/lee-sandbox/guest-runtime (directory 0700, file 0600), the file the unit
// is conditioned on.
func (r *Runtime) WriteGuestRuntimeConfig(sb *Sandbox, cfg sbxguest.Config) error {
	return r.writeGuestRuntimeConfigContext(context.Background(), sb, cfg)
}

func (r *Runtime) writeGuestRuntimeConfigContext(parent context.Context, sb *Sandbox, cfg sbxguest.Config) error {
	if usesLima && r.limaService != nil {
		cfg.DedicatedNetwork = true
		if r.armGuestNetwork() {
			cfg.TunInterface = limaArmTunName
		}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	data, err := cfg.JSON()
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("set -euo pipefail\numask 077\n")
	fmt.Fprintf(&b, "install -d -m 0700 -o root -g root %s\n", GuestRuntimeDir)
	// Publish on the same filesystem. Interruption leaves the previous
	// config intact, and the daemon's open descriptor identifies its version.
	fmt.Fprintf(&b, "tmp=$(mktemp %s/.config.XXXXXXXX)\n", GuestRuntimeDir)
	b.WriteString("trap 'rm -f -- \"$tmp\"' EXIT\n")
	fmt.Fprintf(&b, "cat >\"$tmp\" <<'LEE_SANDBOX_CONFIG'\n%sLEE_SANDBOX_CONFIG\n", data)
	if cfg.SourceID != "" {
		// Only replace the exact config read from this peer. The source ID
		// is excluded from the serialized configuration.
		fmt.Fprintf(&b, "test \"$(stat -Lc '%%d:%%i' %s)\" = %s\n", GuestRuntimeConfigPath, shQuote(cfg.SourceID))
	}
	fmt.Fprintf(&b, "chmod 0600 \"$tmp\"\nmv -fT -- \"$tmp\" %s\ntrap - EXIT\n", GuestRuntimeConfigPath)
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	if _, err := r.RootExecContext(ctx, sb, b.String()); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("sbx: failed to publish guest runtime configuration")
	}
	return nil
}

// StartGuestAgent enables and restarts the agent's unit and waits until its
// state file reports a running agent of this boot. Units are managed as
// root: the workspace account cannot enable or restart them.
func (r *Runtime) StartGuestAgent(sb *Sandbox) error {
	return r.startGuestAgentContext(context.Background(), sb)
}

func (r *Runtime) startGuestAgentContext(ctx context.Context, sb *Sandbox) error {
	return r.restartGuestAgentContext(ctx, sb, true)
}

func (r *Runtime) restartGuestAgentContext(ctx context.Context, sb *Sandbox, enable bool) error {
	start, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if enable {
		if out, err := r.RootExecContext(start, sb, "systemctl enable "+GuestAgentUnitName); err != nil {
			return fmt.Errorf("sbx: enable guest agent: %w: %s", err, strings.TrimSpace(out))
		}
	}
	// A stale explicit-clear marker from a previous destroy must not cause
	// this restart's stop-post to tear down the firewall. The marker is only
	// valid for the single explicit stop that wrote it.
	if out, err := r.RootExecContext(start, sb, guestClearMarkerRemoveCmd); err != nil {
		return fmt.Errorf("sbx: clear stale firewall marker: %w: %s", err, strings.TrimSpace(out))
	}
	if out, err := r.RootExecContext(start, sb, "systemctl restart "+GuestAgentUnitName); err != nil {
		return fmt.Errorf("sbx: start guest agent: %w: %s", err, strings.TrimSpace(out))
	}
	if r.armGuestNetwork() {
		return r.waitLimaARMServices(ctx, sb)
	}
	return r.waitGuestAgentContext(ctx, sb, 30*time.Second)
}

// systemd starts lee-tun alongside the guestd heartbeat after restart.
// Give both checks a single window covering TimeoutStartSec=45s and the
// route probe. The earlier enable/restart deadline must not cancel a healthy
// tunnel, and a delayed heartbeat must not reset the tunnel's deadline.
func (r *Runtime) waitLimaARMServices(parent context.Context, sb *Sandbox) error {
	ready, cancel := context.WithTimeout(parent, 55*time.Second)
	defer cancel()
	if err := r.waitGuestAgentContext(ready, sb, 30*time.Second); err != nil {
		return err
	}
	err := r.verifyArmTunnel(ready, sb, true)
	if ready.Err() != nil {
		return fmt.Errorf("虚拟机网络服务尚未就绪：%w", ready.Err())
	}
	return err
}

// guestAgentReady checks a state snapshot against the fresh evidence a Ready
// guest needs: same sandbox, running, firewall synced, and a recent heartbeat.
// A leftover state file from an earlier boot or an old sandbox is rejected.
func guestAgentReady(sb *Sandbox, state sbxguest.State, now time.Time) string {
	if state.SchemaVersion != sbxguest.SchemaVersion {
		return fmt.Sprintf("schema version %d", state.SchemaVersion)
	}
	if state.State != sbxguest.StateRunning {
		return fmt.Sprintf("agent reports %s, firewall %s", state.State, state.Firewall)
	}
	if state.Firewall != sbxguest.FirewallSynced {
		return "firewall " + state.Firewall
	}
	if state.SandboxID == "" || state.SandboxID != sb.ID {
		return fmt.Sprintf("state belongs to sandbox %q, want %q", state.SandboxID, sb.ID)
	}
	updated, err := time.Parse(time.RFC3339, state.UpdatedAt)
	if err != nil {
		return "invalid updated_at in state"
	}
	if age := now.Sub(updated); age > 2*time.Minute || age < -2*time.Minute {
		return fmt.Sprintf("stale heartbeat (%s)", state.UpdatedAt)
	}
	return ""
}

// WaitGuestAgent waits until the agent's state file reports a running agent.
// A timeout names the last thing that was wrong, so that a failed start can
// be told apart from an agent that is up but reports another state.
func (r *Runtime) WaitGuestAgent(sb *Sandbox, timeout time.Duration) error {
	return r.waitGuestAgentContext(context.Background(), sb, timeout)
}

func (r *Runtime) waitGuestAgentContext(parent context.Context, sb *Sandbox, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var last string
	for ctx.Err() == nil {
		state, err := r.guestAgentStateContext(ctx, sb)
		// A result that arrives during cancellation or process cleanup must
		// never promote a timed-out guest to ready.
		if ctx.Err() != nil {
			break
		}
		switch {
		case err == nil:
			if reason := guestAgentReady(sb, state, time.Now()); reason == "" {
				return nil
			} else {
				last = reason
			}
		case err != nil:
			last = err.Error()
		}
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
	if last != "" {
		last += ": "
	}
	return fmt.Errorf("sbx: guest agent did not come up in %s: %s%w", sb.DistroName(), last, ctx.Err())
}

// GuestAgentState associates a heartbeat with the active service. A recent
// heartbeat alone can survive a distribution or systemd restart.
func (r *Runtime) GuestAgentState(sb *Sandbox) (sbxguest.State, error) {
	return r.guestAgentStateContext(context.Background(), sb)
}

func (r *Runtime) guestAgentStateContext(parent context.Context, sb *Sandbox) (sbxguest.State, error) {
	// A Lima query comprises two distinct SSH calls, both independently
	// bounded by guestAgentRead. Give each one its own existing allowance.
	budget := guestQueryBudget
	if usesLima && r.limaService != nil {
		budget *= 2
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	cfg, err := r.readGuestConfigContext(ctx, sb)
	if err != nil {
		if usesLima && errors.Is(err, context.DeadlineExceeded) {
			return sbxguest.State{}, fmt.Errorf("读取虚拟机服务配置超时: %w", err)
		}
		return sbxguest.State{}, err
	}
	ports, err := r.Paths.LookupPorts(sb.ID)
	if err != nil || ports.VMSocks != cfg.ProxyPort {
		return sbxguest.State{}, fmt.Errorf("sbx: guest proxy port does not match current sandbox")
	}
	state, err := r.liveGuestStateContext(ctx, sb, cfg)
	if usesLima && errors.Is(err, context.DeadlineExceeded) {
		return sbxguest.State{}, fmt.Errorf("读取虚拟机服务心跳超时: %w", err)
	}
	return state, err
}

var errGuestConfigMismatch = errors.New("sbx: guest runtime configuration does not match this sandbox or its proxy credentials")
var errGuestConfigReplaced = errors.New("sbx: guest agent has not loaded the current configuration; restart the sandbox to load the bundled guest agent")
var errLimaGuestUpgrade = errors.New("无法确认虚拟机服务已加载独立网络配置，请保存工作后停止并重新启动此沙箱")
var errGuestHeartbeatStale = errors.New("sbx: guest heartbeat is missing or stale")

func (r *Runtime) readGuestConfig(sb *Sandbox) (sbxguest.Config, error) {
	return r.readGuestConfigContext(context.Background(), sb)
}

// Configuration and heartbeat output may contain private guest settings.
// On failure, expose only cancellation or the caller's static diagnostic.
func (r *Runtime) guestAgentRead(parent context.Context, sb *Sandbox, script string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, guestQueryBudget)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r.rootExecFn != nil { // In-memory runtime used by the older fixtures.
		out, err := r.RootExec(sb, script)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return out, err
	}
	return r.RootExecContext(ctx, sb, script)
}

func validGuestSourceID(id string) bool {
	dev, ino, sep := strings.Cut(id, ":")
	_, devErr := strconv.ParseUint(dev, 10, 64)
	_, inoErr := strconv.ParseUint(ino, 10, 64)
	return sep && devErr == nil && inoErr == nil
}

func (r *Runtime) readGuestConfigContext(ctx context.Context, sb *Sandbox) (sbxguest.Config, error) {
	script := "set -eu\nsource_id=$(stat -Lc '%d:%i' " + GuestRuntimeConfigPath + ")\n" +
		"printf 'source=%s\\n' \"$source_id\"\ncat " + GuestRuntimeConfigPath + "\n" +
		"test \"$(stat -Lc '%d:%i' " + GuestRuntimeConfigPath + ")\" = \"$source_id\"\n"
	out, err := r.guestAgentRead(ctx, sb, script)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return sbxguest.Config{}, err
		}
		return sbxguest.Config{}, fmt.Errorf("sbx: cannot read guest runtime configuration")
	}
	var id string
	if strings.HasPrefix(out, "source=") {
		line, rest, ok := strings.Cut(out, "\n")
		id = strings.TrimSpace(strings.TrimPrefix(line, "source="))
		if !ok || !validGuestSourceID(id) {
			return sbxguest.Config{}, errors.New("sbx: invalid guest configuration identity")
		}
		out = rest
	}
	cfg, err := sbxguest.ParseConfig([]byte(out))
	if err != nil {
		return sbxguest.Config{}, errors.New("sbx: invalid guest runtime configuration")
	}
	user, password := vmSocksCredential(sb)
	if cfg.SandboxID != sb.ID || cfg.SandboxID == "" || cfg.ProxyUsername != user || cfg.ProxyPassword != password {
		return sbxguest.Config{}, errGuestConfigMismatch
	}
	cfg.SourceID = id
	return cfg, nil
}

func (r *Runtime) liveGuestState(sb *Sandbox, cfg sbxguest.Config) (sbxguest.State, error) {
	return r.liveGuestStateContext(context.Background(), sb, cfg)
}

func (r *Runtime) liveGuestStateContext(ctx context.Context, sb *Sandbox, cfg sbxguest.Config) (sbxguest.State, error) {
	state, err := r.observedGuestState(ctx, sb, cfg)
	if err != nil {
		return sbxguest.State{}, err
	}
	// Only managed Lima VMs have a bound limaService. A matching nft snapshot
	// alone cannot prove an older agent will enforce dedicated rules on its
	// next heartbeat. WSL keeps accepting legacy agents without a source ID.
	if r.limaService != nil && (!cfg.DedicatedNetwork || !validGuestSourceID(state.ConfigSourceID)) {
		return sbxguest.State{}, errLimaGuestUpgrade
	}
	if r.armGuestNetwork() && cfg.TunInterface != limaArmTunName {
		return sbxguest.State{}, errLimaGuestUpgrade
	}
	if state.ConfigSourceID != "" && state.ConfigSourceID != cfg.SourceID {
		return sbxguest.State{}, errGuestConfigReplaced
	}
	return state, nil
}

// Validate the running process and its fresh heartbeat independently of
// which configuration it loaded. Only membership repair may act on a stale
// source, and only after checking the current firewall and every owner.
func (r *Runtime) observedGuestState(ctx context.Context, sb *Sandbox, cfg sbxguest.Config) (sbxguest.State, error) {
	// Compare executable inodes too. The agent is replaced by rename and an
	// old process can still be running the previous inode at the same path.
	script := `set -eu
unit=` + GuestAgentUnitName + `
systemctl is-active --quiet "$unit"
pid=$(systemctl show --property=MainPID --value "$unit")
test "$pid" -gt 1
test "/proc/$pid/exe" -ef ` + GuestAgentInstallPath + `
cat /proc/sys/kernel/random/boot_id
echo "$pid"
cat -- ` + shQuote(sbxguest.StatePath(cfg)) + `
test "$(systemctl show --property=MainPID --value "$unit")" = "$pid"
test "/proc/$pid/exe" -ef ` + GuestAgentInstallPath + `
systemctl is-active --quiet "$unit"
`
	if cfg.SourceID != "" {
		script += "test \"$(stat -Lc '%d:%i' " + GuestRuntimeConfigPath + ")\" = " + shQuote(cfg.SourceID) + "\n"
	}
	out, err := r.guestAgentRead(ctx, sb, script)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return sbxguest.State{}, err
		}
		return sbxguest.State{}, fmt.Errorf("sbx: guest service is inactive or changed during inspection")
	}
	parts := strings.SplitN(strings.TrimSpace(strings.ReplaceAll(out, "\r\n", "\n")), "\n", 3)
	if len(parts) != 3 || parts[0] == "" {
		return sbxguest.State{}, fmt.Errorf("sbx: missing guest boot or process identity")
	}
	pid, err := strconv.Atoi(parts[1])
	if err != nil || pid <= 1 {
		return sbxguest.State{}, fmt.Errorf("sbx: invalid guest service process identity")
	}
	state, err := sbxguest.ParseState([]byte(parts[2]))
	if err != nil {
		return sbxguest.State{}, fmt.Errorf("sbx: invalid guest service state")
	}
	if state.PID != pid || state.BootID != parts[0] || state.SandboxID != sb.ID || state.ProxyHost != cfg.ProxyHost || state.ProxyPort != cfg.ProxyPort {
		return sbxguest.State{}, fmt.Errorf("sbx: guest heartbeat does not match live service and configured route")
	}
	if !guestHeartbeatFresh(state.UpdatedAt, cfg.HeartbeatMS, time.Now()) {
		return sbxguest.State{}, errGuestHeartbeatStale
	}
	return state, nil
}

func guestHeartbeatFresh(value string, intervalMS int, now time.Time) bool {
	updated, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return false
	}
	ttl := 2 * time.Minute
	if intervalMS > 0 && intervalMS < sbxguest.DefaultHeartbeatMS {
		ttl = max(8*time.Second, 4*time.Duration(intervalMS)*time.Millisecond)
	}
	age := now.Sub(updated)
	return age >= -2*time.Minute && age <= ttl
}

// A live WSL hold and a matching host proxy are insufficient evidence that
// a previously stopped sandbox completed guest setup before interruption.
func (r *Runtime) verifyGuestRecovery(ctx context.Context, sb *Sandbox) error {
	state, err := r.guestAgentStateContext(ctx, sb)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if guestAgentReady(sb, state, time.Now()) != "" {
		return errors.New("sbx: guest agent not ready for recovery")
	}
	return nil
}

// EnsureGuestAgent brings the agent of a sandbox up to date and starts it: it
// installs the binary and unit, resolves the host address, writes the runtime
// configuration and restarts the unit. Peer changes update only their port list.
func (r *Runtime) EnsureGuestAgent(sb *Sandbox, peerPorts ...int) error {
	return r.ensureGuestAgentContext(context.Background(), sb, peerPorts...)
}

func (r *Runtime) ensureGuestAgentContext(ctx context.Context, sb *Sandbox, peerPorts ...int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if r != nil && r.ensureGuestAgentFn != nil {
		return r.ensureGuestAgentFn(sb, peerPorts...)
	}
	// EnsureGuestAgent is an explicit start/kernel-reconfigure action. Missing
	// ports may be allocated only here; corrupt records remain a hard error.
	ports, err := r.Paths.EnsurePorts(sb.ID)
	if err != nil {
		return err
	}
	host, err := r.GuestHostAddressContext(ctx, sb)
	if err != nil {
		return err
	}
	if err := r.installGuestAgentContext(ctx, sb); err != nil {
		return err
	}
	cfg := NewGuestConfig(sb, ports, host, peerPorts...)
	if r.armGuestNetwork() {
		if err := r.installArmTunnel(ctx, sb, cfg); err != nil {
			return err
		}
	}
	if err := r.writeGuestRuntimeConfigContext(ctx, sb, cfg); err != nil {
		return err
	}
	return r.startGuestAgentContext(ctx, sb)
}

// Failed starts must not authorize removal of a table shared by other distros.
// Terminating this attempt's hold below will tear down its private /run state.
const guestQuiesceScript = "set -eu\n" + guestClearMarkerRemoveCmd + "\nsystemctl stop " + GuestAgentUnitName + "\n"

func (r *Runtime) quiesceGuestAgent(sb *Sandbox) error {
	if r.stopGuestAgentFn != nil {
		return r.stopGuestAgentFn(sb)
	}
	if up, err := r.Observe(sb); err != nil || !up {
		return err
	}
	if err := r.verifyBoundWSLRegistration(sb); err != nil {
		return err
	}
	return r.rootScript(sb, "stop guest agent without removing shared firewall", guestQuiesceScript)
}

// StopGuestAgent stops and removes the agent of a sandbox: its unit, the
// runtime configuration and the binary. A distribution that is not running
// is left alone, as unregistering it removes everything anyway.
func (r *Runtime) StopGuestAgent(sb *Sandbox) error {
	if r != nil && r.stopGuestAgentFn != nil {
		return r.stopGuestAgentFn(sb)
	}
	if !r.Running(sb) {
		return nil
	}
	return r.rootScript(sb, "remove guest agent", renderGuestAgentRemove())
}

// renderGuestAgentRemove is the root script that stops and removes the agent.
func renderGuestAgentRemove() string {
	var b strings.Builder
	b.WriteString("set -u\n")
	// R7-P1-11: only an explicit destroy/stop may tear down nftables and local
	// DNS. Write the one-shot marker before stopping; the unit's
	// ExecStopPost runs `firewall-clear --if-stopped` and consumes it. A crash,
	// restart or bad-config exit has no marker and keeps the rules/DNS.
	fmt.Fprintf(&b, "install -d -m 0755 /run/lee-sandbox\n")
	fmt.Fprintf(&b, "touch %s\n", GuestClearMarkerPath)
	fmt.Fprintf(&b, "systemctl disable --now %s >/dev/null 2>&1 || true\n", GuestAgentUnitName)
	// If the unit could not run its stop hook (already stopped / crashed),
	// clear directly only for this explicit removal. A real clear failure must
	// abort before consuming the marker and removing the unit so the operator
	// can retry; never swallow it and leave nft/DNS behind.
	fmt.Fprintf(&b, "if [ -x %s ]; then %s firewall-clear --if-stopped || { echo 'sbx-guestd: explicit firewall clear failed; marker kept for retry' >&2; exit 1; }; fi\n", GuestAgentInstallPath, GuestAgentInstallPath)
	// Consume the one-shot marker only after the explicit clear succeeded.
	fmt.Fprintf(&b, "rm -f %s\n", GuestClearMarkerPath)
	writeGuestAliases(&b, true)
	fmt.Fprintf(&b, "rm -f %s %s %s\n", GuestAgentUnitPath, GuestRuntimeConfigPath, GuestAgentInstallPath)
	fmt.Fprintf(&b, "rmdir %s 2>/dev/null || true\n", GuestRuntimeDir)
	b.WriteString("systemctl daemon-reload 2>/dev/null || true\n")
	return b.String()
}

// rootScript runs a shell script as root in the sandbox's distribution and
// wraps a failure in what was being done.
func (r *Runtime) rootScript(sb *Sandbox, what, script string) error {
	out, err := wsl2.RunAsRoot(sb.DistroName(), script)
	if err != nil {
		return fmt.Errorf("sbx: %s: %v: %s", what, err, strings.TrimSpace(out))
	}
	return nil
}
