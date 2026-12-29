// Command sbx-guestd is the guest agent of a Lee Sandbox sandbox: the Lee
// Sandbox counterpart of Code Sandbox's code-sandbox-guestd. It runs in the
// WSL2 distribution as lee-sandbox-guestd.service and has the three subcommands
// Code Sandbox's unit calls:
//
//	sbx-guestd daemon --config <config.json>
//	sbx-guestd firewall-sync --config <config.json>
//	sbx-guestd firewall-clear [--config <config.json>]
//
// firewall-sync renders the nftables ruleset from the configuration, writes it
// to the rules file and applies it with nft -f; firewall-clear removes the table
// the same way. daemon keeps the policy in force: it applies the ruleset, points
// the guest's resolver at a local forwarder that carries every query through
// the host proxy, and re-checks the ruleset on every heartbeat, recording what
// it sees in the state file.
//
// The configuration lives at /run/lee-sandbox/guest-runtime/config.json and is
// written by the host; its schema is in package sbxguest.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

const usage = `usage: sbx-guestd <command> [flags]

commands:
  daemon --config <path>          run the guest runtime agent
  firewall-sync --config <path>  apply the sandbox nftables ruleset
  firewall-clear [--config <path>] [--if-stopped] [--clear-marker <path>]
                                 remove the sandbox nftables ruleset
`

// defaultClearMarkerPath is the one-shot explicit-stop marker written by the
// host destroy/remove script (see internal/sbx.GuestClearMarkerPath). The
// systemd ExecStopPost invokes firewall-clear --if-stopped; without this
// marker a restart/crash/bad-config stop keeps nftables and local DNS.
const defaultClearMarkerPath = "/run/lee-sandbox/allow-clear"

func main() {
	if len(os.Args) < 2 {
		fail(2, errors.New("missing command"))
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	configPath := fs.String("config", "", "guest runtime config (default "+defaultConfigPath+")")
	ifStopped := fs.Bool("if-stopped", false, "only clear when the explicit-stop marker exists")
	clearMarker := fs.String("clear-marker", defaultClearMarkerPath, "explicit-stop marker path used with --if-stopped")
	if err := fs.Parse(os.Args[2:]); err != nil {
		fail(2, err)
	}
	if fs.NArg() != 0 {
		fail(2, fmt.Errorf("unexpected argument %q", fs.Arg(0)))
	}
	if *configPath == "" {
		*configPath = defaultConfigPath
	}
	var err error
	switch cmd {
	case "firewall-sync":
		err = firewallSync(*configPath)
	case "firewall-clear":
		err = firewallClear(*configPath, *ifStopped, *clearMarker)
	case "daemon":
		err = runDaemon(*configPath)
	default:
		fail(2, fmt.Errorf("unknown command %q", cmd))
	}
	if err != nil {
		fail(1, err)
	}
}

const defaultConfigPath = "/run/lee-sandbox/guest-runtime/config.json"

func fail(code int, err error) {
	fmt.Fprintln(os.Stderr, "sbx-guestd:", err)
	if code == 2 {
		fmt.Fprint(os.Stderr, usage)
	}
	os.Exit(code)
}

// nft is the nftables binary: /usr/sbin/nft on the guest image, wherever PATH
// has it otherwise.
func nft() string {
	if _, err := os.Stat("/usr/sbin/nft"); err == nil {
		return "/usr/sbin/nft"
	}
	return "nft"
}

func runNft(args ...string) (string, error) {
	// A stalled nft command must not leave systemd reporting an active
	// daemon whose heartbeat has stopped indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft(), args...)
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return string(out), err
}

// firewallSync renders the ruleset, writes it to the rules file and applies it.
// It then lists the chain and fails unless the drop policy and every rule are in
// place: a ruleset that applied only in part is reported, not assumed.
func firewallSync(configPath string) error {
	cfg, err := sbxguest.LoadConfig(configPath)
	if err != nil {
		return err
	}
	return syncFirewall(cfg)
}

func syncFirewall(cfg sbxguest.Config) error {
	rulesPath := cfg.WithDefaults().RulesPath
	if err := os.MkdirAll(filepath.Dir(rulesPath), 0o755); err != nil {
		return err
	}
	if err := writeFile(rulesPath, []byte(sbxguest.RenderRuleset(cfg)), 0o600); err != nil {
		return err
	}
	if out, err := runNft("-f", rulesPath); err != nil {
		return fmt.Errorf("nft -f %s: %v: %s", rulesPath, err, trim(out))
	}
	listing, err := runNft("list", "chain", "inet", "lee_sandbox", "output")
	if err != nil {
		return fmt.Errorf("list chain inet lee_sandbox output: %v: %s", err, trim(listing))
	}
	if !sbxguest.RulesetEnforced(listing, cfg) {
		return fmt.Errorf("%w:\n%s", sbxguest.ErrNotEnforced, trim(listing))
	}
	return nil
}

// firewallClear removes the table through an nft file as well, then the rules
// file and the resolver the daemon installed.
//
// When ifStopped is set (the systemd ExecStopPost path), the clear is only
// performed when the explicit-stop marker exists. A restart, crash or bad
// configuration exit leaves the nftables rules and local DNS in place; the
// next firewall-sync reconciles them. The marker is consumed (removed) only
// after a successful clear, so a failed clear can be retried.
func firewallClear(configPath string, ifStopped bool, markerPath string) error {
	if ifStopped {
		if markerPath == "" {
			markerPath = defaultClearMarkerPath
		}
		if _, err := os.Stat(markerPath); err != nil {
			fmt.Fprintf(os.Stderr, "sbx-guestd: firewall-clear --if-stopped skipped: no explicit-stop marker %s\n", markerPath)
			return nil
		}
	}
	cfg := sbxguest.DefaultConfig()
	if _, err := os.Stat(configPath); err == nil {
		if c, err := sbxguest.LoadConfig(configPath); err == nil {
			cfg = c
		}
	}
	if err := clearFirewall(cfg); err != nil {
		return err
	}
	if ifStopped && markerPath != "" {
		_ = os.Remove(markerPath)
	}
	return nil
}

func clearFirewall(cfg sbxguest.Config) error {
	cfg = cfg.WithDefaults()
	clear := filepath.Join(cfg.StateDirectory, "nftables-clear.conf")
	if err := os.MkdirAll(filepath.Dir(clear), 0o700); err != nil {
		return err
	}
	if err := writeFile(clear, []byte(sbxguest.RenderClear()), 0o600); err != nil {
		return err
	}
	if out, err := runNft("-f", clear); err != nil {
		os.Remove(clear)
		return fmt.Errorf("nft -f %s: %v: %s", clear, err, trim(out))
	}
	os.Remove(clear)
	os.Remove(cfg.RulesPath)
	restoreResolvConf(cfg)
	if s, err := sbxguest.ReadState(cfg); err == nil {
		s.Firewall, s.UpdatedAt = sbxguest.FirewallCleared, now()
		sbxguest.WriteState(cfg, s)
	}
	return nil
}

// Read and identify the same file, even if the host publishes a newer one.
func readDaemonConfig(f *os.File) (sbxguest.Config, error) {
	id, err := configFileID(f)
	if err != nil {
		return sbxguest.Config{}, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return sbxguest.Config{}, err
	}
	cfg, err := sbxguest.ParseConfig(data)
	if err != nil {
		return sbxguest.Config{}, err
	}
	cfg.SourceID = id
	return cfg, nil
}

func publishHeartbeat(cfg sbxguest.Config, state sbxguest.State) error {
	if err := sbxguest.WriteState(cfg, state); err != nil {
		return fmt.Errorf("publish guest heartbeat: %w", err)
	}
	return nil
}

func runDaemon(configPath string) error {
	f, err := os.Open(configPath)
	if err != nil {
		return err
	}
	defer f.Close()
	cfg, err := readDaemonConfig(f)
	if err != nil {
		return err
	}
	cfg = usableDNSListen(cfg)
	bootID := readTrim("/proc/sys/kernel/random/boot_id")
	state := sbxguest.NewState(cfg, bootID, os.Getpid())
	record := func() error { return publishHeartbeat(cfg, state) }

	if err := syncFirewall(cfg); err != nil {
		state.State, state.Firewall, state.Error, state.UpdatedAt = sbxguest.StateFailed, sbxguest.FirewallUnsynced, err.Error(), now()
		record()
		return err
	}
	state.Syncs = 1
	if err := installResolvConf(cfg); err != nil {
		state.State, state.Error, state.UpdatedAt = sbxguest.StateFailed, err.Error(), now()
		record()
		return err
	}
	fwder, err := newDNSForwarder(cfg)
	if err != nil {
		state.State, state.Error, state.UpdatedAt = sbxguest.StateFailed, err.Error(), now()
		record()
		return err
	}
	defer fwder.Close()
	state.UpdatedAt = now()
	if err := record(); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	done := make(chan struct{})
	go func() { fwder.Serve(ctx); close(done) }()

	ticker := time.NewTicker(time.Duration(cfg.HeartbeatMS) * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			fwder.Close()
			<-done
			state.State, state.UpdatedAt = sbxguest.StateStopped, now()
			return record()
		case <-done:
			// No healthy heartbeat while the DNS listener is unavailable.
			state.State, state.Error, state.UpdatedAt = sbxguest.StateFailed, "guest DNS listener stopped", now()
			return errors.Join(errors.New(state.Error), record())
		case <-ticker.C:
			listing, err := runNft("list", "chain", "inet", "lee_sandbox", "output")
			if err == nil && sbxguest.RulesetEnforced(listing, cfg) {
				state.Firewall, state.Error = sbxguest.FirewallSynced, ""
			} else if err := syncFirewall(cfg); err != nil {
				state.Firewall, state.Error = sbxguest.FirewallUnsynced, err.Error()
			} else {
				state.Syncs++
				state.Firewall, state.Error = sbxguest.FirewallSynced, ""
			}
			state.UpdatedAt = now()
			// Let systemd's Restart=on-failure recover from lost state storage
			// instead of leaving a stale running heartbeat behind.
			if err := record(); err != nil {
				return err
			}
		}
	}
}

// installResolvConf points the guest's resolver at the local forwarder. The
// file WSL generated is kept beside it so that firewall-clear can put it back.
func installResolvConf(cfg sbxguest.Config) error {
	cfg = cfg.WithDefaults()
	if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" && cfg.DedicatedNetwork && cfg.TunInterface == "lee-tun0" {
		return installTunResolver(cfg)
	}
	backup := cfg.ResolvConf + ".lee-sandbox"
	if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
		if data, err := os.ReadFile(cfg.ResolvConf); err == nil {
			if err := writeFile(backup, data, 0o644); err != nil {
				return err
			}
		}
	}
	return replaceFile(cfg.ResolvConf, []byte(sbxguest.ResolvConf(cfg)), 0o644)
}

// The service has UMask=0077. Only a freshly generated loopback nameserver
// line should be readable by workspace, never the original resolver or backup.
func installTunResolver(cfg sbxguest.Config) (err error) {
	addr, err := netip.ParseAddrPort(cfg.DNSListen)
	if err != nil || !addr.Addr().IsLoopback() || addr.Addr().Zone() != "" || addr.Port() != 53 {
		return errors.New("expected a loopback DNS listener on port 53")
	}
	path := cfg.ResolvConf
	backup := path + ".lee-sandbox"
	if info, statErr := os.Lstat(backup); errors.Is(statErr, os.ErrNotExist) {
		data, readErr := os.ReadFile(path)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
			return readErr
		}
		if readErr == nil {
			b, err := os.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			_, err = b.Write(data)
			if err = errors.Join(err, b.Close()); err != nil {
				return errors.Join(err, os.Remove(backup))
			}
		}
	} else if statErr != nil {
		return statErr
	} else if !info.Mode().IsRegular() {
		return errors.New("unexpected resolver backup type")
	}

	// Rename over the resolver itself, including when it is a systemd symlink.
	// Never chmod a previously existing inode, even on a service restart.
	f, err := os.CreateTemp(filepath.Dir(path), ".lee-resolver-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(f.Name()))
		}
	}()
	if _, err = f.WriteString("nameserver " + addr.Addr().String() + "\n"); err == nil {
		err = f.Chmod(0o644)
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func restoreResolvConf(cfg sbxguest.Config) {
	cfg = cfg.WithDefaults()
	backup := cfg.ResolvConf + ".lee-sandbox"
	if data, err := os.ReadFile(backup); err == nil {
		replaceFile(cfg.ResolvConf, data, 0o644)
		os.Remove(backup)
	}
}

// replaceFile writes a file in place of a symlink rather than through it.
func replaceFile(path string, data []byte, mode os.FileMode) error {
	os.Remove(path)
	return writeFile(path, data, mode)
}

func writeFile(path string, data []byte, mode os.FileMode) error {
	return os.WriteFile(path, data, mode)
}

func readTrim(path string) string {
	data, _ := os.ReadFile(path)
	return trim(string(data))
}

func trim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func now() string { return time.Now().UTC().Format(time.RFC3339) }
