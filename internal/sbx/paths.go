// Package sbx is the host-side core of a sandbox. It follows the structure of
// Code Sandbox 0.4.14: a SQLite state database, one WSL2 distribution per
// sandbox imported from a rootfs tar, a host sing-box carrying the sandbox's
// traffic, and a fingerprint browser per sandbox. It does not depend on the
// cage package tree: there is no Lima, QEMU or container layer beneath it.
package sbx

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Paths is where the host program keeps its files. Large, re-downloadable
// assets (rootfs, browser engine, proxy core, per-sandbox runtimes and
// browser profiles) live under Local; state that cannot be rebuilt (the state
// database, SSH access records, keys) lives under Roaming. The two roots can
// be moved with LEE_SANDBOX_LOCAL and LEE_SANDBOX_ROAMING.
type Paths struct {
	Local   string
	Roaming string
}

// DefaultPaths resolves the two roots for the current user.
func DefaultPaths() (Paths, error) {
	var p Paths
	if runtime.GOOS == "windows" {
		p.Local = os.Getenv("LOCALAPPDATA")
		p.Roaming = os.Getenv("APPDATA")
	}
	if p.Local == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return p, err
		}
		p.Local = cache
	}
	if p.Roaming == "" {
		conf, err := os.UserConfigDir()
		if err != nil {
			return p, err
		}
		p.Roaming = conf
	}
	p.Local = filepath.Join(p.Local, "LeeSandbox")
	p.Roaming = filepath.Join(p.Roaming, "lee-sandbox")
	if v := os.Getenv("LEE_SANDBOX_LOCAL"); v != "" {
		p.Local = v
	}
	if v := os.Getenv("LEE_SANDBOX_ROAMING"); v != "" {
		p.Roaming = v
	}
	abs := func(dir string) string {
		a, err := filepath.Abs(dir)
		if err != nil {
			return dir
		}
		return a
	}
	p.Local, p.Roaming = abs(p.Local), abs(p.Roaming)
	return p, nil
}

func (p Paths) StateDB() string {
	// F03: the update launcher starts the candidate against an isolated
	// copied database via this override. The production default is unchanged.
	if v := dbEnvOverride(); v != "" {
		return filepath.Clean(v)
	}
	// A02: strict resolution. On a recovery condition we still return the
	// expected pointer location (never silently the default state.db when a
	// committed generation is missing/corrupt); the service layer and update
	// transaction callers use ResolveStateDB/ResolveStateDBForService to get
	// the typed error and refuse to open/create the wrong database.
	res, err := p.ResolveStateDB()
	if err == nil && res != nil && res.Path != "" {
		return res.Path
	}
	if res != nil && res.Recovery != nil && res.Recovery.ExpectedPath != "" {
		return res.Recovery.ExpectedPath
	}
	return filepath.Join(p.Roaming, "state.db")
}

// StateDBResolved returns the strict resolved state DB path. Callers that
// must fail closed (startup, worker launch, diagnostics) should use this
// instead of the compatibility-only StateDB string helper.
func (p Paths) StateDBResolved() (string, error) {
	res, err := p.ResolveStateDB()
	if err != nil {
		return "", err
	}
	if res == nil || strings.TrimSpace(res.Path) == "" {
		return "", errors.New("state database path is empty")
	}
	return res.Path, nil
}

// UpdateControlDB is the independent update transaction database. It is
// deliberately separate from the business state.db so a failed candidate
// migration or business-DB rollback can never roll back update job history,
// release cache or accepted sequence.
func (p Paths) UpdateControlDB() string { return filepath.Join(p.Roaming, "update-control.db") }

// ActiveDBPointer is the durable pointer to the currently committed app+DB
// generation pair. It is consulted on startup when the DB file location was
// moved to an isolated generation directory.
func (p Paths) ActiveDBPointer() string   { return filepath.Join(p.Roaming, "active-db-pointer.json") }
func (p Paths) SSHAccessDir() string      { return filepath.Join(p.Roaming, "ssh-access") }
func (p Paths) SSHKeysDir() string        { return filepath.Join(p.Roaming, "ssh-keys") }
func (p Paths) SSHHostKeysDir() string    { return filepath.Join(p.Local, "ssh-host-keys") }
func (p Paths) RootfsDir() string         { return filepath.Join(p.Local, "rootfs", "amd64") }
func (p Paths) BrowserEnginesDir() string { return filepath.Join(p.Local, "browser-engines") }
func (p Paths) BrowserAssetsDir() string  { return filepath.Join(p.Local, "browser-assets") }
func (p Paths) HostToolsDir() string      { return filepath.Join(p.Local, "host-tools", "sing-box") }
func (p Paths) RuntimesDir() string       { return filepath.Join(p.Local, "runtimes") }
func (p Paths) BrowsersDir() string       { return filepath.Join(p.Local, "browsers") }
func (p Paths) PortsDir() string          { return filepath.Join(p.Local, "browsers", "ports") }
func (p Paths) PersistentDataDir() string { return filepath.Join(p.Local, "persistent-data") }

func (p Paths) RuntimeDir(id string) string    { return filepath.Join(p.RuntimesDir(), id) }
func (p Paths) BrowserDir(id string) string    { return filepath.Join(p.BrowsersDir(), id) }
func (p Paths) PersistentDir(id string) string { return filepath.Join(p.PersistentDataDir(), id) }

// A bare tool name can be either an extensionless binary or a directory
// containing its .exe. Never stop at the directory itself.
func hostCoreFile(p Paths, name, env string) (string, error) {
	if override := strings.TrimSpace(os.Getenv(env)); override != "" {
		// Keep explicit overrides authoritative, including bare commands
		// resolved by the launcher. Never silently switch to another core.
		if info, err := os.Stat(override); err == nil && !info.Mode().IsRegular() {
			return "", errors.New(env + " must name a regular file")
		}
		return override, nil
	}
	base := filepath.Join(p.HostToolsDir(), name)
	for _, candidate := range []string{base + ".exe", base, filepath.Join(base, name+".exe")} {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			return candidate, nil
		}
	}
	return "", nil
}

// bundledAsset returns the first of names that exists next to the executable
// under runtime-assets, Code Sandbox's layout for the files a release ships
// (sing-box-windows-amd64.exe, the guest agent). It is empty when there is
// none; the environment and the data root are always looked at first.
func bundledAsset(names ...string) string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if usesLima {
		for i, name := range names {
			names[i] = limaAsset(name)
		}
		return bundledAssetIn(filepath.Join(filepath.Dir(exe), "..", "Resources"), names...)
	}
	return bundledAssetIn(filepath.Dir(exe), names...)
}

// bundledAssetIn is bundledAsset for a program directory.
func bundledAssetIn(exeDir string, names ...string) string {
	for _, name := range names {
		c := filepath.Join(exeDir, "runtime-assets", name)
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// Rootfs returns the rootfs tar to import new sandboxes from. LEE_SANDBOX_ROOTFS
// names it explicitly; otherwise the newest *.tar in the rootfs directory is used.
func (p Paths) Rootfs() (string, error) {
	if v := strings.TrimSpace(os.Getenv("LEE_SANDBOX_ROOTFS")); v != "" {
		if _, err := os.Stat(v); err != nil {
			return "", err
		}
		return v, nil
	}
	return installedRootfs(p.RootfsDir())
}

// NewID returns a sandbox identifier in Code Sandbox's form, sbx_<16 hex>.
func NewID() string { return "sbx_" + randomHex(8) }

// NewEgressID returns an egress identifier in the form cegr_<16 hex>.
func NewEgressID() string { return "cegr_" + randomHex(8) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// NewPassword returns a random password of n random bytes in hex.
func NewPassword(n int) string { return randomHex(n) }

// randomUint32 returns a random 32-bit unsigned integer.
func randomUint32() uint32 {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return binary.BigEndian.Uint32(b)
}

func now() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }
