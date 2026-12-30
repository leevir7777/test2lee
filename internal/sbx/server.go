package sbx

// server.go is the loopback HTTP front of the service: it serves the embedded
// workbench page and a JSON API over a Backend. It listens on 127.0.0.1 only
// and refuses requests whose Host header is not its own loopback address, so a
// page on another site cannot reach it through DNS rebinding.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// readyCheckerEntry is the atomically replaceable ready self-check closure.
type readyCheckerEntry struct {
	fn  func() UpdateReadyStatus
	gen uint64
}

// apiTokenHeader carries the per-launch secret that proves a loopback request
// came from the workbench. Desktop mode also verifies the native peer. The
// token is generated at startup and never written to logs.
const apiTokenHeader = "X-Lee-Token"

//go:embed all:web
var webFS embed.FS

// Backend is what the HTTP server needs from the host side. *Service
// satisfies it; the tests run the server against a fake.
type Backend interface {
	List() ([]*Sandbox, error)
	ListEgresses() ([]*Egress, error)
	AddEgress(name, nodeLink string) (*Egress, error)
	Create(ctx context.Context, name, egressID string, log func(string)) (*Sandbox, error)
	Start(ctx context.Context, id string, log func(string)) error
	Stop(ctx context.Context, id string, log func(string)) error
	Delete(ctx context.Context, id string, log func(string)) error
	OpenBrowser(ctx context.Context, id string, log func(string)) (Ports, error)
	// OpenClaude opens the sandbox's Claude Code client (prebaked CLI) in a host
	// terminal attached to the running sandbox.
	OpenClaude(ctx context.Context, id string, log func(string)) error
	// LaunchClaudeDesktop opens the sandbox's optional isolated Claude Desktop
	// and returns once it is running (requires the matching host install).
	LaunchClaudeDesktop(ctx context.Context, id string, log func(string)) error
	SSHAccess(id string) (SSHAccessConfig, error)
	// SandboxSettings reads the settings pages of a sandbox;
	// UpdateSettings changes them.
	SandboxSettings(id string) (SandboxSettings, error)
	Stats(id string) (Stats, error)
	UpdateSettings(id string, patch SettingsPatch, log func(string)) (SandboxSettings, error)
	// SetupPaths is where the first-run setup installs the runtime's files.
	SetupPaths() Paths
}

var _ Backend = (*Service)(nil)

// FeatureBackend is the part of the service the pages Code Sandbox 0.4.22 added
// need: traffic accounting, Claude Code usage, session groups and transfer, the
// line pool and the browser engine switch. It is a separate interface so a
// backend without them (a test fake) still serves the base surface, and the
// pages answer 501 instead of failing.
type FeatureBackend interface {
	Traffic(id string) (TrafficReport, error)
	EgressTraffic(egressID string) (TrafficReport, error)
	Usage(id string, days int) (UsageReport, error)
	Sessions(id string, includeArchived bool) (SessionsReport, error)
	ExportSessions(id string, sessionIDs []string) (SessionPack, error)
	ImportSessions(id, packPath string) (SessionPack, error)
	ListSessionPacks() ([]SessionPack, error)
	CreateSessionGroup(id, name, color string) (*SessionGroup, error)
	RenameSessionGroup(id, groupID, name, color string) (*SessionGroup, error)
	DeleteSessionGroup(id, groupID string) error
	AssignSession(id, sessionID, groupID string) error
	Lines(id string) (LinesReport, error)
	AddLine(id, egressID string) (LinesReport, error)
	RemoveLine(id, egressID string) (LinesReport, error)
	SelectLine(ctx context.Context, id, egressID string, log func(string)) (LinesReport, error)
	SetLineMode(id, mode string) (LinesReport, error)
	Engines(id string) (EngineReport, error)
	SelectEngine(id, provider, version string) (EngineReport, error)
	// 宿主代理内核与节点：mihomo 一个进程装整池节点，切节点不用重启代理。
	Kernel(id string) (string, error)
	SetKernel(ctx context.Context, id, kernel string, log func(string)) (NodesReport, error)
	Nodes(id string) (NodesReport, error)
	SelectNode(ctx context.Context, id, name string, log func(string)) (NodesReport, error)
	TestNodes(ctx context.Context, id string, log func(string)) (NodesReport, error)
	// 目录映射与端口映射：宿主目录进沙箱、沙箱端口出到宿主。
	DirMounts(id string) ([]DirMount, error)
	SetDirMounts(id string, mounts []DirMount) ([]DirMount, error)
	ApplyDirMounts(id string) ([]DirMount, error)
	PortMaps(id string) ([]PortMap, error)
	SetPortMaps(id string, ports []PortMap) ([]PortMap, error)
	ReapplyPortMaps(id string) ([]PortMap, error)
	GuestListeningPorts(id string) ([]int, error)
	// Verify 做一遍代理链路自检：内核、节点、guest 代理、端口映射、目录映射、浏览器。
	Verify(id string) (VerifyReport, error)
	// SSH 公钥同步、宿主 SSH config 同步、Git 全局身份。
	SSHKeys(id string) (SSHReport, error)
	SetSSHSync(id string, keys []string, config bool) (SSHReport, error)
	SetGitIdentity(id, userName, userEmail string) (SSHReport, error)
	// Claude 全量设置：读 / 单项写删 / 原文保存 / 恢复默认。
	ClaudeSettingsView(id string) (ClaudeView, error)
	ClaudeAction(id string, act ClaudeAction) (ClaudeView, error)
	// 实时出口 IP：全局主沙箱、指定沙箱、指定出口。
	ExitIP(ctx context.Context, sandboxID, egressID string) (ExitIPInfo, error)
	LiveExit(ctx context.Context, sandboxID string) (LiveExitReport, error)
}

var _ FeatureBackend = (*Service)(nil)

// Errors a Backend may wrap to choose the status its failure is reported
// with. A missing row is the store's ErrNotFound. Any other error of an
// operation is reported as 400 with its text.
var (
	// ErrInvalid marks input the service rejects, such as an empty name.
	ErrInvalid = errors.New("sbx: invalid input")
	// ErrInvalidLink marks a share link that cannot be parsed.
	ErrInvalidLink = errors.New("sbx: invalid share link")
)

const maxBody = 64 << 10

// SandboxView is a sandbox as the API shows it: no passwords, no JSON blobs.
type SandboxView struct {
	DesktopMode string   `json:"desktop_mode,omitempty"`
	WebOnly     bool     `json:"web_only,omitempty"`
	Features    []string `json:"features,omitempty"`
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Status      Status   `json:"status"`
	Egress      string   `json:"egress"`
	EgressID    string   `json:"egress_id"`
	Timezone    string   `json:"timezone"`
	Locale      string   `json:"locale"`
	LastError   string   `json:"last_error"`
	CreatedAt   string   `json:"created_at"`
	UpdatedAt   string   `json:"updated_at"`
}

func sandboxView(sb *Sandbox) SandboxView {
	return SandboxView{
		WebOnly: sb.webOnly(),
		ID:      sb.ID, Name: sb.Name, Status: sb.Status, Egress: sb.EgressLabel, EgressID: sb.CustomEgressID,
		Timezone: sb.Timezone, Locale: sb.Locale, LastError: redactCredentials(sb.LastError),
		CreatedAt: sb.CreatedAt, UpdatedAt: sb.UpdatedAt,
	}
}

// EgressView is an egress as the API shows it: the share link stays on the
// host, it carries the node's credentials.
type EgressView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

func egressView(e *Egress) EgressView {
	return EgressView{ID: e.ID, Name: e.Name, CreatedAt: e.CreatedAt}
}

// SSHView is how to enter a sandbox over SSH.
type SSHView struct {
	Command string `json:"command"`
	Alias   string `json:"alias"`
	User    string `json:"user"`
	Port    int    `json:"port"`
	Config  string `json:"config"`
}

// Server serves the workbench and the API of a Backend.
type Server struct {
	clientWindows clientWindowRegistry
	desktop       *desktopGate
	// Drain in-flight mutations before stopping only this workbench's resources.
	workbenchExiting atomic.Bool
	workbenchWrites  sync.RWMutex
	dialogHost       atomic.Pointer[DialogHandler]
	mountPicker      atomic.Pointer[MountPicker]
	dialogBusy       atomic.Bool
	backend          Backend
	port             int
	pid              int
	token            string
	readyToken       string
	commitToken      string
	// readyChecker is atomically replaced so concurrent ready polls never
	// race with SetReadyChecker. readyGen is the monotonic replacement
	// generation: a checker invocation that started before a replacement
	// must not write its result back into the fresh cache.
	readyChecker  atomic.Pointer[readyCheckerEntry]
	readyGen      atomic.Uint64
	readyCache    UpdateReadyStatus
	readyCacheAt  time.Time
	readyCacheGen uint64
	readyCacheMu  sync.Mutex
	handler       http.Handler
	http          *http.Server
	// Focus, when set, brings the window showing the page to the front; it
	// is what a second launch of the program asks for through POST /api/focus.
	Focus func()
}

// NewServer returns a server over a backend. It serves once Serve or
// ListenAndServe gives it a loopback listener. Every server starts with a
// random per-launch API token; /api/* refuses requests that do not carry it.
func NewServer(backend Backend) *Server {
	return &Server{backend: backend, pid: os.Getpid(), token: newAPIToken()}
}

func newAPIToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("cannot generate a private workbench credential")
	}
	return hex.EncodeToString(b[:])
}

// Token returns the token required in X-Lee-Token on /api/* requests.
func (s *Server) Token() string { return s.token }

// SetToken replaces the API token (tests use a fixed value).
func (s *Server) SetToken(token string) { s.token = token }

// SetUpdateReadyToken configures the one-time token accepted by the local
// update readiness endpoint. The token is passed to the candidate process on
// its command line and is never written to a world-readable location.
func (s *Server) SetUpdateReadyToken(token string) { s.readyToken = token }

// SetReadyIdentity binds the update operation and actual listener port to
// ready responses. The nonce is generated by the shared ready payload.
func (s *Server) SetReadyIdentity(port int, operationID string) {
	gen := s.bumpReadyGeneration()
	s.readyCacheMu.Lock()
	s.port = port
	s.readyCache = UpdateReadyStatus{}
	s.readyCacheAt = time.Time{}
	s.readyCacheGen = gen
	s.readyCacheMu.Unlock()
	if s.backend != nil {
		if svc, ok := s.backend.(*Service); ok {
			svc.SetReadyIdentity(operationID, s.readyToken)
		}
	}
}

// SetReadyChecker supplies DB/asset readiness checks. Production wires it to
// NewUpdateReadyPayload with the actual listener port and operation ID.
// Replacing the checker invalidates the cached ready response and bumps the
// generation so an in-flight invocation of the previous checker cannot write
// its (possibly OK) result back after the replacement.
func (s *Server) SetReadyChecker(checker func() UpdateReadyStatus) {
	gen := s.bumpReadyGeneration()
	s.readyChecker.Store(&readyCheckerEntry{fn: checker, gen: gen})
	s.readyCacheMu.Lock()
	s.readyCache = UpdateReadyStatus{}
	s.readyCacheAt = time.Time{}
	s.readyCacheGen = gen
	s.readyCacheMu.Unlock()
}

// bumpReadyGeneration advances the monotonic ready generation. Every
// checker/identity replacement gets a fresh generation; cache writes from an
// older generation are dropped.
func (s *Server) bumpReadyGeneration() uint64 {
	return s.readyGen.Add(1)
}

// Port returns the bound listener port.
func (s *Server) Port() int {
	s.readyCacheMu.Lock()
	defer s.readyCacheMu.Unlock()
	return s.port
}

func (s *Server) requestToken(r *http.Request) string {
	got := strings.TrimSpace(r.Header.Get(apiTokenHeader))
	if got == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(auth, "Bearer ") {
			got = strings.TrimPrefix(auth, "Bearer ")
		}
	}
	return got
}

func (s *Server) updateReadyAuthorized(r *http.Request) bool {
	got := s.requestToken(r)
	if got == "" {
		return false
	}
	if s.readyToken != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.readyToken)) == 1 {
		return true
	}
	return s.token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

// PageURL never conveys authority to a browser, logs, or the lock record.
func (s *Server) PageURL() string {
	if base := s.URL(); base != "" {
		return base + "/"
	}
	return ""
}

// Shutdown stops accepting connections: requests still being served may end
// within ctx, then their connections are closed. It must be called before
// the backend is closed, so that no request meets a closed backend.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.http == nil {
		return nil
	}
	return s.http.Shutdown(ctx)
}

// Serve accepts connections on ln, which must be bound to 127.0.0.1, until
// the listener is closed. The port of ln is the only one requests may name
// in their Host header.
func (s *Server) Serve(ln net.Listener) error {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.IP.String() != "127.0.0.1" || (s.port != 0 && s.port != addr.Port) {
		return errors.New("工作台只接受本机回环监听")
	}
	if s.port == 0 {
		s.port = addr.Port
	}
	// A real service must never fall back to a token-only control listener.
	if _, real := s.backend.(*Service); real && s.desktop == nil {
		s.desktop = &desktopGate{focus: newAPIToken()}
	}
	s.handler = s.buildHandler()
	srv := &http.Server{Handler: s.handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
	if s.desktop != nil {
		srv.ConnContext = desktopConnection
	}
	s.http = srv
	return srv.Serve(ln)
}

// ListenAndServe listens on 127.0.0.1:port (0 picks a free port), calls ready
// with the page's URL, and serves until the listener is closed.
func (s *Server) ListenAndServe(port int, ready func(url string)) error {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	if addr, ok := ln.Addr().(*net.TCPAddr); ok {
		s.port = addr.Port
	}
	if ready != nil {
		ready(s.URL())
	}
	return s.Serve(ln)
}

// URL is the address the page is served at; empty before Serve.
func (s *Server) URL() string {
	if s.port == 0 {
		return ""
	}
	return "http://127.0.0.1:" + strconv.Itoa(s.port)
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/desktop/dialog", s.desktopDialog)
	mux.HandleFunc("GET /api/cli-service", s.cliServiceAPI)
	mux.HandleFunc("GET /api/sandboxes/{id}/mcp-mode", s.mcpModeAPI)
	mux.HandleFunc("POST /api/sandboxes/{id}/mcp-mode", s.mcpModeAPI)
	if limaARMGuest {
		mux.HandleFunc("POST /api/sandboxes/{id}/desktop-mode", s.desktopModeAPI)
	}
	mux.HandleFunc("POST /api/cli-service/install", s.cliServiceAPI)
	mux.HandleFunc("POST /api/cli-service/remove", s.cliServiceAPI)
	mux.HandleFunc("GET /api/update/ready", s.updateReady)
	mux.HandleFunc("POST /api/update/commit", s.updateCommit)
	mux.HandleFunc("GET /api/recovery", func(w http.ResponseWriter, r *http.Request) {
		if svc, ok := s.backend.(*Service); ok && svc.StateDBRecoveryRequired() {
			rec := svc.StateDBRecoveryInfo()
			writeJSON(w, http.StatusOK, map[string]any{"recovery_required": true, "reason": rec.Reason, "generation_id": rec.GenerationID})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"recovery_required": false})
	})
	mux.HandleFunc("GET /api/desktop/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if svc, ok := s.backend.(*Service); usesLima && ok {
			ctx := r.Context()
			if limaARMGuest && r.URL.RawQuery != "" {
				id, err := desktopStatusID(r.URL.RawQuery)
				if err == nil && id != "" {
					ctx, err = s.desktopScope(ctx, id)
				}
				if err != nil {
					adminErr(w, err)
					return
				}
			}
			st := svc.desktopStatusContext(ctx)
			if limaARMGuest && r.Context().Err() != nil {
				return
			}
			if limaARMGuest && !s.desktopScopeCurrent(ctx) {
				adminErr(w, ErrLineRevisionConflict)
				return
			}
			status := st.publicDesktopStatus()
			addDesktopScope(ctx, status)
			if limaARMGuest && macAuditMessage(st.Issue, false) != "" && s.dialogEnglish() {
				status["error"] = macAuditMessage(st.Issue, true)
			}
			writeJSON(w, http.StatusOK, status)
			return
		}
		writeJSON(w, http.StatusOK, ClaudeDesktopStatus().publicDesktopStatus())
	})
	mux.HandleFunc("GET /api/sandboxes", s.listSandboxes)
	mux.HandleFunc("GET /api/storage/locations", s.storageLocationsAPI)
	mux.HandleFunc("POST /api/storage/locations", s.storageLocationsAPI)
	mux.HandleFunc("POST /api/storage/locations/check", s.storageLocationsAPI)
	mux.HandleFunc("POST /api/sandboxes", s.createSandbox)
	mux.HandleFunc("GET /api/sandboxes/{id}/windows", s.readClientWindows)
	mux.HandleFunc("GET /api/sandboxes/{id}/browser-activity", s.readBrowserActivity)
	mux.HandleFunc("GET /api/sandboxes/{id}/ssh", s.sshAccess)
	mux.HandleFunc("POST /api/sandboxes/{id}/ssh/login", s.loginAPI)
	mux.HandleFunc("GET /api/sandboxes/{id}/settings", s.getSandboxSettings)
	for _, path := range []string{"claude-network-check", "claude-firewall", "claude-firewall-allow"} {
		mux.HandleFunc("POST /api/sandboxes/{id}/"+path, s.handleCLICheck)
	}
	mux.HandleFunc("GET /api/sandboxes/{id}/claude", s.getClaudeSettings)
	mux.HandleFunc("POST /api/sandboxes/{id}/claude", s.postClaudeAction)
	mux.HandleFunc("GET /api/sandboxes/{id}/exit-ip", s.getSandboxExitIP)
	mux.HandleFunc("GET /api/live-exit", s.getLiveExit)
	mux.HandleFunc("GET /api/exit-monitor", s.getExitMonitor)
	mux.HandleFunc("POST /api/exit-monitor/check", s.checkExitMonitor)
	mux.HandleFunc("POST /api/exit-monitor/config", s.setExitMonitorConfig)
	mux.HandleFunc("GET /api/egresses/{id}/exit-ip", s.getEgressExitIP)
	mux.HandleFunc("GET /api/sandboxes/{id}/stats", s.getSandboxStats)
	mux.HandleFunc("GET /api/sandboxes/{id}/traffic", s.getSandboxTraffic)
	mux.HandleFunc("GET /api/sandboxes/{id}/usage", s.getSandboxUsage)
	mux.HandleFunc("GET /api/sandboxes/{id}/session-view", s.sessionViewHTTP)
	mux.HandleFunc("POST /api/sandboxes/{id}/session-view", s.sessionViewHTTP)
	mux.HandleFunc("GET /api/sandboxes/{id}/sessions", s.getSandboxSessions)
	mux.HandleFunc("POST /api/sandboxes/{id}/sessions", s.sessionAction)
	mux.HandleFunc("GET /api/sandboxes/{id}/lines", s.getSandboxLines)
	mux.HandleFunc("POST /api/sandboxes/{id}/lines", s.lineAction)
	mux.HandleFunc("GET /api/sandboxes/{id}/engine", s.getSandboxEngines)
	mux.HandleFunc("POST /api/sandboxes/{id}/engine", s.selectSandboxEngine)
	mux.HandleFunc("GET /api/sandboxes/{id}/nodes", s.getSandboxNodes)
	mux.HandleFunc("POST /api/sandboxes/{id}/nodes", s.nodeAction)
	mux.HandleFunc("GET /api/sandboxes/{id}/kernel", s.getSandboxKernel)
	mux.HandleFunc("POST /api/sandboxes/{id}/kernel", s.setSandboxKernel)
	mux.HandleFunc("GET /api/sandboxes/{id}/mounts", s.getSandboxMounts)
	mux.HandleFunc("POST /api/sandboxes/{id}/mounts", s.mountAction)
	mux.HandleFunc("GET /api/sandboxes/{id}/verify", s.getSandboxVerify)
	mux.HandleFunc("GET /api/sandboxes/{id}/keys", s.getSandboxKeys)
	mux.HandleFunc("POST /api/sandboxes/{id}/keys", s.keyAction)
	mux.HandleFunc("GET /api/sandboxes/{id}/ports", s.getSandboxPorts)
	mux.HandleFunc("POST /api/sandboxes/{id}/ports", s.portAction)
	mux.HandleFunc("POST /api/sandboxes/{id}/settings", s.updateSandboxSettings)
	mux.HandleFunc("POST /api/sandboxes/{id}/features", s.addSandboxFeatures)
	mux.HandleFunc("POST /api/sandboxes/{id}/{action}", s.sandboxAction)
	mux.HandleFunc("GET /api/egresses", s.listEgresses)
	mux.HandleFunc("GET /api/egresses/{id}/traffic", s.getEgressTraffic)
	mux.HandleFunc("POST /api/egresses", s.addEgress)
	mux.HandleFunc("GET /api/session-packs", s.listSessionPacks)
	mux.HandleFunc("GET /api/setup", s.getSetup)
	mux.HandleFunc("POST /api/setup", s.applySetup)
	mux.HandleFunc("GET /api/setup/environment", s.getSetupEnvironment)
	mux.HandleFunc("POST /api/setup/wsl/install", s.installWSL)
	mux.HandleFunc("POST /api/setup/wsl/verify", s.verifyWSL)
	mux.HandleFunc("POST /api/setup/rootfs/download", s.downloadRootfs)
	mux.HandleFunc("POST /api/setup/browser/download", s.downloadBrowserEngine)
	mux.HandleFunc("POST /api/setup/desktop/download", s.downloadDesktop)
	s.registerAdminRoutes(mux)
	mux.HandleFunc("POST /api/focus", s.focus)
	web, _ := fs.Sub(webFS, "web")
	files := http.FileServerFS(web)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "接口不存在")
			return
		}
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			lang := "zh-CN"
			if p, ok := s.backend.(interface{ Prefs() Prefs }); ok && p.Prefs().Language == "en-US" {
				lang = "en-US"
			}
			b, err := workspaceAsset("index.html", lang)
			if err != nil {
				http.Error(w, "index missing", http.StatusInternalServerError)
				return
			}
			b = bytes.ReplaceAll(b, []byte("{{VERSION}}"), []byte(BuildVersion))
			if limaARMGuest {
				b = bytes.Replace(b, []byte("<html "), []byte(`<html data-host-os="darwin" data-host-arch="arm64" `), 1)
			} else if runtime.GOOS == "darwin" {
				b = bytes.Replace(b, []byte("<html "), []byte(`<html data-host-os="darwin" `), 1)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(b)
			return
		}
		switch r.URL.Path {
		case "/app.js", "/detail.js", "/admin.js":
			if r.URL.Query().Get("lang") == "en-US" {
				b, err := workspaceAsset(strings.TrimPrefix(r.URL.Path, "/"), "en-US")
				if err != nil {
					http.Error(w, "translation missing", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
				_, _ = w.Write(b)
				return
			}
		}
		files.ServeHTTP(w, r)
	})
	return s.guard(mux)
}

// guard wraps every response: security headers, the Host check and the
// content type of POST bodies.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; frame-src 'none'; worker-src 'none'; form-action 'none'; object-src 'none'; base-uri 'none'")
		if !s.loopbackHost(r.Host) {
			writeError(w, http.StatusForbidden, "只接受发往本机回环地址的请求")
			return
		}
		if s.desktop != nil && !s.desktopRequest(w, r) {
			return
		}
		// Do not expose profiling, inspector discovery or debugging routes,
		// even to a credentialed window or a future registered handler.
		for _, prefix := range []string{"/debug", "/api/debug", "/devtools", "/json", "/api/pprof"} {
			if r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/") {
				writeError(w, http.StatusNotFound, "接口不存在")
				return
			}
		}
		if r.URL.Path == "/api/diagnostics" || strings.HasPrefix(r.URL.Path, "/api/diagnostics/") {
			// Only the bound native peer passed desktopRequest. Require
			// the workbench header, never a URL credential or focus token.
			if s.desktop == nil || s.desktop.peer.Load() == nil || s.token == "" ||
				r.URL.RawQuery != "" || r.URL.EscapedPath() != r.URL.Path ||
				len(r.Header.Values(apiTokenHeader)) != 1 || r.Header.Get("Authorization") != "" ||
				(r.Method == http.MethodPost && r.Header.Get("Origin") != s.URL()) {
				writeError(w, http.StatusForbidden, ErrDesktopRequired.Error())
				return
			}
		}
		if r.Method == http.MethodPost && !strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "接口不存在")
			return
		}
		if r.Method == http.MethodPost {
			ct := strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0])
			if ct != "application/json" {
				writeError(w, http.StatusUnsupportedMediaType, "请求必须以 application/json 发送")
				return
			}
		}
		if r.URL.Path == "/api/update/commit" {
			if !s.commitAuthorized(r) {
				writeError(w, http.StatusUnauthorized, "提交令牌无效")
				return
			}
		} else if r.URL.Path == "/api/update/ready" {
			if !s.updateReadyAuthorized(r) {
				writeError(w, http.StatusUnauthorized, "未授权的更新 ready 请求")
				return
			}
		} else if strings.HasPrefix(r.URL.Path, "/api/") && s.token != "" {
			// A browser Origin, when present, must be this exact page origin.
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && origin != s.URL() {
				writeError(w, http.StatusForbidden, "拒绝来自其他来源的请求")
				return
			}
			got := s.requestToken(r)
			expected := s.token
			if s.desktop != nil && r.URL.Path == "/api/focus" {
				expected = s.desktop.focus
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
				writeError(w, http.StatusUnauthorized, "未授权的本机请求：缺少或无效的访问令牌，请从软件窗口打开")
				return
			}
		}
		if s.stateDBRecoveryRequired() && (recoveryGuardBlocksPath(r.URL.Path) || (r.Method != http.MethodGet && r.URL.Path != "/api/focus")) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":             "状态数据库需要恢复，当前请求不会读写业务数据；请保留现场并按恢复向导处理",
				"recovery_required": true,
				"code":              "state_db_recovery_required",
			})
			return
		}
		if r.Method == http.MethodPost && r.URL.Path != "/api/focus" {
			s.workbenchWrites.RLock()
			defer s.workbenchWrites.RUnlock()
			if s.workbenchExiting.Load() {
				writeError(w, http.StatusConflict, "工作台正在退出，请稍候")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// stateDBRecoveryRequired reports whether the backend entered the fail-closed
// state-DB recovery mode where Store is intentionally nil. Handlers that need
// the business store must not run in that mode: reading through a nil Store
// panics inside net/http and floods the log instead of telling the UI to repair
// the database.
func (s *Server) stateDBRecoveryRequired() bool {
	type recoveryReporter interface{ StateDBRecoveryRequired() bool }
	if rep, ok := s.backend.(recoveryReporter); ok {
		return rep.StateDBRecoveryRequired()
	}
	return false
}

// recoveryGuardBlocksPath allows the recovery/update/diagnostic/environment
// routes needed to inspect and repair the installation; every other /api route
// is answered with a controlled 503 instead of dereferencing a nil Store.
func recoveryGuardBlocksPath(path string) bool {
	if !strings.HasPrefix(path, "/api/") {
		return false
	}
	allowed := []string{"/api/update/ready", "/api/diagnostics", "/api/prefs", "/api/env-assets", "/api/focus", "/api/recovery"}
	for _, prefix := range allowed {
		if path == prefix || (strings.HasSuffix(prefix, "/") && strings.HasPrefix(path, prefix)) {
			return false
		}
	}
	return true
}

// updateReady reports the authenticated candidate health state. The response
// is cached for two seconds so a short ready-poll loop does not re-hash every
// runtime asset on each request.
func (s *Server) updateReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	gen := s.readyGen.Load()
	s.readyCacheMu.Lock()
	if time.Since(s.readyCacheAt) < 2*time.Second && s.readyCache.Version != "" && s.readyCache.OperationID != "" &&
		s.readyCacheGen == gen {
		st := s.readyCache
		s.readyCacheMu.Unlock()
		st.Token = ""
		writeJSON(w, http.StatusOK, st)
		return
	}
	s.readyCacheMu.Unlock()

	var st UpdateReadyStatus
	if entry := s.readyChecker.Load(); entry != nil && entry.fn != nil {
		st = entry.fn()
	} else {
		st = UpdateReadyStatus{
			OK: false, PID: s.pid, Port: s.port, Version: BuildVersion,
			Error: "ready checker is not configured",
		}
	}
	// The checker is the production source of PID/port/URL/nonce/operation.
	// These fallbacks only protect test doubles that intentionally omit
	// identity fields; they never replace an explicitly wrong port.
	if st.PID == 0 {
		st.PID = s.pid
	}
	if st.Port == 0 {
		st.Port = s.port
	}
	if st.URL == "" && st.Port > 0 {
		st.URL = ReadyURL(st.Port)
	}
	st.Token = "" // token is used only by the file/request authorization path.
	s.readyCacheMu.Lock()
	// A checker replacement (or identity change) may have happened while the
	// checker was running. Only cache this result if it still belongs to the
	// current generation; otherwise the next request must run the new checker.
	if s.readyGen.Load() == gen {
		s.readyCache = st
		s.readyCacheAt = time.Now()
		s.readyCacheGen = gen
	}
	s.readyCacheMu.Unlock()
	if !st.OK {
		writeJSON(w, http.StatusServiceUnavailable, st)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// updateCommit is the explicit, authenticated commit boundary. The ready
// self-check never commits; only this endpoint (or the in-process controlled
// commit used by tests/legacy entry points) records the durable decision and
// materializes the pointer. The updater script must not clean the old app
// until this returns a committed receipt.
func (s *Server) updateCommit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.commitAuthorized(r) {
		writeError(w, http.StatusUnauthorized, "提交令牌无效")
		return
	}
	var req struct {
		OperationID string `json:"operation_id"`
		Nonce       string `json:"nonce"`
		Epoch       int64  `json:"lease_epoch"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求体无效: "+err.Error())
		return
	}
	svc, ok := s.backend.(*Service)
	if !ok || svc == nil {
		writeError(w, http.StatusServiceUnavailable, "提交服务不可用")
		return
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		writeError(w, http.StatusBadRequest, "提交参数格式无效")
		return
	}
	b := svc.candidateBinding
	op, nonce, _ := svc.readySnapshot(0, "", "")
	if b == nil || op == "" || op != b.OperationID || op != req.OperationID {
		writeError(w, http.StatusConflict, "候选操作不匹配")
		return
	}
	legacy := svc.candidateLegacyHTTP && s.commitToken == s.readyToken && req.Nonce == "" && req.Epoch == 0
	if !legacy && (req.Nonce != nonce || req.Epoch != b.LeaseEpoch) {
		writeError(w, http.StatusConflict, "候选会话已变化")
		return
	}
	ctl, err := svc.UpdateControl()
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "更新控制库不可用")
		return
	}
	job, err := ctl.GetJob(op)
	if err != nil || job == nil || job.LeaseEpoch != b.LeaseEpoch || job.OwnerIdentity != b.OwnerIdentity || checkCandidateLease(job) != nil {
		writeError(w, http.StatusConflict, "候选租约失效")
		return
	}
	if job.Phase != jobPhaseCommitted {
		checker := s.readyChecker.Load()
		if checker == nil || checker.fn == nil {
			writeError(w, http.StatusConflict, "候选尚未就绪")
			return
		}
		st := checker.fn()
		if !st.OK || st.OperationID != op || st.Nonce != nonce {
			writeError(w, http.StatusConflict, "候选就绪检查失败")
			return
		}
	}
	receipt, err := svc.CommitCandidateControlled(*b)
	if err != nil {
		status := http.StatusInternalServerError
		var ce *CommitPhaseError
		if errors.As(err, &ce) {
			switch ce.Code {
			case "invalid_request", "generation_not_found", "generation_binding", "version_mismatch", "commit_mismatch":
				status = http.StatusBadRequest
			case "unauthorized_candidate", "owner_mismatch", "epoch_mismatch", "revision_mismatch",
				"release_identity_mismatch", "release_seq_mismatch", "ownership_changed", "illegal_phase",
				"active_revision_conflict", "job_cas", "seq_cas":
				status = http.StatusConflict
			case "pointer_write_failed", "pointer_readback_failed", "pointer_readback_corrupt",
				"pointer_readback_mismatch", "pointer_db_hash", "pointer_db_hash_mismatch":
				status = http.StatusConflict
			}
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": redactCredentials(err.Error()), "phase": commitErrorPhase(err)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "receipt": receipt})
}

func commitErrorPhase(err error) string {
	var ce *CommitPhaseError
	if errors.As(err, &ce) {
		return ce.Phase
	}
	return ""
}

// loopbackHost reports whether host names this server's own loopback address
// and port, in the form the browser sends it.
func (s *Server) loopbackHost(host string) bool {
	name, port, err := net.SplitHostPort(host)
	if err != nil || port != strconv.Itoa(s.port) {
		return false
	}
	return name == "127.0.0.1" || strings.EqualFold(name, "localhost")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": redactCredentials(msg)})
}

// queryBool reads a boolean query param, accepting 1/true/yes/on.
func queryBool(r *http.Request, key string) bool {
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get(key))) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// classify maps a backend failure to a status and a Chinese message. The
// detail is kept for the user; a stack trace never leaves the process.
func classify(err error) (int, string) {
	msg := redactCredentials(err.Error())
	switch {
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound, "沙箱或出口不存在：" + msg
	case errors.Is(err, ErrInvalidLink):
		return http.StatusBadRequest, "分享链接无效（" + msg + "），请粘贴 vless:// 分享链接"
	case errors.Is(err, ErrInvalid):
		return http.StatusBadRequest, "请求无效：" + msg
	case errors.Is(err, ErrUpdateAlreadyRunning):
		return http.StatusConflict, "更新任务已在运行：" + msg
	case errors.Is(err, ErrStateDBRecoveryRequired):
		return http.StatusServiceUnavailable, msg
	}
	return http.StatusBadRequest, "操作失败：" + msg
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "请求内容无效：需要一个小型的 JSON 对象")
		return false
	}
	return true
}

// find returns the sandbox an id denotes, or ErrNotFound.
func (s *Server) find(id string) (*Sandbox, error) {
	items, err := s.backend.List()
	if err != nil {
		return nil, err
	}
	for _, sb := range items {
		if sb.ID == id {
			return sb, nil
		}
	}
	return nil, ErrNotFound
}

func (s *Server) listSandboxes(w http.ResponseWriter, r *http.Request) {
	if admin, ok := s.backend.(AdminBackend); ok {
		if list, lerr := admin.ListWithMeta(); lerr == nil {
			writeJSON(w, http.StatusOK, map[string]any{"sandboxes": list})
			return
		}
	}
	items, err := s.backend.List()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取沙箱列表失败："+err.Error())
		return
	}
	out := make([]SandboxView, 0, len(items))
	for _, sb := range items {
		view := sandboxView(sb)
		if svc, ok := s.backend.(*Service); ok {
			svc.applyDesktopMode(sb, &view)
			view.Features, err = svc.sandboxFeatures(sb.ID)
			if err != nil {
				adminErr(w, err)
				return
			}
		}
		out = append(out, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sandboxes": out})
}

type createRequest struct {
	Features   []string `json:"features"`
	WSLRoot    string   `json:"wsl_root"`
	Name       string   `json:"name"`
	EgressID   string   `json:"egress_id"`
	NodeLink   string   `json:"node_link"`
	EgressName string   `json:"egress_name"`
	Timezone   string   `json:"timezone"`
	Locale     string   `json:"locale"`
}

func (s *Server) createSandbox(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Features != nil {
		fs, err := normalizeFeatures(req.Features)
		if err != nil {
			adminErr(w, err)
			return
		}
		if err = checkNewDesktopSelection(fs, nil, macDesktopIsolationAvailable); err != nil {
			adminErr(w, err)
			return
		}
		req.Features = fs
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "名称不能为空")
		return
	}
	if len([]rune(name)) > 64 {
		writeError(w, http.StatusBadRequest, "名称过长：最多 64 个字符")
		return
	}
	req.EgressID, req.NodeLink = strings.TrimSpace(req.EgressID), strings.TrimSpace(req.NodeLink)
	if svc, ok := s.backend.(*Service); ok && svc.Store != nil {
		location, err := svc.selectedWSLRoot(WithWSLRoot(r.Context(), req.WSLRoot))
		if err != nil {
			adminErr(w, err)
			return
		}
		req.WSLRoot = location
	}
	switch {
	case req.EgressID != "" && req.NodeLink != "":
		writeError(w, http.StatusBadRequest, "出口只能选择一种：已有的出口或分享链接")
		return
	case req.EgressID != "":
		if err := s.egressExists(req.EgressID); err != nil {
			status, msg := http.StatusInternalServerError, "读取出口列表失败："+err.Error()
			if errors.Is(err, ErrNotFound) {
				status, msg = http.StatusNotFound, "出口不存在："+req.EgressID
			}
			writeError(w, status, msg)
			return
		}
	case req.NodeLink != "":
		egress, err := s.backend.AddEgress(strings.TrimSpace(req.EgressName), req.NodeLink)
		if err != nil {
			if !errors.Is(err, ErrInvalidLink) && !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrNotFound) {
				err = fmt.Errorf("%w: %s", ErrInvalidLink, err)
			}
			status, msg := classify(err)
			writeError(w, status, msg)
			return
		}
		req.EgressID = egress.ID
	default:
		writeError(w, http.StatusBadRequest, "请选择一个出口，或粘贴 vless:// 分享链接")
		return
	}
	req.Timezone, req.Locale = strings.TrimSpace(req.Timezone), strings.TrimSpace(req.Locale)
	if req.Timezone != "" {
		if _, err := time.LoadLocation(req.Timezone); err != nil {
			writeError(w, http.StatusBadRequest, "时区不存在："+req.Timezone)
			return
		}
	}
	if req.Locale != "" {
		normalized, ok := normalizeLocale(req.Locale)
		if !ok {
			writeError(w, http.StatusBadRequest, "语言格式应为 en-US 或 en_US.UTF-8，收到："+req.Locale)
			return
		}
		req.Locale = normalized
	}
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		ctx = withCreationFeatures(ctx, req.Features)
		sb, err := s.backend.Create(WithWSLRoot(ctx, req.WSLRoot), name, req.EgressID, log)
		if err != nil {
			return nil, err
		}
		if req.Timezone != "" || req.Locale != "" {
			patch := SettingsPatch{}
			if req.Timezone != "" {
				patch.Timezone = &req.Timezone
			}
			if req.Locale != "" {
				patch.Locale = &req.Locale
			}
			if _, uerr := s.backend.UpdateSettings(sb.ID, patch, log); uerr != nil {
				log("语言/时区保存失败：" + uerr.Error())
			} else {
				if req.Timezone != "" {
					sb.Timezone = req.Timezone
				}
				if req.Locale != "" {
					sb.Locale = req.Locale
				}
				log(fmt.Sprintf("语言/时区已设置：LANG=%s · TZ=%s", sb.Locale, sb.Timezone))
			}
		}
		view := sandboxView(sb)
		view.Features = req.Features
		if svc, ok := s.backend.(*Service); ok {
			svc.applyDesktopMode(sb, &view)
		}
		return map[string]any{"sandbox": view}, nil
	})
}

func (s *Server) egressExists(id string) error {
	items, err := s.backend.ListEgresses()
	if err != nil {
		return err
	}
	for _, e := range items {
		if e.ID == id {
			return nil
		}
	}
	return fmt.Errorf("%w: egress %q", ErrNotFound, id)
}

func (s *Server) sandboxAction(w http.ResponseWriter, r *http.Request) {
	id, action := r.PathValue("id"), r.PathValue("action")
	if _, err := s.find(id); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "沙箱不存在："+id)
		} else {
			writeError(w, http.StatusInternalServerError, "读取沙箱列表失败："+err.Error())
		}
		return
	}
	var run func(ctx context.Context, log func(string)) (map[string]any, error)
	switch action {
	case "start":
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			launchBrowser, err := s.browserOnStart(id)
			if err != nil {
				return nil, err
			}
			if err := s.backend.Start(ctx, id, log); err != nil {
				return nil, err
			}
			if !launchBrowser {
				return map[string]any{"browser_skipped": true}, nil
			}
			log("沙箱已启动，正在打开浏览器")
			ports, err := s.backend.OpenBrowser(ctx, id, log)
			if err != nil {
				// 沙箱本身已经起来了，浏览器打不开是这一环自己的问题：
				// 记一行日志照常返回，别把整次启动判成失败，也别让界面显示成「启动失败」。
				log("浏览器没能打开：" + err.Error() + "（沙箱照常可用，可以稍后单独再打开）")
				result := map[string]any{"browser_error": redactCredentials(err.Error())}
				browserRecoveryData(result, err)
				return result, nil
			}
			return map[string]any{"browser_opened": true, "socks_port": ports.BrowserSocks}, nil
		}
	case "stop":
		if !s.confirmSandboxes(w, r, []string{id}, "stop", DeleteOptions{}) {
			return
		}
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			return nil, s.backend.Stop(s.stopContext(ctx), id, log)
		}
	case "delete":
		if !s.confirmSandboxes(w, r, []string{id}, "delete", DeleteOptions{}) {
			return
		}
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			return nil, s.backend.Delete(ctx, id, log)
		}
	case "window-show", "window-close":
		s.clientWindowRequest(w, r, id, action)
		return
	case "browser-update":
		generation, ok := browserUpdateRequest(w, r)
		if !ok {
			writeError(w, http.StatusBadRequest, "请重新确认本沙箱的浏览器窗口")
			return
		}
		b, ok := s.backend.(interface {
			UpdateBrowserExtensions(context.Context, string, string, func(string)) (Ports, error)
		})
		if !ok {
			writeError(w, http.StatusNotImplemented, "当前版本不支持更新浏览器窗口")
			return
		}
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			ports, err := b.UpdateBrowserExtensions(ctx, id, generation, log)
			if err != nil {
				return nil, err
			}
			return map[string]any{"browser_opened": true, "socks_port": ports.BrowserSocks}, nil
		}
	case "browser-google":
		b, ok := s.backend.(*Service)
		if !ok || b.launchDisabled || s.desktop == nil || s.token == "" || r.Header.Get("Origin") != s.URL() || r.URL.RawQuery != "" {
			writeError(w, http.StatusForbidden, "请从当前工作台打开 Google 账号")
			return
		}
		body, e := io.ReadAll(io.LimitReader(r.Body, 33))
		if e != nil || len(body) > 32 || strings.TrimSpace(string(body)) != "{}" {
			writeError(w, http.StatusBadRequest, "此操作不接受网址参数")
			return
		}
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			_, err := b.OpenBrowser(context.WithValue(ctx, googleAccountIntent{}, true), id, log)
			if err != nil {
				return nil, err
			}
			return map[string]any{"browser_opened": true}, nil
		}
	case "browser":
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			ports, err := s.backend.OpenBrowser(ctx, id, log)
			if err != nil {
				return nil, err
			}
			return map[string]any{"browser_opened": true, "socks_port": ports.BrowserSocks}, nil
		}
	case "claude-code", "claude":
		// 打开沙箱内 Claude Code 客户端（终端）。不能用 /claude：该路径已被
		// Claude settings.json 的 GET/POST 设置接口占用（更具体路由优先匹配）。
		var req struct {
			Cwd string `json:"cwd"`
		}
		if r.Body != nil {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<10))
			if strings.TrimSpace(string(body)) != "" {
				if derr := json.Unmarshal(body, &req); derr != nil {
					writeError(w, http.StatusBadRequest, "请求 JSON 无效："+derr.Error())
					return
				}
			}
		}
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			if at, ok := s.backend.(interface {
				OpenClaudeCodeTerminalAt(context.Context, string, string, func(string)) error
			}); ok {
				if err := at.OpenClaudeCodeTerminalAt(ctx, id, req.Cwd, log); err != nil {
					var network *cliTCPTimeout
					if errors.As(err, &network) {
						return map[string]any{"cli_preflight": "guest_proxy_unreachable"}, err
					}
					return nil, err
				}
				return nil, nil
			}
			return nil, s.backend.OpenClaude(ctx, id, log)
		}
	case "claude-desktop":
		// 可选的原生 Claude Desktop（支持复用已校验的独立客户端）。
		var req struct {
			RestartToken *string `json:"restart_token"`
		}
		if r.Body != nil && r.ContentLength != 0 {
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
			dec.DisallowUnknownFields()
			if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || req.RestartToken != nil && !validDesktopRestartToken(*req.RestartToken) {
				writeError(w, http.StatusBadRequest, "Claude 桌面版启动请求无效")
				return
			}
		}
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			if req.RestartToken != nil {
				restarter, ok := s.backend.(interface {
					RestartClaudeDesktop(context.Context, string, string, func(string)) error
				})
				if !ok {
					return nil, errors.New("此版本不支持确认重启 Claude 桌面版")
				}
				return nil, restarter.RestartClaudeDesktop(ctx, id, *req.RestartToken, log)
			}
			err := s.backend.LaunchClaudeDesktop(ctx, id, log)
			var prompt *desktopRestartRequiredError
			if errors.As(err, &prompt) && prompt.SandboxID == id && validDesktopRestartToken(prompt.Token) {
				return map[string]any{"desktop_restart": prompt}, nil
			}
			return nil, err
		}
	case "ssh-open":
		run = func(ctx context.Context, log func(string)) (map[string]any, error) {
			opener, ok := s.backend.(interface {
				OpenSSHTerminal(id string) (SSHAccessConfig, error)
			})
			if !ok {
				return nil, errors.New("sbx: 当前后端不支持打开 SSH 终端")
			}
			access, err := opener.OpenSSHTerminal(id)
			if err != nil {
				return nil, err
			}
			log("已在终端中打开 SSH：" + access.Alias)
			return map[string]any{"alias": access.Alias, "port": access.Port, "command": access.Command}, nil
		}
	default:
		writeError(w, http.StatusNotFound, "未知操作："+action)
		return
	}
	s.stream(w, r, run)
}

func (s *Server) sshAccess(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.find(id); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "沙箱不存在："+id)
		} else {
			writeError(w, http.StatusInternalServerError, "读取沙箱列表失败："+err.Error())
		}
		return
	}
	access, err := s.backend.SSHAccess(id)
	if err != nil {
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusOK, SSHView{Command: access.Command, Alias: access.Alias, User: access.User, Port: access.Port, Config: access.Config})
}

func (s *Server) listEgresses(w http.ResponseWriter, r *http.Request) {
	if admin, ok := s.backend.(AdminBackend); ok {
		views, verr := admin.ListEgressViews()
		if verr != nil {
			writeError(w, http.StatusInternalServerError, "读取出口列表失败："+verr.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"egresses": views})
		return
	}
	items, err := s.backend.ListEgresses()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "读取出口列表失败："+err.Error())
		return
	}
	out := make([]EgressView, 0, len(items))
	for _, e := range items {
		out = append(out, egressView(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"egresses": out})
}

type egressRequest struct {
	Name     string `json:"name"`
	NodeLink string `json:"node_link"`
}

func (s *Server) addEgress(w http.ResponseWriter, r *http.Request) {
	var req egressRequest
	if !decode(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.NodeLink) == "" {
		writeError(w, http.StatusBadRequest, "分享链接不能为空")
		return
	}
	if err := validateNodeLink(req.NodeLink); err != nil {
		writeError(w, http.StatusBadRequest, "分享链接无效（"+err.Error()+"）")
		return
	}
	e, err := s.backend.AddEgress(strings.TrimSpace(req.Name), strings.TrimSpace(req.NodeLink))
	if err != nil {
		if !errors.Is(err, ErrInvalidLink) && !errors.Is(err, ErrInvalid) {
			err = fmt.Errorf("%w: %s", ErrInvalidLink, err)
		}
		status, msg := classify(err)
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusCreated, egressView(e))
}

// getSetup reports which runtime files are missing and what Code Sandbox
// could lend.
func (s *Server) getSetup(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"setup": CheckSetup(s.backend.SetupPaths())})
}

// applySetup installs the files the request names and reports the status
// afterwards. Nothing is copied when one of the sources is wrong.
func (s *Server) applySetup(w http.ResponseWriter, r *http.Request) {
	var req SetupRequest
	if !decode(w, r, &req) {
		return
	}
	status, err := ApplySetup(s.backend.SetupPaths(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "设置失败："+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"setup": status})
}

// getSetupEnvironment reports the first-run environment: whether WSL2 is
// usable (and whether a restart is pending after installing it), plus the four
// runtime files and whether they can be downloaded from the official mirrors.
func (s *Server) getSetupEnvironment(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"environment": CheckEnv(s.backend.SetupPaths())})
}

func (s *Server) installWSL(w http.ResponseWriter, r *http.Request) {
	paths := s.backend.SetupPaths()
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		env, err := InstallWSL(ctx, paths, log)
		return map[string]any{"environment": env}, err
	})
}

// verifyWSL 是「已完成重启，重新检测」：清掉待重启标记并按当前系统状态重判。
func (s *Server) verifyWSL(w http.ResponseWriter, r *http.Request) {
	s.stream(w, r, func(ctx context.Context, log func(string)) (map[string]any, error) {
		env, err := VerifyWSLAfterRestart(s.backend.SetupPaths())
		if err == nil {
			if env.WSL.Version != "" {
				log("WSL2 运行环境正常（" + env.WSL.Version + "）")
			} else {
				log("WSL2 运行环境正常")
			}
		}
		return map[string]any{"environment": env}, err
	})
}

func (s *Server) downloadRootfs(w http.ResponseWriter, r *http.Request) {
	s.runSetupDownload(w, r, downloadRootfsVia)
}

func (s *Server) downloadBrowserEngine(w http.ResponseWriter, r *http.Request) {
	s.runSetupDownload(w, r, downloadBrowserVia)
}

// focus brings the window to the front when the program has one.
func (s *Server) focus(w http.ResponseWriter, r *http.Request) {
	if s.Focus != nil {
		s.Focus()
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// stream runs a long operation and answers with one JSON object per line:
// {"log":"..."} for every progress line as it is written, then {"ok":true,...}
// with the result, or {"ok":false,"error":"..."}. A failure raised before any
// line was written is answered as a plain JSON error with its own status, so
// that unknown ids and invalid input keep their 404 and 400.
func (s *Server) stream(w http.ResponseWriter, r *http.Request, run func(ctx context.Context, log func(string)) (map[string]any, error)) {
	started := false
	line := func(v any) {
		if !started {
			started = true
			w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
			w.WriteHeader(http.StatusOK)
		}
		_ = json.NewEncoder(w).Encode(v)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
	ctx := context.WithValue(r.Context(), setupProgressKey{}, func(progress setupProgress) {
		line(map[string]setupProgress{"progress": progress})
	})
	result, err := run(ctx, func(text string) { line(map[string]string{"log": redactCredentials(text)}) })
	if err != nil {
		status, msg := classify(err)
		payload := map[string]any{"ok": false, "error": msg}
		if errors.Is(err, ErrWorkbenchExitCancelled) {
			payload["cancelled"] = true
			if !started {
				writeJSON(w, http.StatusConflict, payload)
				return
			}
		}
		browserRecoveryData(payload, err)
		if !started {
			if _, present := payload["browser_recovery"]; present {
				writeJSON(w, status, payload)
			} else {
				writeError(w, status, msg)
			}
			return
		}
		for k, v := range result {
			payload[k] = v
		}
		line(payload)
		return
	}
	final := map[string]any{"ok": true}
	for k, v := range result {
		final[k] = v
	}
	line(final)
}
