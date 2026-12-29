package sbx

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ReadyEndpointPath is the only fixed loopback path accepted by the update
// script. The port is discovered from the actual listener and the ready file.
const ReadyEndpointPath = "/api/update/ready"

type readyIdentity struct {
	mu          sync.Mutex
	operationID string
	nonce       string
	token       string
	port        int
	updatedAt   time.Time
}

var readyIdentities sync.Map // *Service -> *readyIdentity

func readyIdentityFor(s *Service) *readyIdentity {
	if s == nil {
		return &readyIdentity{}
	}
	if v, ok := readyIdentities.Load(s); ok {
		return v.(*readyIdentity)
	}
	id := &readyIdentity{}
	actual, _ := readyIdentities.LoadOrStore(s, id)
	return actual.(*readyIdentity)
}

// SetReadyIdentity binds the one-time update operation and token to the
// process-wide ready response. The nonce is generated once and reused by
// both the atomic ready file and HTTP handler.
func (s *Service) SetReadyIdentity(operationID, token string) string {
	id := readyIdentityFor(s)
	id.mu.Lock()
	defer id.mu.Unlock()
	if strings.TrimSpace(operationID) != "" {
		id.operationID = strings.TrimSpace(operationID)
	}
	if strings.TrimSpace(token) != "" {
		id.token = strings.TrimSpace(token)
	}
	if id.nonce == "" {
		id.nonce = randomHex(16)
	}
	id.updatedAt = time.Now()
	return id.nonce
}

func (s *Service) readySnapshot(port int, token, operationID string) (operationIDOut, nonceOut, tokenOut string) {
	id := readyIdentityFor(s)
	id.mu.Lock()
	defer id.mu.Unlock()
	if strings.TrimSpace(operationID) != "" {
		id.operationID = strings.TrimSpace(operationID)
	}
	if strings.TrimSpace(token) != "" {
		id.token = strings.TrimSpace(token)
	}
	if id.nonce == "" {
		id.nonce = randomHex(16)
	}
	if port > 0 {
		id.port = port
	}
	id.updatedAt = time.Now()
	return id.operationID, id.nonce, id.token
}

// ReadyURL returns the canonical loopback ready endpoint for an actual bound
// listener port. It never accepts a URL from an untrusted ready file.
func ReadyURL(port int) string {
	if port <= 0 {
		return ""
	}
	return "http://127.0.0.1:" + strconv.Itoa(port) + ReadyEndpointPath
}

// NewUpdateReadyPayload is the single production source of ready-file and
// authenticated HTTP response identity. The PID is the current process and the
// port must be the real listener port (0 before Serve is not a valid ready
// payload). Binary version/commit come from -ldflags-injected variables; a
// sibling build-info.json is only cross-checked and never overrides them.
func NewUpdateReadyPayload(s *Service, listenerPort int, readyToken, operationID string) UpdateReadyStatus {
	opID, nonce, token := s.readySnapshot(listenerPort, readyToken, operationID)
	st := UpdateReadyStatus{
		PID:         os.Getpid(),
		Port:        listenerPort,
		URL:         ReadyURL(listenerPort),
		OperationID: opID,
		Nonce:       nonce,
		Token:       token,
		Version:     BuildVersion,
		GitCommit:   BuildCommit,
	}

	if s != nil {
		if err := s.EnsureDatabaseSchema(); err != nil {
			st.DBReady = false
			st.DBOK = false
			st.MigrationOK = false
			st.Error = err.Error()
		} else {
			dbOK, migrationOK, schemaVersion, dbErr := s.DatabaseReady()
			st.DBReady = dbOK
			st.DBOK = dbOK
			st.MigrationOK = migrationOK
			st.SchemaVersion = schemaVersion
			if dbErr != nil {
				st.Error = dbErr.Error()
			}
			if fingerprint, err := s.DatabaseFingerprint(); err == nil {
				st.DBSchemaDigest = fingerprint
			}
		}

		if exe, err := currentExecutablePath(); err == nil {
			appDir := filepath.Dir(exe)
			if bi, biErr := readBuildInfo(appDir); biErr == nil {
				st.BuildInfoVersion, _ = bi["version"].(string)
				st.BuildInfoCommit, _ = bi["git_commit"].(string)
				st.BuildInfoOK = true
				if st.BuildInfoVersion != "" && normalizeVersion(st.BuildInfoVersion) != normalizeVersion(BuildVersion) {
					st.BuildInfoOK = false
					st.Error = joinReadyError(st.Error, fmt.Sprintf("build-info version mismatch: binary %s disk %s", BuildVersion, st.BuildInfoVersion))
				}
				if st.BuildInfoCommit != "" && BuildCommit != "" && BuildCommit != "unknown" &&
					!strings.EqualFold(strings.TrimSpace(st.BuildInfoCommit), strings.TrimSpace(BuildCommit)) {
					st.BuildInfoOK = false
					st.Error = joinReadyError(st.Error, fmt.Sprintf("build-info commit mismatch: binary %s disk %s", BuildCommit, st.BuildInfoCommit))
				}
			} else {
				st.BuildInfoOK = false
				st.Error = joinReadyError(st.Error, "build-info.json unreadable: "+biErr.Error())
			}

			if assetErr := VerifyRuntimeAssets(appDir); assetErr != nil {
				st.AssetsOK = false
				st.AssetsError = assetErr.Error()
				st.Error = joinReadyError(st.Error, assetErr.Error())
			} else {
				st.AssetsOK = true
			}
		} else {
			st.AssetsOK = false
			st.AssetsError = err.Error()
			st.Error = joinReadyError(st.Error, err.Error())
		}
	} else {
		st.DBReady = false
		st.DBOK = false
		st.MigrationOK = false
		st.AssetsOK = false
		st.Error = "service is unavailable"
	}

	st.OK = st.PID > 0 && listenerPort > 0 && st.URL != "" && st.OperationID != "" && st.Nonce != "" &&
		st.Version != "" && st.GitCommit != "" && st.GitCommit != "unknown" &&
		st.DBReady && st.DBOK && st.MigrationOK && st.AssetsOK && st.BuildInfoOK && st.Error == ""

	// A01: ready is strictly read-only. It must NOT commit the generation,
	// write the active pointer, clear the maintenance barrier or mark the job
	// committed. We only observe the durable commit decision so the response
	// can tell the updater whether an explicit commit is still required.
	if st.OperationID != "" && s != nil {
		did, phase, committed, required := s.evaluateReadyCommit(st.OperationID, st.OK)
		st.CommitDecisionID = did
		st.CommitPhase = phase
		st.CommitCommitted = committed
		st.CommitRequired = required
	}
	return st
}

// evaluateReadyCommit is the read-only ready/commit separation decision. It
// never mutates the job, pointer or active deployment: it only reports whether
// the healthy candidate still needs the explicit authenticated commit.
func (s *Service) evaluateReadyCommit(operationID string, healthy bool) (decisionID, phase string, committed, required bool) {
	if !healthy || strings.TrimSpace(operationID) == "" {
		return "", "", false, false
	}
	ctl, err := s.UpdateControl()
	if err != nil || ctl == nil {
		// Control DB unavailable: fail closed for commit semantics. The
		// health payload remains truthful and the explicit commit surfaces
		// the control error.
		return "", "control_db_unavailable", false, true
	}
	if decision, derr := ctl.GetCommitDecision(operationID); derr == nil && decision != nil {
		if decision.Status == commitDecisionStatusCommitted {
			return decision.DecisionID, decision.Status, true, false
		}
		// Authenticated/pointer_pending decisions still need the explicit
		// idempotent retry; the durable transaction is already recorded.
		return decision.DecisionID, decision.Status, false, true
	}
	if job, jerr := ctl.GetJob(operationID); jerr == nil && job != nil {
		if candidateCommitTerminalPhases[strings.ToLower(strings.TrimSpace(job.Phase))] {
			return "", job.Phase, false, false
		}
	}
	// No decision yet (or a legacy/JSON-op path): a healthy isolated candidate
	// must still go through the controlled commit.
	return "", "", false, true
}

func joinReadyError(existing, next string) string {
	existing = strings.TrimSpace(existing)
	next = strings.TrimSpace(next)
	if existing == "" {
		return next
	}
	if next == "" {
		return existing
	}
	return existing + "; " + next
}

// WriteUpdateReadyFile atomically publishes the complete ready payload. A
// failure is returned to main so a candidate that cannot publish its identity
// exits visibly instead of leaving a stale/empty file for the updater.
func WriteUpdateReadyFile(path string, st UpdateReadyStatus) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("ready file path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp-" + randomHex(6)
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := publishJSONFile(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ReadyEndpointURL validates a file-provided URL against the fixed loopback
// endpoint and actual port. The script never uses an arbitrary host/path.
func ReadyEndpointURL(raw string, expectedPort int) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("ready URL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		return "", fmt.Errorf("ready URL must use http://127.0.0.1, got %q", raw)
	}
	if u.Path != ReadyEndpointPath {
		return "", fmt.Errorf("ready URL path must be %s, got %q", ReadyEndpointPath, u.Path)
	}
	port := u.Port()
	if expectedPort > 0 {
		if port != strconv.Itoa(expectedPort) {
			return "", fmt.Errorf("ready URL port %s does not match listener %d", port, expectedPort)
		}
	}
	if port == "" {
		return "", errors.New("ready URL missing port")
	}
	return ReadyURL(expectedPort), nil
}

func listenerPortFromAddr(addr net.Addr) int {
	if tcp, ok := addr.(*net.TCPAddr); ok {
		return tcp.Port
	}
	return 0
}
