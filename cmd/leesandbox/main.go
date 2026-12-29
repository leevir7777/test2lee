// Command leesandbox is the Lee Sandbox desktop program: it opens the host
// service, serves the workbench on a free loopback port and shows it in a
// native window. A user exit stops owned sessions first. Closing to the
// notification area leaves them available.
//
// A second launch does not open a second window: it asks the running one to
// come to the front and indicates if an older version is still in use.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// lockName is the single-instance lock file, kept under the Roaming root.
const lockName = "leesandbox.lock"

// errLocked reports that another instance of the program is running.
var errLocked = errors.New("another Lee Sandbox window is open")

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--show-startup-log" {
		if len(os.Args) != 2 || showStartupLog() != nil {
			os.Exit(1)
		}
		return
	}
	if handled, err := sbx.DispatchCLINetworkService(os.Args); handled {
		if err != nil {
			os.Exit(1)
		}
		return
	}
	// This one-shot helper must never open a workbench, a database, a
	// browser, a user-selected command or a guest process under UAC.
	if len(os.Args) > 1 && os.Args[1] == "__lee-cli-inspector" {
		if len(os.Args) != 3 || sbx.RunCLIInspector(os.Args[2]) != nil {
			os.Exit(1)
		}
		return
	}
	// Retired worker entry point must not fall through to the UI.
	if len(os.Args) > 1 && os.Args[1] == sbx.BrowserLocaleWorker {
		os.Exit(1)
	}
	if len(os.Args) >= 2 && os.Args[1] == "task-worker" {
		if len(os.Args) != 2 || sbx.RunTaskWorker(os.Stdin) != nil {
			os.Exit(1)
		}
		return
	}
	if handled, err := dispatchDesktopWorker(os.Args, runWorker); handled {
		if err != nil {
			// The Desktop owns the worker streams. Do not show a blocking
			// startup dialog or send an error string on the protocol pipe.
			fmt.Fprintln(os.Stderr, "Lee Sandbox Desktop worker failed")
			os.Exit(1)
		}
		return
	}
	if err := run(); err != nil {
		if paths, perr := sbx.DefaultPaths(); perr == nil {
			err = fmt.Errorf("%w\n\n%s", err, startupLogHint(paths))
		}
		report(err)
		os.Exit(1)
	}
}

// applyLegacyFinalizeFailure forces the ready payload to fail closed when the
// legacy 0.2.30-compatible self-finalize returned an error. The ready file and
// the live HTTP endpoint share this overlay, so a failed commit can never be
// published as OK=true or cached as a healthy response. It is a pure function
// so the file/HTTP dual-failure semantics are unit-testable.
func applyLegacyFinalizeFailure(st sbx.UpdateReadyStatus, ferr error) sbx.UpdateReadyStatus {
	if ferr == nil {
		return st
	}
	st.OK = false
	detail := "legacy update auto-commit failed: " + ferr.Error()
	if strings.TrimSpace(st.Error) == "" {
		st.Error = detail
	} else {
		st.Error = strings.TrimSpace(st.Error) + "; " + detail
	}
	return st
}

func run() error {
	paths, err := sbx.DefaultPaths()
	if err != nil {
		return err
	}
	// The program has no console: what it and the window runtime report goes
	// to a log file beside the state, for whoever has to read it later.
	logPath, err := startLog(paths)
	if err != nil {
		return err
	}
	log.Printf("leesandbox: starting")
	readyFile, readyToken, readyOperationID := parseUpdateReadyArgs(os.Args[1:])
	lock, err := acquireLock(paths)
	if errors.Is(err, errLocked) {
		// Never replace the running instance or interrupt active sessions.
		version := sbx.BuildVersion
		if readyFile != "" || os.Getenv("LEE_SANDBOX_TEST_HEADLESS") == "1" {
			version = ""
		}
		if notice := focusRunning(lockURL(paths), version); notice != "" {
			showVersionNotice(notice)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("leesandbox: %w", err)
	}
	defer lock.release()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	url := "http://" + ln.Addr().String()
	actualPort := 0
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		actualPort = tcpAddr.Port
	}
	focus := make(chan struct{}, 1)
	commitToken := os.Getenv("LEE_SANDBOX_COMMIT_TOKEN")
	_ = os.Unsetenv("LEE_SANDBOX_COMMIT_TOKEN")
	svc, openErr := sbx.OpenForUpdate(paths, readyOperationID)
	if openErr != nil {
		// Without a service we cannot attach the authenticated workbench.
		// Report startup failure to the updater and to the native dialog.
		_ = ln.Close()
		log.Printf("leesandbox: %v", openErr)
		openErr = fmt.Errorf("无法打开 Lee Sandbox 服务：%w", openErr)
		if readyFile != "" {
			failure := sbx.NewUpdateReadyPayload(nil, actualPort, readyToken, readyOperationID)
			failure.Error = openErr.Error()
			failure.OK = false
			if writeErr := sbx.WriteUpdateReadyFile(readyFile, failure); writeErr != nil {
				log.Printf("write update ready file failed: %v", writeErr)
				openErr = errors.Join(openErr, writeErr)
			}
		}
		return errors.Join(openErr, logPath.close())
	} else {
		srv, focusToken := sbx.NewDesktopServer(svc)
		srv.SetDialogHandler(nil) // Require native consent even before the window is ready.
		if readyToken != "" {
			srv.SetUpdateReadyToken(readyToken)
		}
		srv.SetReadyIdentity(actualPort, readyOperationID)
		srv.SetCandidateCommitToken(commitToken)
		var legacyFinalizeMu sync.Mutex
		var legacyFinalizeErr error
		readyStatus := func() sbx.UpdateReadyStatus {
			st := sbx.NewUpdateReadyPayload(svc, actualPort, readyToken, readyOperationID)
			legacyFinalizeMu.Lock()
			ferr := legacyFinalizeErr
			legacyFinalizeMu.Unlock()
			return applyLegacyFinalizeFailure(st, ferr)
		}
		srv.SetReadyChecker(readyStatus)
		pageURL := url + "/"
		srv.Focus = func() {
			select {
			case focus <- struct{}{}:
			default:
			}
		}
		go func() { _ = srv.Serve(ln) }()
		if readyFile != "" {
			status := readyStatus()
			// Compatibility with update scripts generated by 0.2.30 and older:
			// those scripts do not know the explicit /api/update/commit boundary
			// and will never call it. A healthy candidate launched by such a
			// script self-finalizes the durable commit transaction BEFORE it
			// publishes ready, so the legacy script can only observe a committed
			// receipt. Updates from 0.2.31+ are untouched here: their script owns
			// the authenticated explicit commit call.
			if status.OK && readyOperationID != "" {
				if committed, cerr := svc.FinalizeLegacyUpdateCandidate(readyOperationID); cerr != nil {
					// Fail closed: a legacy 0.2.30 script only knows the old
					// ready contract. Publishing OK=true after a failed
					// self-commit would let that script proceed to historical
					// cleanup without a durable commit receipt. Block ready.
					log.Printf("leesandbox: legacy update candidate auto-commit failed: %v", cerr)
					legacyFinalizeMu.Lock()
					legacyFinalizeErr = cerr
					legacyFinalizeMu.Unlock()
					// Drop any cached HTTP ready response that may have been
					// produced before the failure became known.
					srv.SetReadyChecker(readyStatus)
					status = readyStatus()
				} else if committed {
					log.Printf("leesandbox: legacy update candidate auto-committed op=%s", readyOperationID)
					status = readyStatus()
				}
			}
			if writeErr := sbx.WriteUpdateReadyFile(readyFile, status); writeErr != nil {
				log.Printf("write update ready file failed: %v", writeErr)
				_ = svc.Close()
				return errors.Join(fmt.Errorf("write update ready file: %w", writeErr), openErr)
			}
		}
		// The workbench stops answering before the service is closed: a
		// request that arrives after the window is gone is refused, not
		// answered from a closed state database.
		var shutdownOnce sync.Once
		shutdownForUpdate := func() {
			shutdownOnce.Do(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_ = srv.Shutdown(ctx)
				cancel()
				// Switch-time DB snapshot is taken after the HTTP server stops and
				// before the state DB connection is closed. Failure is persisted
				// in the update journal; the updater does not auto-restore old
				// schema data unless an explicit restore policy is configured.
				if snapshotErr := svc.PrepareUpdateExitSnapshot(); snapshotErr != nil {
					log.Printf("prepare update exit snapshot failed: %v", snapshotErr)
				}
				_ = svc.Close() // explicit exit handles sessions before releasing the DB
			})
		}
		defer shutdownForUpdate()
		lock.writeURL(pageURL + "#focus=" + focusToken)
		log.Printf("leesandbox: workbench on %s", url)
		go svc.StartLineHealthMonitor(context.Background(), 2*time.Minute)
		go svc.StartMountMonitor(context.Background())
		go svc.StartExitMonitor(context.Background(), 3*time.Minute)
		// Isolated EXE tests on an SSH session have no interactive desktop.
		if shutdownFile := headlessShutdownFile(); shutdownFile != "" {
			log.Printf("leesandbox: headless integration test")
			for {
				time.Sleep(200 * time.Millisecond)
				if _, err := os.Stat(shutdownFile); err != nil {
					continue
				}
				ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				stopErr := srv.ExitWorkbench(ctx)
				cancel()
				_ = os.Remove(shutdownFile)
				if stopErr != nil {
					log.Printf("leesandbox: headless shutdown blocked: %v", stopErr)
					continue
				}
				log.Printf("leesandbox: headless shutdown verified")
				break
			}
		} else {
			err = showWindow(pageURL, focus, paths, svc, srv)
		}
	}
	log.Printf("leesandbox: window closed (%v)", err)
	if err != nil {
		log.Printf("leesandbox: %v", err)
	}
	return errors.Join(err, logPath.close())
}

// The split SDK passes a complete argv, including the executable. Even a
// malformed worker invocation must not fall through to the workbench.
func dispatchDesktopWorker(argv []string, run func(string) error) (bool, error) {
	if len(argv) < 2 || argv[1] != "worker" {
		return false, nil
	}
	if len(argv) != 4 || argv[2] != "--sandbox" || strings.TrimSpace(argv[3]) == "" {
		return true, errors.New("usage: leesandbox worker --sandbox <id>")
	}
	return true, run(argv[3])
}

func runWorker(id string) error {
	svc, err := sbx.OpenWorker()
	if err != nil {
		return err
	}
	defer svc.Close()
	sb, err := svc.Sandbox(id)
	if err != nil {
		return err
	}
	return svc.RunWorker(sb)
}

// logFile is the program's log under the Roaming root.
type logFile struct{ f *os.File }

// logName is the log file's name.
const logName = "leesandbox.log"

// logMaxSize is the size a log may have when the program starts; a larger
// one starts over, as it holds the history of earlier runs only.
const logMaxSize = 1 << 20

// startLog sends the standard logger to the log file.
func startLog(paths sbx.Paths) (*logFile, error) {
	if err := os.MkdirAll(paths.Roaming, 0o700); err != nil {
		return nil, err
	}
	f, writer, err := openStartupLog(logPath(paths))
	if err != nil {
		return nil, err
	}
	log.SetOutput(writer)
	return &logFile{f: f}, nil
}

// close ends the log.
func (l *logFile) close() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// logPath is where the program writes what it reports.
func logPath(paths sbx.Paths) string {
	return filepath.Join(paths.Roaming, logName)
}

// lockPath is the lock file's location.
func lockPath(paths sbx.Paths) string {
	return filepath.Join(paths.Roaming, lockName)
}

// lockURL reads the workbench address the running instance recorded. The
// read starts after the locked byte, which no other handle may read.
func lockURL(paths sbx.Paths) string {
	f, err := os.Open(lockPath(paths))
	if err != nil {
		return ""
	}
	defer f.Close()
	data := make([]byte, lockRecordSize-lockRecordOffset)
	n, err := f.ReadAt(data, lockRecordOffset)
	if err != nil && n == 0 {
		return ""
	}
	return trimLockRecord(data[:n])
}

// parseUpdateReadyArgs extracts the one-time ready-file and ready-token
// arguments passed by the update script. Unknown arguments are ignored so
// worker and legacy command lines remain compatible.
// deriveOperationIDFromReadyFile keeps cross-version compatibility with the
// 0.2.28 update script, which launched the new candidate with only
// --update-ready-file and --update-ready-token. The canonical update layout
// is <Local>\updates\<operation-id>\ready.json; only that single safe path
// component is accepted.
func deriveOperationIDFromReadyFile(readyFile string) string {
	if strings.TrimSpace(readyFile) == "" {
		return ""
	}
	clean := filepath.Clean(readyFile)
	if !strings.EqualFold(filepath.Base(clean), "ready.json") {
		return ""
	}
	operationDir := filepath.Dir(clean)
	operationID := filepath.Base(operationDir)
	if operationID == "" || operationID == "." || operationID == ".." ||
		strings.ContainsAny(operationID, `/\`) {
		return ""
	}
	updatesDir := filepath.Dir(operationDir)
	if filepath.Base(updatesDir) != "updates" {
		return ""
	}
	return operationID
}

func parseUpdateReadyArgs(args []string) (readyFile, readyToken, operationID string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--update-ready-file" && i+1 < len(args):
			readyFile = args[i+1]
			i++
		case strings.HasPrefix(a, "--update-ready-file="):
			readyFile = strings.TrimPrefix(a, "--update-ready-file=")
		case a == "--update-ready-token" && i+1 < len(args):
			readyToken = args[i+1]
			i++
		case strings.HasPrefix(a, "--update-ready-token="):
			readyToken = strings.TrimPrefix(a, "--update-ready-token=")
		case a == "--update-operation-id" && i+1 < len(args):
			operationID = args[i+1]
			i++
		case strings.HasPrefix(a, "--update-operation-id="):
			operationID = strings.TrimPrefix(a, "--update-operation-id=")
		}
	}
	if strings.TrimSpace(operationID) == "" {
		operationID = deriveOperationIDFromReadyFile(readyFile)
	}
	return readyFile, readyToken, operationID
}

// The real window must never react to a stale test shutdown marker.
func headlessShutdownFile() string {
	if os.Getenv("LEE_SANDBOX_TEST_HEADLESS") != "1" || os.Getenv("LEE_SANDBOX_LOCAL") == "" || os.Getenv("LEE_SANDBOX_ROAMING") == "" {
		return ""
	}
	return os.Getenv("LEE_SANDBOX_TEST_SHUTDOWN_FILE")
}
