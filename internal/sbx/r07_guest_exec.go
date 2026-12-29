package sbx

// r07_guest_exec.go 是 R07/N16 要求的“取消必须真正终止底层 Guest 执行”。
//
// 旧探测路径把 wsl.exe 放进 goroutine，select 到超时/取消后直接返回，
// 但没有杀进程、也没有确认 Wait 回收，可能留下仍在跑的 curl/wsl 子进程。
// 这里提供 ctx 感知的 RootExec：ctx 取消时 Kill 宿主 wsl.exe 并等待 Wait
// 确认进程结束；Guest 内 curl 另有 --max-time 兜底。

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Bound pipe cleanup after cancellation or an exited process. CommandContext
// owns cancellation and Wait joins its workers before the buffer is read.
const guestExecKillWait = 5 * time.Second

// A stopped sandbox needs no WSL call. A failed runtime query must not be
// collapsed to "stopped" or treated as proof of a working proxy.
func (r *Runtime) preflightRunning(ctx context.Context, sb *Sandbox) (bool, error) {
	if sb.webOnly() {
		return false, errFullSandboxRequired
	}
	if sb == nil || sb.Status != StatusRunning {
		return false, nil
	}
	return r.ObserveContext(ctx, sb)
}

func guestCheckClass(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return ErrClassCancelled
	case errors.Is(err, context.DeadlineExceeded):
		return ErrClassTimeout
	default:
		return ErrClassUnavailable
	}
}

// rootExecGuest 优先走 Runtime.RootExecContext；runtime 缺失时返回错误，
// 由调用方归为 unavailable，而不是伪造成功。
func (s *Service) rootExecGuest(ctx context.Context, sb *Sandbox, script string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s == nil || s.runtime == nil {
		return "", errors.New("sbx: guest runtime unavailable")
	}
	return s.runtime.RootExecContext(ctx, sb, script)
}

// RootExecContext 在 Guest 内以 root 执行脚本，并响应 ctx 取消。
// 取消时终止 wsl.exe 进程并确认 Wait 回收；返回的 error 包装 ctx.Err()，
// 调用方据此区分 cancelled/timeout。
func (r *Runtime) RootExecContext(ctx context.Context, sb *Sandbox, script string) (string, error) {
	return r.guestScriptContext(ctx, sb, "root", script)
}

// ScriptContext runs with the same unprivileged account as Script and
// keeps the command alive only while the caller needs its result.
func (r *Runtime) ScriptContext(ctx context.Context, sb *Sandbox, script string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r != nil && r.scriptFn != nil {
		out, err := r.Script(sb, script)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return out, err
	}
	return r.guestScriptContext(ctx, sb, "workspace", script)
}

func (r *Runtime) guestScriptContext(ctx context.Context, sb *Sandbox, user, script string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if sb == nil {
		return "", errors.New("sbx: nil sandbox")
	}
	if sb.webOnly() {
		return "", errFullSandboxRequired
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r != nil && r.guestContextFn != nil {
		out, err := r.guestContextFn(ctx, sb, user, wrapGuestLocaleScript(sb, script))
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return out, err
	}
	cmd, err := wsl2.NewCommandContext(ctx, "-d", sb.DistroName(), "-u", user, "--", "bash", "-s")
	if err != nil {
		return "", err
	}
	// The cancellation-aware channel also runs through non-interactive
	// `bash -s`; inject the sandbox locale/timezone exports before the script.
	cmd.Stdin = strings.NewReader(wrapGuestLocaleScript(sb, script))
	return runGuestCommand(ctx, cmd)
}

func runGuestCommand(ctx context.Context, cmd *exec.Cmd) (string, error) {
	// Keep successful stdout byte-for-byte clean for file and state readers.
	// Startup warnings on stderr must not become part of a file or JSON.
	var buf, diagnostic bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &diagnostic
	if cmd.WaitDelay <= 0 || cmd.WaitDelay > guestExecKillWait {
		cmd.WaitDelay = guestExecKillWait
	}
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		return "", err
	}
	if err != nil {
		buf.Write(diagnostic.Bytes())
	}
	return decodeGuestOutput(buf.Bytes()), err
}

// decodeGuestOutput 与 wsl2.decodeOutput 行为一致：wsl.exe 自身错误可能是
// 无 BOM 的 UTF-16LE，Guest 内命令输出则是 UTF-8。
func decodeGuestOutput(b []byte) string {
	if len(b) < 2 || len(b)%2 != 0 {
		return string(b)
	}
	n := len(b)
	if n > 128 {
		n = 128
	}
	pairs := n / 2
	zeros := 0
	for i := 0; i < n; i += 2 {
		if b[i+1] == 0 && b[i] != 0 {
			zeros++
		}
	}
	if zeros*4 < pairs*3 {
		return string(b)
	}
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(units))
}
