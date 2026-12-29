package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"runtime"
	"strconv"
	"time"
)

// These processes serve a single check. Long-lived sandbox proxies and task
// workers intentionally have a different lifetime and must not use this path.
type egressProcess struct {
	pid    int
	done   chan struct{}
	cancel context.CancelFunc
}

func (p *egressProcess) stop() {
	p.cancel()
	<-p.done
}

// Start the process with an empty pipe. Only send credentials after binding
// its lifetime to the caller. A parent exit before binding produces EOF.
func startEgressProcess(ctx context.Context, core, dir string, args []string, config []byte, log io.Writer) (*egressProcess, error) {
	lifetime, cancel := context.WithTimeout(ctx, 50*time.Second)
	return startBoundEgressProcess(lifetime, cancel, core, dir, args, config, log)
}

// The caller transfers ownership of cancel. Diagnostics are bounded to 50s,
// while setup transfers live until completion, cancellation or a stalled read.
func startBoundEgressProcess(lifetime context.Context, cancel context.CancelFunc, core, dir string, args []string, config []byte, log io.Writer) (*egressProcess, error) {
	if len(config) == 0 {
		cancel()
		return nil, errors.New("探测配置为空")
	}
	cmd := exec.CommandContext(lifetime, core, args...)
	cmd.Dir, cmd.SysProcAttr = dir, hideWindow()
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout, cmd.Stderr = log, log
	input, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		cancel()
		_ = input.Close()
		return nil, err
	}
	release, err := bindProbeLifetime(cmd.Process)
	if err != nil {
		cancel()
		_ = input.Close()
		_ = cmd.Wait()
		return nil, fmt.Errorf("无法限定临时代理的生命周期：%w", err)
	}
	p := &egressProcess{pid: cmd.Process.Pid, done: make(chan struct{}), cancel: cancel}
	// The context interrupts the child even if a broken core never reads stdin.
	_, writeErr := input.Write(config)
	closeErr := input.Close()
	go func() {
		_ = cmd.Wait()
		release()
		cancel()
		close(p.done)
	}()
	if err := errors.Join(writeErr, closeErr); err != nil {
		p.stop()
		return nil, fmt.Errorf("无法传入临时代理配置：%w", err)
	}
	return p, nil
}

func (p *egressProcess) ready(ctx context.Context, port int, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ticker := time.NewTicker(90 * time.Millisecond)
	defer ticker.Stop()
	dialer := net.Dialer{Timeout: 250 * time.Millisecond}
	for {
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err == nil {
			_ = conn.Close()
			if (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && debugPortOwnerPID(port) != p.pid {
				return errors.New("本地端口不属于当前探测进程")
			}
			select {
			case <-p.done:
				return errors.New("临时代理已退出")
			default:
				return ctx.Err()
			}
		}
		select {
		case <-p.done:
			return errors.New("临时代理启动后立即退出")
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
