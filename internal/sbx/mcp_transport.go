package sbx

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The only transport crossing the host boundary is the lifetime-bound
// stdin/stdout pair of this workbench's own unelevated WSL child.
//
//go:embed mcp_relay.py
var mcpRelay string

func (s *Service) prepareLocalMCP(ctx context.Context, sb *Sandbox, args []string) (*mcpLocalSession, error) {
	if s.mcpMode(sb) != seamlessMCP {
		return nil, nil
	}
	if s.mcpSessions.desk.Load() == nil || isElevated() || s.Store.writeBlocked.Load() || ctx.Err() != nil || len(args) == 0 || args[len(args)-1] != isolatedClaudeCommand() {
		return nil, errMCPNotGranted
	}
	lifetime, cancel := context.WithCancel(context.Background())
	b := &mcpLocalSession{id: sb.ID, sandbox: Sandbox{ID: sb.ID, Name: sb.Name, CreatedAt: sb.CreatedAt}, service: s, ctx: lifetime, cancel: cancel, allowed: s.loadMounts(sb.ID)}
	b.desk = s.mcpSessions.desk.Load()
	s.mcpSessions.live.Store(b, b)
	if b.desk == nil || s.mcpSessions.desk.Load() != b.desk || s.mcpMode(sb) != seamlessMCP {
		s.mcpSessions.live.Delete(b)
		cancel()
		return nil, errMCPNotGranted
	}
	config, err := b.startRelay(ctx, sb.DistroName())
	if err != nil {
		s.mcpSessions.live.Delete(b)
		cancel()
		return nil, err
	}
	args[len(args)-1] += " --mcp-config " + config
	return b, nil
}

type relayOutput struct {
	*bufio.Reader
	io.Closer
}

func (b *mcpLocalSession) startRelay(ctx context.Context, distro string) (string, error) {
	dir := "/tmp/lee-mcp-" + randomHex(20)
	errLaunch := errors.New("未能建立项目工具会话，请检查沙箱内的 Python 3 或改用隔离模式")
	cmd, e := wsl2.NewCommandContext(b.ctx, "-d", distro, "-u", WorkspaceUser, "--cd", "/", "--exec", "/usr/bin/python3", "-I", "-S", "-u", "-c", mcpRelay, dir)
	if e != nil {
		return "", errLaunch
	}
	input, e := cmd.StdinPipe()
	if e != nil {
		return "", errLaunch
	}
	output, e := cmd.StdoutPipe()
	if e != nil {
		input.Close()
		return "", errLaunch
	}
	cmd.WaitDelay = 3 * time.Second
	// Prefer EOF so the guest can unlink only the files it just created.
	cmd.Cancel = func() error { return input.Close() }
	if e = cmd.Start(); e != nil {
		input.Close()
		output.Close()
		return "", errLaunch
	}
	ready := make(chan bool, 1)
	go func() {
		defer b.service.mcpSessions.live.Delete(b)
		defer b.tasks.close()
		defer b.cancel()
		defer cmd.Wait()
		defer output.Close()
		defer input.Close()
		stream := bufio.NewReaderSize(output, 4096)
		line, readErr := stream.ReadSlice('\n')
		ok := readErr == nil && string(line) == "Lee-MCP/1\n"
		ready <- ok
		if !ok {
			return
		}
		_ = b.server().Run(b.ctx, &mcp.IOTransport{Reader: &relayOutput{stream, output}, Writer: input, MaxLineLength: 300 << 10})
	}()
	select {
	case ok := <-ready:
		if ok && ctx.Err() == nil && b.ctx.Err() == nil {
			return dir + "/config.json", nil
		}
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(10 * time.Second):
		return "", fmt.Errorf("%w，等待超时", errLaunch)
	}
	return "", errLaunch
}
