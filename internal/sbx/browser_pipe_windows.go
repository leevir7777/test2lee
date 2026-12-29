package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
)

// Chromium on Windows accepts a pair of unsigned HANDLE values. These are
// process-local identifiers, usable only through actual handle inheritance.
// Never persist them or make the controller ends inheritable.
func inheritBrowserPipe(cmd *exec.Cmd, read, write *os.File) (string, error) {
	handles := []syscall.Handle{syscall.Handle(read.Fd()), syscall.Handle(write.Fd())}
	for _, h := range handles {
		if err := syscall.SetHandleInformation(h, syscall.HANDLE_FLAG_INHERIT, syscall.HANDLE_FLAG_INHERIT); err != nil {
			return "", err
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: handles}
	pair := fmt.Sprintf("%d,%d", handles[0], handles[1])
	cmd.Args = append(cmd.Args, "--remote-debugging-io-pipes="+pair)
	return pair, nil
}

// Avoid Chromium's singleton forwarding into an unverified instance, even
// after the PID record has been lost. Only query this installed engine.
func verifyBrowserProfileVacant(ctx context.Context, exe, profile string) error {
	rows, err := winprocess.FingerprintCommands(ctx, exe)
	if err != nil {
		return errors.New("无法确认浏览器资料目录是否已释放，请检查进程状态和权限后重试")
	}
	for _, row := range rows {
		if commandLineMatchesProfile(row.CommandLine, profile) {
			return errors.New("此沙箱的浏览器资料仍被占用，请保存工作并关闭对应窗口后重试")
		}
	}
	return nil
}
