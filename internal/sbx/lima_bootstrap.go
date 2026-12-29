package sbx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

type limaBootstrap struct {
	r     *Runtime
	sb    *Sandbox
	log   io.Writer
	fresh bool
}

// Never include the guest's raw response or request in an error. The account
// step carries passwords and an arbitrary shell diagnostic can repeat them.
func (b limaBootstrap) step(ctx context.Context, stage, script string, seconds int) (string, error) {
	if b.log != nil {
		fmt.Fprintln(b.log, "Ubuntu · "+stage)
	}
	start := time.Now()
	check, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	out, err := b.r.RootExecContext(check, b.sb, script)
	if check.Err() != nil {
		err = check.Err()
	}
	if err != nil {
		return "", fmt.Errorf("Ubuntu %s失败（%s）：%w", stage, time.Since(start).Round(time.Millisecond), err)
	}
	return strings.TrimSpace(out), nil
}

func (b limaBootstrap) activateAfterReply(ctx context.Context) (err error) {
	if _, err = b.step(ctx, "启用管理连接计数", limaTrackControl, 12); err != nil {
		return err
	}
	defer func() {
		// This only removes the temporary counter, never a firewall.
		_, e := b.step(context.WithoutCancel(ctx), "清理管理连接计数", limaStopTracking, 8)
		err = errors.Join(err, e)
	}()
	for attempt := 0; attempt < 2; attempt++ {
		// A separate round trip generates traffic before reading the counter.
		if _, err = b.step(ctx, "核实管理通道", "test \"$(id -u)\" = 0", 10); err != nil {
			return err
		}
		status, e := b.step(ctx, "核实 SSH 回包方向", limaCheckControl, 10)
		if e != nil {
			return e
		}
		if status == "reply" {
			// Keep the conntrack reference alive until the permanent hook
			// is installed. Removing the final rule can unload tracking.
			_, err = b.step(ctx, "激活启动防火墙", limaActivateGuard, 22)
			return err
		}
		if status != "untracked" || !b.fresh || attempt > 0 {
			return errors.New("Ubuntu 未确认管理连接的回包方向，已取消启动")
		}
		// Only a VM started by this launch can renew its management channel.
		// Never interrupt an already-running VM's sessions.
		if _, err = b.r.limaPlacement(b.sb); err != nil {
			return err
		}
		if b.log != nil {
			fmt.Fprintln(b.log, "Ubuntu · 重建首次启动的管理连接")
		}
		check, cancel := context.WithTimeout(ctx, 20*time.Second)
		err = limaRun(check, "", "shell", "--start=false", "--reconnect", "--workdir=/", "--tty=false", b.sb.DistroName(), "--", "/usr/bin/true")
		cancel()
		if err != nil {
			return fmt.Errorf("Ubuntu 重建管理连接失败：%w", err)
		}
	}
	return ErrInvalid
}

func (b limaBootstrap) prepare(ctx context.Context, uid int) error {
	sb := b.sb
	if sb.RootPassword == "" || sb.WorkspacePassword == "" || strings.ContainsAny(sb.RootPassword+sb.WorkspacePassword, "\x00\n\r:") {
		return ErrInvalid
	}
	account, err := limaBootstrapScript(uid)
	if err != nil {
		return err
	}
	missing, err := b.step(ctx, "检查预装组件", limaCheckImage, 15)
	if err != nil {
		return err
	}
	if missing != "" {
		var failed []string
		for _, tool := range []string{"nft", "locale-gen", "curl", "jq", "git", "tar", "python3", "nsenter", "ip", "runuser", "sshd", "timeout", "ca-certificates"} {
			if strings.Contains("\n"+missing+"\n", "\nmissing="+tool+"\n") {
				failed = append(failed, tool)
			}
		}
		if len(failed) == 0 {
			return errors.New("Ubuntu 预装组件检查返回无效")
		}
		return fmt.Errorf("Ubuntu 镜像缺少必要组件 %s，请检查镜像版本或修复虚拟机", strings.Join(failed, ", "))
	}
	resolution, err := b.step(ctx, "检查虚拟机本机名", limaLocalHostname, 15)
	if err != nil {
		return err
	}
	if resolution == "local" && b.log != nil {
		fmt.Fprintln(b.log, "Ubuntu · 已补充虚拟机本机名映射")
	}
	if resolution != "local" && resolution != "present" {
		return errors.New("Ubuntu 未确认本机名映射")
	}
	if _, err = b.step(ctx, "安装启动防火墙", limaBootGuard, 32); err != nil {
		return err
	}
	if err = b.activateAfterReply(ctx); err != nil {
		return err
	}
	if _, err = b.step(ctx, "准备工作账户", account, 20); err != nil {
		return err
	}
	script := "set -eu\nprintf '%s\\n' " + shQuote("workspace:"+sb.WorkspacePassword) + " " + shQuote("root:"+sb.RootPassword) + " | chpasswd\n"
	_, err = b.step(ctx, "初始化登录凭据", script, 15)
	return err
}
