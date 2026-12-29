package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/sys/windows"
)

var cliNetworkManagement sync.Mutex
var errCLIServiceSetup = errors.New("未完成网络服务操作，请检查 Windows 授权和服务状态")

// These entry points must never continue into the UI/DB on invalid input.
// Neither accepts an executable path, command line, service name or user SID.
func DispatchCLINetworkService(args []string) (bool, error) {
	if len(args) < 2 {
		return false, nil
	}
	switch args[1] {
	case cliNetworkServiceArg:
		if len(args) != 2 {
			return true, errNetworkBinding
		}
		return true, runCLINetworkService()
	case cliNetworkInstallArg, cliNetworkRemoveArg:
		if len(args) != 3 || !isElevated() || !validTerminalTicket(args[2]) {
			return true, errNetworkBinding
		}
		return true, cliServeNetworkSetup(args[1], args[2])
	}
	return false, nil
}

func cliManagementPurpose(action string) (string, byte) {
	switch action {
	case "install":
		return cliNetworkInstallArg, 1
	case "remove":
		return cliNetworkRemoveArg, 2
	}
	return "", 0
}

func manageCLINetworkService(parent context.Context, action string) error {
	arg, code := cliManagementPurpose(action)
	if code == 0 || !cliNetworkManagement.TryLock() {
		return errCLIServiceSetup
	}
	defer cliNetworkManagement.Unlock()
	ctx, stop := context.WithTimeout(parent, 3*time.Minute)
	defer stop()
	if isElevated() {
		// The normal desktop runs unelevated. Do not make installation silent
		// for a desktop explicitly started with an administrator token.
		title, _ := windows.UTF16PtrFromString("Lee Sandbox · 网络服务")
		detail := "移除这台电脑上由当前工作台安装的网络服务？"
		if code == 1 {
			detail = "允许安装或更新本机网络服务？将为当前程序的 WSL 代理自动添加限定 TCP 入站规则，必要时从同一程序本地公用网络阻止项中排除对应端口。"
		}
		text, _ := windows.UTF16PtrFromString(detail)
		choice, e := windows.MessageBox(0, text, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONWARNING)
		if e != nil || choice != 6 || ctx.Err() != nil {
			return errCLIServiceSetup
		}
		return cliApplyNetworkSetup(arg)
	}
	conn, e := openCLIHelper(ctx, arg)
	if e != nil {
		return e
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return errCLIServiceSetup
	}
	if n, e := conn.Write([]byte{code}); n != 1 || e != nil {
		return errCLIServiceSetup
	}
	var result cliInspectReply
	if json.NewDecoder(io.LimitReader(conn, 2048)).Decode(&result) != nil {
		return errCLIServiceSetup
	}
	if result.Step == "failed" && result.Detail != "" {
		return errors.New(result.Detail)
	}
	if result.Step != "done" {
		return errCLIServiceSetup
	}
	return nil
}

func cliServeNetworkSetup(arg, ticket string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	conn, err := acceptCLIWorkbench(ctx, ticket)
	if err != nil {
		return err
	}
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(65*time.Second)) != nil {
		return errCLIServiceSetup
	}
	var b [1]byte
	if _, err = io.ReadFull(conn, b[:]); err != nil || !((b[0] == 1 && arg == cliNetworkInstallArg) || (b[0] == 2 && arg == cliNetworkRemoveArg)) {
		return errNetworkBinding
	}
	result := cliInspectReply{Step: "done"}
	if err = cliApplyNetworkSetup(arg); err != nil {
		result = cliInspectReply{Step: "failed", Detail: err.Error()}
	}
	if json.NewEncoder(conn).Encode(result) != nil {
		return errCLIServiceSetup
	}
	return err
}

func cliApplyNetworkSetup(arg string) error {
	if !isElevated() {
		return errNetworkBinding
	}
	binding, err := cliCurrentNetworkBinding()
	if err != nil {
		return err
	}
	lock := cliPinWorkbench(binding)
	if lock == nil {
		return errNetworkBinding
	}
	defer lock.Close()
	switch arg {
	case cliNetworkInstallArg:
		return cliInstallNetworkService()
	case cliNetworkRemoveArg:
		return cliUninstallNetworkService()
	}
	return errNetworkBinding
}
