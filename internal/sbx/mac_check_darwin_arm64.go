package sbx

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The CGO implementation validates static code offline with Security.framework.
// A cross-compiled binary with no native bridge cannot vouch for signatures.
var macCheckStatic func(path, requirement string, directory, lima bool) int

func macCheckCPU(arm uint32, brand string) string {
	if arm != 1 {
		return "未确认 ARM64 支持"
	}
	if regexp.MustCompile(`^Apple M[1-9][0-9]?( (Pro|Max|Ultra))?$`).MatchString(brand) {
		return brand
	}
	return "Apple Silicon（型号未确认）"
}

func macCheckVersion(version string) string {
	if len(version) > 32 || !looksVersion(version) {
		return "未知"
	}
	return version
}

func macCheckIsolation(result macIsolationResult) string {
	switch result {
	case macIsolationOK:
		return "嵌套策略预检通过，仍需验证真实窗口和代理"
	case macIsolationDenied:
		return "系统拒绝叠加隔离策略，严格模式已阻止启动"
	case macIsolationTimeout:
		return "检查超时，无法确认策略，请稍后重试"
	case macIsolationTempDir:
		return "无法创建临时检查目录，请检查磁盘空间与权限"
	default:
		return "系统检查工具不可用或执行中断，请稍后重试"
	}
}

const macCheckChromium = `identifier "io.ungoogled-software.ungoogled-chromium" and anchor apple generic and certificate leaf[subject.OU] = "B9A88FL5XJ"`
const macCheckPublisherOK = "签名与发布者通过"

// Check only the fixed package locations. Never search user application
// directories, run a bundled binary or echo an operating system error.
func macCheckFile(path string, directory bool) string {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return "位置无法确认"
	}
	// Inspect every ancestor first. Do not follow a redirected package path.
	part := "/"
	for _, name := range strings.Split(path[1:], "/") {
		part = filepath.Join(part, name)
		st, err := os.Lstat(part)
		if os.IsNotExist(err) {
			return "未找到"
		}
		if err != nil {
			return "无法读取"
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return "路径重定向，未检查"
		}
		if part == path && (directory && !st.IsDir() || !directory && (!st.Mode().IsRegular() || st.Size() == 0)) {
			return "文件结构异常"
		}
	}
	return ""
}

func macCheckSigned(path, requirement string, lima bool) string {
	dir := strings.HasSuffix(path, ".app")
	if issue := macCheckFile(path, dir); issue != "" {
		return issue
	}
	if !dir && !checkedMacExecutable(path) {
		return "文件不可执行"
	}
	if macCheckStatic == nil {
		return "存在，签名检查不可用"
	}
	switch macCheckStatic(path, requirement, dir, lima) {
	case 1:
		switch {
		case lima:
			return "签名、虚拟化及网络权限通过"
		case requirement != "":
			return macCheckPublisherOK
		default:
			return "签名完整性通过"
		}
	case 2:
		return "签名完整，但发布者或应用标识不匹配"
	case 3:
		return "签名完整，未确认虚拟化与网络权限"
	default:
		return "存在，签名未通过离线校验"
	}
}

func macCheckDesktop(app string) string {
	status := macCheckSigned(app, macDesktopRequirement, false)
	if status != macCheckPublisherOK {
		return status
	}
	plist := filepath.Join(app, "Contents", "Info.plist")
	if macCheckFile(plist, false) != "" {
		return status + "，版本信息不可读"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-extract", "CFBundleShortVersionString", "raw", "-o", "-", plist)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	data, err := cmd.Output()
	version := strings.TrimSpace(string(data))
	if err != nil || macCheckVersion(version) == "未知" {
		return status + "，未确认版本"
	}
	if version != macDesktopVersion {
		return status + "，" + version + " 与指定版本不同"
	}
	return status + "，" + version
}

func macCheckBundle(out *strings.Builder, host string) {
	chromium := macBundledExecutable(host)
	if chromium == "" || filepath.Base(host) != "sandbox" {
		out.WriteString("未定位到完整应用包，请从应用内置的 sandbox 命令运行。\n")
		return
	}
	contents := filepath.Dir(filepath.Dir(host))
	assets := filepath.Join(contents, "Resources", "runtime-assets")
	fmt.Fprintln(out, "Lee 应用包 ·", macCheckSigned(filepath.Dir(contents), "", false))
	fmt.Fprintln(out, "limactl ·", macCheckSigned(filepath.Join(assets, "bin", "limactl"), "", true))
	for _, name := range []string{"sing-box", "mihomo", "xray"} {
		fmt.Fprintln(out, name, "·", macCheckSigned(filepath.Join(assets, name+"-darwin-arm64"), "", false))
	}
	for _, f := range []struct {
		label, name string
		guestBinary bool
	}{
		{"guestd", "guestd-linux-arm64", true},
		{"虚拟机 TUN 组件", "sing-box-linux-arm64", true},
		{"Lima Guest Agent", "share/lima/lima-guestagent.Linux-aarch64", true},
		{"虚拟机模板", "share/lima/templates/default.yaml", false},
		{"沙箱服务定义", "sbx-guestd.service", false},
	} {
		path := filepath.Join(assets, f.name)
		status := macCheckFile(path, false)
		if status == "" {
			status = "存在"
			if f.guestBinary {
				status = "Linux arm64 格式通过"
				if checkLimaARMGuestFile(path) != nil {
					status = "文件格式或架构不符"
				}
			}
		}
		fmt.Fprintln(out, f.label, "·", status)
	}
	browser := filepath.Join(contents, "Helpers", "Chromium.app")
	status := macCheckSigned(browser, macCheckChromium, false)
	if status == macCheckPublisherOK && macBrowserPath(chromium) == "" {
		status += "，内核摘要未通过"
	}
	fmt.Fprintln(out, "内置 Chromium ·", status)
}

// MacCheckReport intentionally runs before OpenCLI. All output is from fixed
// labels, allowlisted hardware names and versions. The isolation probe runs
// only inert OS tools in a fresh temporary directory and cleans it up.
func MacCheckReport() string {
	var out strings.Builder
	arm, _ := unix.SysctlUint32("hw.optional.arm64")
	brand, _ := unix.Sysctl("machdep.cpu.brand_string")
	fmt.Fprintln(&out, "Lee Sandbox · 本机只读检查")
	fmt.Fprintln(&out, "版本", macCheckVersion(BuildVersion), "· 编译架构", runtime.GOARCH, "· CPU", macCheckCPU(arm, brand))
	switch {
	case macCheckStatic == nil:
		out.WriteString("Apple 虚拟化 VZ · 原生检测不可用\n")
	case vzSupported():
		out.WriteString("Apple 虚拟化 VZ · 系统报告支持，未启动虚拟机\n")
	default:
		out.WriteString("Apple 虚拟化 VZ · 当前系统环境不支持完整沙箱\n")
	}
	host, _ := os.Executable()
	host, _ = filepath.EvalSymlinks(host)
	macCheckBundle(&out, host)
	fmt.Fprintln(&out, "Claude Desktop · 指定版本", macDesktopVersion)
	if p, err := DefaultPaths(); err == nil {
		fmt.Fprintln(&out, "Lee 管理的副本 ·", macCheckDesktop(filepath.Join(macDesktopRoot(p.Local), "Claude.app")))
	} else {
		out.WriteString("Lee 管理的副本 · 位置无法确认\n")
	}
	fmt.Fprintln(&out, "系统应用目录的副本 ·", macCheckDesktop("/Applications/Claude.app"))
	fmt.Fprintln(&out, "Desktop 隔离预检 ·", macCheckIsolation(probeMacDesktopIsolation()))
	fmt.Fprintln(&out, "官方客户端代理 · 须按沙箱确认，此处不检测客户端窗口或真实代理流量")
	out.WriteString("仅检查本机条件，未启动应用、访问账户或验证网络和登录。签名完整性不代表 Apple 公证。\n")
	return out.String()
}
