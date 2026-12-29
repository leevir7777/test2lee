package claudeinject

import (
	"errors"
	"path/filepath"
	"runtime"
)

// This Windows build has a verified original distribution only. It has
// no legacy split SDK contract and must never enter staging or repair.
const officialVersion = "20.3155.1"
const officialPackage = "Claude_20.3155.1.0_x64__pzs8sxrjxfjjc"

var ErrOfficialReadOnly = errors.New("此版本仅支持以官方签名原版启动，不适用旧版修复或补丁")
var ErrOfficialFiles = errors.New("官方客户端目录未通过完整校验。请从官方安装包恢复完整原件后重新检测。")

func (i *DesktopInstall) SignedOnly() bool {
	return runtime.GOOS == "windows" && i != nil && (i.Version == officialVersion || inferDesktopVersion(i.Exe) == officialVersion)
}

func officialRoot(local, override string) string {
	if override == "" && filepath.IsAbs(local) {
		override = filepath.Join(local, "LeeSandbox")
	}
	if !filepath.IsAbs(override) {
		return ""
	}
	return filepath.Join(override, "official-clients", officialPackage)
}
