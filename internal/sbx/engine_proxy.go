package sbx

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type kernelVersionStamp struct {
	size     int64
	modified time.Time
	version  string
}

var kernelVersionCache sync.Map

func parseCoreBuild(name, text string) string {
	first, _, _ := strings.Cut(text, "\n")
	words := strings.Fields(first)
	var version string
	switch {
	case name == "Mihomo" && len(words) >= 3 && strings.EqualFold(words[0], "Mihomo") && words[1] == "Meta":
		version = words[2]
	case name == "sing-box" && len(words) >= 3 && words[0] == "sing-box" && words[1] == "version":
		version = words[2]
	case name == "Xray" && len(words) >= 2 && strings.EqualFold(words[0], "Xray"):
		version = words[1]
	}
	version = strings.TrimPrefix(version, "v")
	if !looksVersion(version) || len(version) > 65 || strings.ContainsAny(version, "/\\:") {
		return ""
	}
	return version
}

// Query a known runtime resolver, never a path supplied by a browser, PID
// record or stored UI preference. Cache each binary independently.
func installedKernel(p Paths, kind string) ProxyKernel {
	name, flag, locate := "Mihomo", "-v", ClashCore
	switch kind {
	case KernelSingbox:
		name, flag, locate = "sing-box", "version", ProxyCore
	case "xray":
		name, flag, locate = "Xray", "version", XrayCore
	}
	result := ProxyKernel{Name: name, State: "missing"}
	path, err := locate(p)
	if err != nil || !filepath.IsAbs(path) {
		return result
	}
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return result
	}
	result.Path = path
	result.State = "installed"
	key := name + "\x00" + filepath.Clean(path)
	if cached, ok := kernelVersionCache.Load(key); ok {
		hit := cached.(kernelVersionStamp)
		if hit.size == st.Size() && hit.modified.Equal(st.ModTime()) {
			result.Version = hit.version
			return result
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, flag)
	cmd.SysProcAttr = hideWindow()
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err == nil {
		result.Version = parseCoreBuild(name, string(out))
	}
	if result.Version != "" {
		kernelVersionCache.Store(key, kernelVersionStamp{st.Size(), st.ModTime(), result.Version})
	}
	return result
}

// A running core may outlive the build that launched it. Only associate
// its version with a known binary if both files have identical contents.
func attributeActiveCore(info *ProxyKernel, path string) {
	info.State = "running"
	if path != "" && sameBrowserProfilePath(path, info.Path) {
		return
	}
	installed := info.Path
	info.Path = path
	if path != "" && installed != "" && info.Version != "" {
		a, errA := os.Stat(installed)
		b, errB := os.Stat(path)
		if errA == nil && errB == nil && b.Mode().IsRegular() && a.Size() == b.Size() {
			ha, _, ea := hashFile(installed)
			hb, _, eb := hashFile(path)
			if ea == nil && eb == nil && ha == hb {
				return
			}
		}
	}
	info.Version = ""
}
func runtimeKernels(p Paths) []ProxyKernel {
	out := []ProxyKernel{}
	for _, kind := range []string{KernelClash, KernelSingbox, "xray"} {
		info := installedKernel(p, kind)
		if info.State != "missing" {
			out = append(out, info)
		}
	}
	return out
}

func (s *Service) sandboxProxyKernels(sb *Sandbox) (ProxyKernel, *ProxyKernel) {
	selected := s.kernel(sb)
	kind := selected
	state := "configured"
	dir := s.Paths.BrowserDir(sb.ID)
	var activePath string
	if ports, err := s.Paths.LookupPorts(sb.ID); err == nil {
		for _, k := range []string{KernelClash, KernelSingbox} {
			if !s.proxyIdentityMatches(ports, sb, k) {
				continue
			}
			kind, state = k, "running"
			file := clashPIDPath(dir)
			if k == KernelSingbox {
				file = proxyPIDPath(dir)
			}
			if r, e := readProxyPIDRecord(file); e == nil && r != nil {
				activePath = r.ExePath
			}
			break
		}
	}
	if state != "running" {
		if sb.Status == StatusRunning {
			state = "unverified"
		} else if s.ActivePendingKernel(sb.ID) != nil {
			state = "pending"
		}
	}
	primary := installedKernel(s.Paths, kind)
	if state == "running" {
		attributeActiveCore(&primary, activePath)
		if ports, err := s.Paths.LookupPorts(sb.ID); err == nil {
			primary.GuestRestart = !guestBindingsCurrent(dir, kind, ports.VMSocks, sb)
		}
	} else if primary.State != "missing" {
		primary.State = state
	}
	pool, err := s.poolEgresses(sb)
	if err != nil {
		return primary, nil
	}
	if kind == KernelSingbox {
		for _, node := range pool {
			if node.ID == sb.CustomEgressID {
				pool = []*Egress{node}
				break
			}
		}
	}
	var needed bool
	for _, node := range pool {
		if isVLESSLink(node.NodeLink) {
			needed = true
			break
		}
	}
	if !needed {
		return primary, nil
	}
	helper := installedKernel(s.Paths, "xray")
	if state == "running" {
		helper.State = "unverified"
		if matched, legacy, previousSchema := inspectXraySidecars(dir, pool); matched {
			helper.PreviousSchema = previousSchema
			helper.LegacyAccessLog = legacy
			helper.State = "running"
			r, e := readProxyPIDRecord(filepath.Join(dir, "host-xray-1.pid"))
			if e != nil || r == nil {
				helper.Path, helper.Version, helper.State = "", "", "unverified"
			} else {
				attributeActiveCore(&helper, r.ExePath)
			}
		}
	} else if helper.State != "missing" {
		helper.State = state
	}
	return primary, &helper
}
