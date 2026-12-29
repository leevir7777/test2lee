package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// Operate on open directory handles. A shell "mountpoint" alone cannot
// identify the selected source or confirm a read-only bind. Reject links,
// stacked mounts and a local directory standing in for a disconnected
// drive. Set the read-only attribute before attaching a new mount.
const guestMountHelpers = `
import ctypes, os, re, sys
op, src, dst, flag = sys.argv[1:5]
ro = flag == "ro"
def done(msg):
    print(msg)
    raise SystemExit()
def refuse(msg):
    print(msg)
    raise SystemExit(1)

def unescape(s):
    return re.sub(r'\\([0-7]{3})',lambda m: chr(int(m[1],8)),s)
def table():
    mounts = {}
    with open('/proc/self/mountinfo',encoding='utf8',errors='surrogateescape') as f:
        for line in f:
            left,right = line.split(' - ',1)
            fields = left.split()
            mounts.setdefault(unescape(fields[4]),[]).append((fields, right.split()))
    if '/' not in mounts: refuse("无法读取系统挂载信息")
    return mounts

def open_dir(p,create=False):
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open('/', flags)
    for part in p.split('/')[1:]:
        if part in ('','.','..'): refuse("目录路径无效")
        try:
            child = os.open(part,flags,dir_fd=fd)
        except FileNotFoundError:
            if not create: raise
            os.mkdir(part,0o755,dir_fd=fd)
            child = os.open(part,flags,dir_fd=fd)
        os.close(fd)
        fd=child
    return fd

def same(a,b):
    return os.path.samestat(os.fstat(a),os.fstat(b))
def readonly(fd):
    return bool(os.fstatvfs(fd).f_flag & os.ST_RDONLY)
def check(n):
    if n < 0:
        code = ctypes.get_errno()
        raise OSError(code,os.strerror(code))

def run():
    mounts = table()
    attached = mounts.get(dst,[])
    if len(attached)>1 or any(p.startswith(dst+'/') for p in mounts):
        refuse("目标含其他挂载，未改动")
    if not attached and op == 'remove': done('removed')
    mac = bool(re.fullmatch('/mnt/lee/[a-f0-9]{32}',src))
    drive = src if mac else src[:6]
    entries = mounts.get(drive,[])
    lib = ctypes.CDLL(None,use_errno=True)
    if mac:
        if len(sys.argv)!=6 or not re.fullmatch('lima-[0-9a-f]{16}',sys.argv[5]):
            refuse("缺少 Mac 共享标识")
        tag = sys.argv[5]
        if not entries and op=='ensure':
            # Cloud-init marks these as nofail. A temporarily unavailable
            # source must be restored from its VZ tag, never from a directory
            # named like the missing mount or by blindly mounting /etc/fstab.
            folder = open_dir(src,True)
            fd_path = '/proc/self/fd/%d'%folder
            if os.fstat(folder).st_uid!=0 or os.listdir(fd_path):
                refuse("共享入口已被占用，未覆盖")
            check(lib.mount(tag.encode(),fd_path.encode(),b'virtiofs',6|int(ro),None))
            mounts = table()
            entries = mounts.get(drive,[])
    if len(entries)!=1: refuse("宿主目录挂载不可用")
    fields,fs = entries[0]
    if mac:
        if fields[3]!='/' or fs[0]!='virtiofs' or fs[1]!=tag:
            refuse("Mac 共享来源不匹配")
    elif (fields[3] != '/' or unescape(fs[1]).casefold() != drive[5]+':\\' or
        not (fs[0]=='drvfs' or (fs[0]=='9p' and 'aname=drvfs' in fs[2]))):
        refuse("磁盘与选择的 Windows 盘符不一致")
    if any(p.startswith(drive+'/') and (src==p or src.startswith(p+'/')) for p in mounts):
        refuse("宿主路径下存在其他挂载")
    source = open_dir(src)
    if os.fstat(source).st_dev != os.stat(drive).st_dev: refuse("磁盘连接已变化")
    if mac and readonly(source) != ro: refuse("共享源的只读权限不一致")
    if mac and op=='ensure':
        attrs = (ctypes.c_uint64*4)(6,0,0,0)
        check(lib.mount_setattr(source,b'',0x1000,ctypes.byref(attrs),ctypes.sizeof(attrs)))
    if op=='ensure' and not ro and readonly(source): refuse("Windows 磁盘只读，无法建立读写映射")
    if not attached and op=='check': done('missing')
    if not attached and any(dst.startswith(p+'/') and p!='/' and
            any(fs[0] in ('9p','drvfs','virtiofs') for _,fs in items) for p,items in mounts.items()):
        refuse("不能在已映射的 Windows 目录下创建映射")
    target = open_dir(dst,not attached and op=='ensure')
    if attached:
        if not same(source,target): refuse("目标已有其他映射，未改动")
        if op=='remove':
            check(lib.umount2(('/proc/self/fd/%d'%target).encode(),2))
            if dst in table(): refuse("目标仍在使用，未确认卸载")
            done('removed')
        if readonly(target)==ro: mounted(target)
        if op=='check': refuse("实际只读权限与设置不一致")
        tree = target
    else:
        # Never hide local data written during a disconnect.
        if os.listdir('/proc/self/fd/%d'%target): refuse("目标目录非空，请先保留其中的数据或改用空目录")
        tree = lib.open_tree(source,b'',0x1000|1|os.O_CLOEXEC) # AT_EMPTY_PATH | OPEN_TREE_CLONE
        check(tree)
    # MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV, plus explicitly requested mode.
    attrs = (ctypes.c_uint64*4)(6|int(ro),int(not ro),0,0)
    check(lib.mount_setattr(tree,b'',0x1000,ctypes.byref(attrs),ctypes.sizeof(attrs)))
    if not attached:
        check(lib.move_mount(tree,b'',target,b'',0x04|0x40)) # both paths by fd
    target = open_dir(dst)
    if len(table().get(dst,[]))!=1 or not same(source,target) or readonly(target)!=ro:
        refuse("映射来源或权限复核失败")
    mounted(target)
`

const guestMountInvoke = `
try:
    run()
except AttributeError:
    refuse("此 Linux 环境缺少安全挂载接口，请更新 WSL 和 Linux 运行环境")
except OSError as e:
    refuse("目录不可用或含链接，请核对路径及权限 (Linux %s)"%e.errno)
`

const guestMountProgram = guestMountHelpers + `
def mounted(target):
    done('mounted')
` + guestMountInvoke

func guestMountScript(op, src, dst string, ro bool) string {
	return guestMountScriptTagged(op, src, dst, ro, "")
}

func guestMountScriptTagged(op, src, dst string, ro bool, tag string) string {
	mode := "rw"
	program := guestMountProgram
	if ro {
		mode = "ro"
	}
	if tag != "" {
		mode += " " + shQuote(tag)
		if limaARMGuest && op != "remove" {
			program = limaArmMountProgram(os.Getuid())
		}
	}
	// A short-lived wsl.exe process may have its own private mount namespace.
	// Apply, inspect and revoke in the distribution's persistent systemd namespace.
	return "test -r /proc/1/ns/mnt && test -x /usr/bin/nsenter || { echo '挂载命名空间不可用'; exit 1; }\n" +
		"exec /usr/bin/nsenter --target 1 --mount -- /usr/bin/python3 -I -S -B - " + shQuote(op) + " " + shQuote(src) + " " + shQuote(dst) + " " + mode + " <<'LEE_MOUNT'\n" + program + "\nLEE_MOUNT\n"
}

func (s *Service) guestMount(ctx context.Context, sb *Sandbox, m DirMount, op string) (bool, error) {
	target, err := normalizeGuestMountPath(m.GuestPath)
	if err != nil || target != m.GuestPath {
		return false, errors.New("映射目标路径无效")
	}
	source, err := s.verifiedMountSource(sb.ID, m)
	if err != nil {
		return false, err
	}
	src, err := wslPath(source)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var tag string
	if usesLima {
		if _, err := s.runtime.limaPlacement(sb); err != nil {
			return false, err
		}
		tag = limaMountTag(source, src)
	}
	script := guestMountScriptTagged(op, src, target, m.ReadOnly, tag)
	var out string
	if s.runtime.rootExecFn != nil && s.runtime.guestContextFn == nil {
		out, err = s.runtime.RootExec(sb, script)
	} else {
		out, err = s.runtime.RootExecContext(ctx, sb, script)
	}
	out = strings.TrimSpace(out)
	if err != nil {
		return false, fmt.Errorf("映射 %s 失败：%s (%w)", target, out, err)
	}
	if op == "remove" && out == "removed" || op == "check" && out == "missing" {
		return false, nil
	}
	if op != "remove" && out == "mounted" {
		if usesLima {
			if _, err := s.verifiedMountSource(sb.ID, m); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	return false, fmt.Errorf("映射 %s 未能复核", target)
}

func (s *Service) mountState(sb *Sandbox, m DirMount) (bool, error) {
	return s.guestMount(context.Background(), sb, m, "check")
}

func (s *Service) mountIsReadOnly(sb *Sandbox, guestPath string) (bool, error) {
	for _, m := range s.loadMounts(sb.ID) {
		if m.GuestPath == guestPath && m.ReadOnly {
			return s.mountState(sb, m)
		}
	}
	return false, errors.New("映射配置已变更")
}

func (s *Service) applyMountsContext(ctx context.Context, sb *Sandbox, mounts []DirMount) {
	for i := range mounts {
		if ctx.Err() != nil {
			return
		}
		m := &mounts[i]
		_, err := s.guestMount(ctx, sb, *m, "ensure")
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			m.Status, m.Detail = "failed", err.Error()
		} else {
			m.Status, m.Detail = "mounted", ""
		}
		old := s.loadMountObservations(sb.ID)[m.GuestPath]
		if old.Status != m.Status || old.Detail != m.Detail || old.ReadOnly != m.ReadOnly || old.RealSource != m.RealSource {
			s.recordMountObservation(sb, *m, m.Status, m.Detail)
		}
	}
}
