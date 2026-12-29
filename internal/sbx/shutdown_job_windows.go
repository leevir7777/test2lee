package sbx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"golang.org/x/sys/windows"
)

// The root inherits a query-only handle across GUI handover. It
// grants observation only. Never terminate an entire job or set kill-on-close:
// the user may also have opened a document viewer via the client.
var jobKernel = windows.NewLazySystemDLL("kernel32.dll")
var openClientJob = jobKernel.NewProc("OpenJobObjectW")
var createClientJob = jobKernel.NewProc("CreateJobObjectW")

func clientJobName(profile string) *uint16 {
	return windows.StringToUTF16Ptr(fmt.Sprintf("Local\\LeeSandbox-%x", sha256.Sum256([]byte(strings.ToLower(filepath.Clean(profile))))))
}

func startManagedClient(cmd *exec.Cmd, profile string) error {
	name := clientJobName(profile)
	raw, _, e := createClientJob.Call(0, uintptr(unsafe.Pointer(name)))
	// An empty job can still have a monitor handle between polls.
	for attempt := 0; raw != 0 && errors.Is(e, windows.ERROR_ALREADY_EXISTS) && attempt < 8; attempt++ {
		ids, err := clientJobMembers(profile)
		if err != nil || len(ids) > 0 {
			break
		}
		windows.CloseHandle(windows.Handle(raw))
		time.Sleep(50 * time.Millisecond)
		raw, _, e = createClientJob.Call(0, uintptr(unsafe.Pointer(name)))
	}
	if raw == 0 {
		return e
	}
	job := windows.Handle(raw)
	defer windows.CloseHandle(job)
	if errors.Is(e, windows.ERROR_ALREADY_EXISTS) {
		return errors.New("此沙箱的客户端进程仍在运行，请完全退出后重试")
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	var witness windows.Handle
	self := windows.CurrentProcess()
	if err := windows.DuplicateHandle(self, job, self, &witness, 4, true, 0); err != nil {
		return err
	}
	defer windows.CloseHandle(witness)
	cmd.SysProcAttr.AdditionalInheritedHandles = append(cmd.SysProcAttr.AdditionalInheritedHandles, syscall.Handle(witness))
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := assignClientJob(job, uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("无法跟踪客户端进程，已取消启动：%w", err)
	}
	watchClientJob(profile, cmd.Process.Pid, processCreationMS(cmd.Process.Pid))
	return nil
}

type clientRoot struct {
	pid  int
	born int64
}

var monitoredClients sync.Map // profile -> clientRoot, only while the original job is held

func (s *Service) resumeClientJobs() {
	if s.Store == nil {
		return
	}
	boxes, err := s.Store.ListSandboxes()
	if err != nil {
		return
	}
	for _, box := range boxes {
		if !exitSandboxID.MatchString(box.ID) {
			continue
		}
		dir := s.Paths.BrowserDir(box.ID)
		if rec, e := s.desktopRestartRecord(box.ID); e == nil {
			watchClientJob(filepath.Join(claudeinject.DefaultManagedDir(dir), "user-data"), rec.PID, rec.CreatedMS)
		}
		if pid, born := browserRecord(dir); pid > 0 && born > 0 && processCreationUnix(pid) == born {
			watchClientJob(dir, pid, liveDesktopStartMS(pid))
		}
	}
}

func watchClientJob(profile string, pid int, born int64) {
	name := clientJobName(profile)
	raw, _, _ := openClientJob.Call(4, 0, uintptr(unsafe.Pointer(name)))
	if raw == 0 {
		return
	}
	ids, err := clientJobMembers(profile)
	root := clientRoot{pid, born}
	if err != nil || born <= 0 || !slices.Contains(ids, pid) || liveDesktopStartMS(pid) != born {
		windows.CloseHandle(windows.Handle(raw))
		return
	}
	if _, loaded := monitoredClients.LoadOrStore(profile, root); loaded {
		windows.CloseHandle(windows.Handle(raw))
		return
	}
	browserObservedImages.Store(root, processExecutablePath(pid))
	go func() {
		defer windows.CloseHandle(windows.Handle(raw))
		defer browserObservedImages.Delete(root)
		defer monitoredClients.CompareAndDelete(profile, root)
		for {
			ids, err := clientJobMembers(profile)
			if err != nil || len(ids) == 0 {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
	}()
}

func assignClientJob(job windows.Handle, pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if err = windows.AssignProcessToJobObject(job, h); err != nil {
		return err
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snapshot)
	var entry windows.ThreadEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Thread32First(snapshot, &entry); err == nil; err = windows.Thread32Next(snapshot, &entry) {
		if entry.OwnerProcessID != pid {
			continue
		}
		th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|windows.THREAD_QUERY_LIMITED_INFORMATION, false, entry.ThreadID)
		if err != nil {
			return err
		}
		defer windows.CloseHandle(th)
		owner, _, _ := jobKernel.NewProc("GetProcessIdOfThread").Call(uintptr(th))
		if owner != uintptr(pid) {
			return errors.New("启动线程已变化")
		}
		count, err := windows.ResumeThread(th)
		if err != nil {
			return err
		}
		if count != 1 {
			return errors.New("启动线程状态异常")
		}
		return nil
	}
	return err
}

func clientJobMembers(profile string) ([]int, error) {
	name := clientJobName(profile)
	raw, _, e := openClientJob.Call(4, 0, uintptr(unsafe.Pointer(name))) // JOB_OBJECT_QUERY
	if raw == 0 {
		if errors.Is(e, windows.ERROR_FILE_NOT_FOUND) {
			return nil, nil
		}
		return nil, e
	}
	h := windows.Handle(raw)
	defer windows.CloseHandle(h)
	var list struct {
		Assigned, Count uint32
		PIDs            [2048]uintptr
	}
	if err := windows.QueryInformationJobObject(h, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&list)), uint32(unsafe.Sizeof(list)), nil); err != nil {
		return nil, err
	}
	if list.Count != list.Assigned || int(list.Count) > len(list.PIDs) {
		return nil, errors.New("无法确认客户端进程列表")
	}
	var ids []int
	for _, pid := range list.PIDs[:list.Count] {
		ids = append(ids, int(pid))
	}
	return ids, nil
}

func waitClientJob(ctx context.Context, profile string) error {
	limit, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		ids, err := clientJobMembers(profile)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return ctx.Err()
		}
		select {
		case <-limit.Done():
			return errors.New("此沙箱的客户端或辅助进程仍在运行，请完全关闭后重试")
		case <-time.After(100 * time.Millisecond):
		}
	}
}
