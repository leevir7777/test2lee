package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"golang.org/x/sys/windows"
)

const startupPrefix = "LeeLog1:"
const startupDiskLimit = 4 * logMaxSize

// A DPAPI record is bound to the current Windows user. Separate entropy
// prevents accepting protected login data as a startup log. Never retry
// with machine-wide scope or a plaintext sink.
func transformStartupRecord(b []byte, protect bool) ([]byte, error) {
	if len(b) == 0 || len(b) > startupDiskLimit {
		return nil, os.ErrInvalid
	}
	domain := []byte("Lee Sandbox desktop startup log v1")
	salt := windows.DataBlob{Size: uint32(len(domain)), Data: &domain[0]}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	var err error
	if protect {
		err = windows.CryptProtectData(&in, nil, &salt, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, &salt, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	value := unsafe.Slice(out.Data, out.Size)
	defer clear(value)
	return bytes.Clone(value), nil
}

type startupLogWriter struct{ file io.Writer }

func (w startupLogWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	clean := []byte(sbx.CleanStartupMessage(string(p)))
	defer clear(clean)
	if err := writeStartupRecord(w.file, clean); err != nil {
		return 0, err
	}
	return len(p), nil
}

func writeStartupRecord(file io.Writer, clean []byte) error {
	blob, err := transformStartupRecord(clean, true)
	if err != nil {
		return err
	}
	record := base64.RawStdEncoding.AppendEncode([]byte(startupPrefix), blob)
	n, err := file.Write(append(record, '\n'))
	if err == nil && n != len(record)+1 {
		return io.ErrShortWrite
	}
	return err
}

func openStartupLog(path string) (*os.File, io.Writer, error) {
	f, err := sbx.OpenStartupLogFile(path, true)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if info.Size() > 0 {
		var head [len(startupPrefix)]byte
		n, e := f.ReadAt(head[:], 0)
		if e != nil && !errors.Is(e, io.EOF) {
			f.Close()
			return nil, nil, e
		}
		legacy := string(head[:n]) != startupPrefix
		if legacy || info.Size() > startupDiskLimit {
			// Never truncate an unverified path or replace the old file
			// before its protected replacement is completely persisted.
			if err := rotateStartupLog(f, info, legacy); err != nil {
				return nil, nil, err
			}
			f, err = sbx.OpenStartupLogFile(path, true)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return f, startupLogWriter{f}, nil
}

func rotateStartupLog(f *os.File, info os.FileInfo, legacy bool) error {
	defer f.Close()
	tmp, err := os.CreateTemp(filepath.Dir(f.Name()), ".lee-log-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	// The old plaintext logger already rotated at 1 MiB. Keep its
	// retained history as one protected, credential-filtered record.
	if legacy && info.Size() <= logMaxSize {
		raw := make([]byte, int(info.Size()))
		defer clear(raw)
		if _, err = f.ReadAt(raw, 0); err != nil {
			return err
		}
		if !bytes.Contains(raw, []byte("leesandbox:")) {
			return os.ErrInvalid
		}
		var clean []byte
		for line := range bytes.SplitSeq(raw, []byte{'\n'}) {
			clean = append(clean, sbx.CleanStartupMessage(string(line))...)
			clean = append(clean, '\n')
		}
		defer clear(clean)
		if err = writeStartupRecord(tmp, clean); err != nil {
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	current, err := os.Lstat(f.Name())
	if err != nil || !os.SameFile(info, current) || current.Size() != info.Size() {
		return os.ErrPermission
	}
	return os.Rename(tmp.Name(), f.Name())
}

func startupLogHint(sbx.Paths) string {
	return "使用当前 Windows 账户运行 LeeSandbox.exe --show-startup-log 查看启动摘要。"
}

func startupLogPreview(file io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(file, startupDiskLimit+1))
	if err != nil || len(b) > startupDiskLimit {
		return "", os.ErrInvalid
	}
	lines := bytes.Split(bytes.TrimSuffix(b, []byte{'\n'}), []byte{'\n'})
	var events []string
	for _, line := range lines[max(0, len(lines)-32):] {
		text, ok := bytes.CutPrefix(line, []byte(startupPrefix))
		if !ok {
			return "", os.ErrInvalid
		}
		blob, err := base64.RawStdEncoding.Strict().DecodeString(string(text))
		if err != nil {
			return "", os.ErrInvalid
		}
		cleartext, err := transformStartupRecord(blob, false)
		if err != nil {
			return "", err
		}
		for row := range bytes.SplitSeq(cleartext, []byte{'\n'}) {
			if event := startupEvent(string(row)); event != "" {
				events = append(events, event)
			}
		}
		clear(cleartext)
	}
	if len(events) == 0 {
		return "", os.ErrNotExist
	}
	return strings.Join(events[max(0, len(events)-16):], "\r\n"), nil
}

func showStartupLog() error {
	title, _ := windows.UTF16PtrFromString("Lee Sandbox · 启动摘要")
	question, _ := windows.UTF16PtrFromString("查看当前 Windows 账户最近的启动和退出记录？仅在本机显示，不导出文件。")
	answer, err := windows.MessageBox(0, question, title, windows.MB_YESNO|windows.MB_DEFBUTTON2|windows.MB_ICONQUESTION)
	if err != nil || answer != 6 {
		return err
	}
	p, err := sbx.DefaultPaths()
	var preview string
	if err == nil {
		var f *os.File
		f, err = sbx.OpenStartupLogFile(logPath(p), false)
		if err == nil {
			preview, err = startupLogPreview(f)
			f.Close()
		}
	}
	if err != nil {
		preview = "未找到可由当前 Windows 账户读取的启动记录，或记录已损坏。"
	}
	text, _ := windows.UTF16PtrFromString(preview)
	_, _ = windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONINFORMATION)
	return err
}
