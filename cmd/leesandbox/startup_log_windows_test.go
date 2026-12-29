package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartupLogProtected(t *testing.T) {
	path := filepath.Join(t.TempDir(), logName)
	const secret = "unique-test-cookie"
	const line = "2026/12/30 10:12:14 leesandbox: starting token=" + secret + "\n"
	f, w, err := openStartupLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if n, err := w.Write([]byte(line)); err != nil || n != len(line) {
		t.Fatal(n, err)
	}
	// Opening the same app again must append, never rotate the primary log.
	second, w2, err := openStartupLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w2.Write([]byte(line)); err != nil {
		t.Fatal(err)
	}
	second.Close()
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte("starting")) {
		t.Fatal("plaintext or inaccessible")
	}
	rows := bytes.Split(bytes.TrimSpace(raw), []byte{'\n'})
	if len(rows) != 2 || bytes.Equal(rows[0], rows[1]) {
		t.Fatal("missing records or deterministic ciphertext")
	}
	for _, r := range rows {
		if !bytes.HasPrefix(r, []byte(startupPrefix)) {
			t.Fatal("unexpected record format")
		}
		blob, e := base64.RawStdEncoding.DecodeString(string(r[len(startupPrefix):]))
		if e != nil {
			t.Fatal(e)
		}
		plain, e := transformStartupRecord(blob, false)
		if e != nil || bytes.Contains(plain, []byte(secret)) || !bytes.Contains(plain, []byte("[REDACTED]")) {
			t.Fatal("decryption or redaction failed")
		}
		blob[len(blob)-3] ^= 0x41
		if _, err := transformStartupRecord(blob, false); err == nil {
			t.Fatal("accepted tampered record")
		}
	}
	preview, err := startupLogPreview(bytes.NewReader(raw))
	if err != nil || strings.Count(preview, "启动工作台") != 2 || strings.Contains(preview, "token") {
		t.Fatal("invalid preview", err)
	}
	if _, err := startupLogPreview(strings.NewReader(line)); err == nil {
		t.Fatal("rendered plaintext")
	}
	if _, err := startupLogPreview(strings.NewReader(startupPrefix + "broken")); err == nil {
		t.Fatal("rendered corrupt record")
	}
}

func TestStartupLogLegacy(t *testing.T) {
	path := filepath.Join(t.TempDir(), logName)
	legacy := []byte("2026/12/28 01:02:03 leesandbox: window open on http://127.0.0.1:50123\n")
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	f, w, err := openStartupLog(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = w.Write([]byte("2026/12/29 02:03:04 leesandbox: starting\n")); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || bytes.Contains(b, []byte("50123")) || !bytes.HasPrefix(b, []byte(startupPrefix)) {
		t.Fatal("legacy log remained clear", err)
	}
	p, err := startupLogPreview(bytes.NewReader(b))
	if err != nil || !strings.Contains(p, "窗口已打开") || !strings.Contains(p, "启动工作台") || strings.Contains(p, "50123") {
		t.Fatal("legacy preview", err)
	}
}

func TestStartupLogRefusesHardLink(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "preserve.txt")
	path := filepath.Join(dir, logName)
	if err := os.WriteFile(old, []byte("leesandbox: retain"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(old, path); err != nil {
		t.Skip("hard links unavailable")
	}
	if f, _, err := openStartupLog(path); !errors.Is(err, os.ErrPermission) {
		if f != nil {
			f.Close()
		}
		t.Fatal("accepted alias", err)
	}
	b, err := os.ReadFile(old)
	if err != nil || string(b) != "leesandbox: retain" {
		t.Fatal("changed unrelated file")
	}
}
