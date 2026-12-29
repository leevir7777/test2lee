package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetworkNoticeBinding(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "binding.json")
	dir := `C:\Users\测试\Lee Sandbox`
	sid := "S-1-5-21-1-2-3-1001"
	if networkNoticeMatches(root, dir, sid) {
		t.Fatal("notice for absent binding")
	}
	for _, tc := range []struct {
		json string
		want bool
	}{
		{`{"SID":"S-1-5-21-1-2-3-1001","Workbench":"C:\\Users\\测试\\Lee Sandbox\\LeeSandbox.exe","Digest":"previous"}`, true},
		{`{"SID":"S-1-5-21-1-2-3-1001","Workbench":"c:\\users\\测试\\lee sandbox\\leesandbox.exe"}`, true},
		{`{"SID":"S-1-5-21-1-2-3-1002","Workbench":"C:\\Users\\测试\\Lee Sandbox\\LeeSandbox.exe"}`, false},
		{`{"SID":"S-1-5-21-1-2-3-1001","Workbench":"C:\\Users\\测试\\Lee Sandbox 2\\LeeSandbox.exe"}`, false},
		{`{"SID":"S-1-5-21-1-2-3-1001",`, false},
		{strings.Repeat(" ", 16385) + "{}", false},
	} {
		if err := os.WriteFile(file, []byte(tc.json), 0600); err != nil {
			t.Fatal(err)
		}
		if networkNoticeMatches(root, dir, sid) != tc.want {
			t.Fatalf("incorrect advisory for %.120q", tc.json)
		}
	}
}
