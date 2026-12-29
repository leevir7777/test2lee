//go:build windows

package main

import (
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestWebView2Registered(t *testing.T) {
	const machine32 = 2 // index of the 32-bit machine view in webView2RuntimeKeys
	cases := map[string]struct {
		recorded int // index of the key that holds the version, -1 for none
		pv       string
		want     bool
	}{
		"recorded for the user":            {0, "131.0.2903.86", true},
		"recorded for the machine":         {1, "120.0.2210.61", true},
		"recorded in the 32-bit view only": {machine32, "131.0.2903.86", true},
		"placeholder version":              {1, "0.0.0.0", false},
		"empty version":                    {machine32, "", false},
		"not recorded":                     {-1, "", false},
	}
	for name, c := range cases {
		got := webView2Registered(func(root registry.Key, path string) (string, bool) {
			for i, key := range webView2RuntimeKeys {
				if key.key == root && key.path == path && i == c.recorded {
					return c.pv, true
				}
			}
			return "", false
		})
		if got != c.want {
			t.Errorf("%s: registered = %v, want %v", name, got, c.want)
		}
	}
}

func TestWebView2RuntimeKeysAreWellFormed(t *testing.T) {
	const client = `Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`
	want := []struct {
		key  registry.Key
		path string
	}{
		{registry.CURRENT_USER, `Software\` + client},
		{registry.LOCAL_MACHINE, `Software\` + client},
		{registry.LOCAL_MACHINE, `Software\WOW6432Node\` + client},
	}
	for i, key := range webView2RuntimeKeys {
		if key.key != want[i].key || key.path != want[i].path {
			t.Errorf("key %d = %d, %s; want %d, %s", i, key.key, key.path, want[i].key, want[i].path)
		}
	}
}
