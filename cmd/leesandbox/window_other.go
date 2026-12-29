//go:build !windows && (!darwin || !cgo)

package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// Targets without a native host must never fall back to a regular browser.
func showWindow(url string, focus <-chan struct{}, paths sbx.Paths, svc *sbx.Service, srv *sbx.Server) error {
	return fmt.Errorf("leesandbox: use the Windows or macOS desktop build with a native web view")
}

// report writes a startup failure to standard error.
func report(err error) {
	fmt.Fprintln(os.Stderr, err)
}

var errNoWebView2 = errors.New("WebView2 is Windows-only")

func showVersionNotice(string) {}
