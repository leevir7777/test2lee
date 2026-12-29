//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/jchv/go-webview2"
	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// Affect only this host and its own descendants. Never change system policy.
func clearWebViewOverrides() error {
	for _, k := range []string{
		"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
		"WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER", "WEBVIEW2_USER_DATA_FOLDER",
		"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "WEBVIEW2_CHANNEL_SEARCH_KIND",
		"WEBVIEW2_RELEASE_CHANNELS", "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
	} {
		if err := os.Unsetenv(k); err != nil {
			return err
		}
	}
	return nil
}

func attachWorkbench(w webview2.WebView, srv *sbx.Server, page, profile string) error {
	if page != srv.URL()+"/" || srv.URL() == "" {
		return errors.New("工作台地址无效")
	}
	if err := srv.BindDesktopWebView(profile); err != nil {
		return err
	}
	// Init runs on future navigations too. Only the top-level embedded
	// document at our exact ephemeral address may receive the credential.
	w.Init(fmt.Sprintf(`if (window===window.top && location.href.split("#",1)[0]===%q) {
     Object.defineProperties(window, {alert:{value:()=>{}},prompt:{value:()=>null},confirm:{value:()=>false}});
     Object.defineProperty(window, "__leeDesktopKey", {value:%q});
 }`, page, srv.Token()))
	return nil
}
