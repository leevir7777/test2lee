//go:build windows

package main

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jchv/go-webview2"
	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

type gateBackend struct {
	sbx.Backend
	ack chan struct{}
}

func (*gateBackend) List() ([]*sbx.Sandbox, error) {
	return []*sbx.Sandbox{{ID: "probe", Name: "probe"}}, nil
}
func (b *gateBackend) Start(ctx context.Context, _ string, log func(string)) error {
	log("gate-stream-begin")
	select {
	case <-b.ack:
	case <-time.After(5 * time.Second):
		return context.DeadlineExceeded
	case <-ctx.Done():
		return ctx.Err()
	}
	for i := 0; i < 128; i++ {
		log(strings.Repeat("a", 1024))
	}
	return nil
}
func (*gateBackend) OpenBrowser(context.Context, string, func(string)) (sbx.Ports, error) {
	return sbx.Ports{}, nil
}

// Opt-in because this opens an actual temporary WebView2. No DB, WSL,
// production browser, routes or machine settings are used.
func TestDesktopGateNative(t *testing.T) {
	if os.Getenv("LEE_NATIVE_GATE_TEST") != "1" {
		t.Skip("requires a local interactive desktop")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	root := t.TempDir()
	profile := filepath.Join(root, "web view")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	backend := &gateBackend{ack: make(chan struct{}, 1)}
	srv, focus := sbx.NewDesktopServer(backend)
	srv.SetReadyIdentity(ln.Addr().(*net.TCPAddr).Port, "")
	page := srv.PageURL()
	if strings.Contains(page, "#") || focus == srv.Token() {
		t.Fatal("leaked API credential")
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()
	if err := clearWebViewOverrides(); err != nil {
		t.Fatal(err)
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{DataPath: profile, WindowOptions: webview2.WindowOptions{Title: "Lee Sandbox 本机窗口隔离测试", Width: 500, Height: 300}})
	if w == nil {
		t.Fatal("WebView2 unavailable")
	}
	defer func() {
		// The WebView2 processes release their profile asynchronously.
		for i := 0; i < 50; i++ {
			if os.RemoveAll(profile) == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	if err := attachWorkbench(w, srv, page, profile); err != nil {
		w.Destroy()
		w.Run()
		t.Fatal(err)
	}
	for _, key := range []string{focus, srv.Token()} {
		req, _ := http.NewRequest("POST", page+"api/sandboxes/probe/start", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Lee-Token", key)
		req.Header.Set("Origin", strings.TrimSuffix(page, "/"))
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		res, e := (&http.Client{Timeout: 4 * time.Second}).Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatal("non-WebView client accepted")
		}
	}
	if err := w.Bind("gateAcknowledge", func() {
		select {
		case backend.ack <- struct{}{}:
		default:
		}
	}); err != nil {
		t.Fatal(err)
	}
	result := make(chan string, 1)
	if err := w.Bind("gateTestDone", func(msg string) {
		select {
		case result <- msg:
		default:
		}
		w.Destroy()
	}); err != nil {
		t.Fatal(err)
	}
	w.Init(`(() => {
   const realFetch=window.fetch.bind(window);
   window.fetch=(u,p)=>u==="/api/sandboxes/probe/start"?realFetch(u,p):Promise.resolve(new Response("{}",{status:503}));
   addEventListener("DOMContentLoaded",async()=>{
      try{
       if (location.hash || typeof apiHeaders!=="function" || !apiHeaders()["X-Lee-Token"]) return gateTestDone("bootstrap failed");
       const res=await fetch("/api/sandboxes/probe/start",{method:"POST",headers:apiHeaders({"Content-Type":"application/json"}),body:"{}"});
       const reader=res.body.getReader(), utf8=new TextDecoder();
       const first=await reader.read();
       let text=utf8.decode(first.value);
       if (!text.includes("gate-stream-begin")) return gateTestDone("missing streaming header");
       await gateAcknowledge();
       for (;;) {const next=await reader.read(); if(next.done) break; text+=utf8.decode(next.value);}
       if (text.length<131072) return gateTestDone("stream incomplete");
       gateTestDone(res.ok && text.includes('"browser_opened":true') && !text.includes("debug_port")?"ok":"dispatch failed "+res.status);
      } catch(e){gateTestDone("request failed")}
   });
 })()`)
	timer := time.AfterFunc(16*time.Second, func() { w.Destroy() })
	defer timer.Stop()
	w.Navigate(page)
	w.Run()
	select {
	case msg := <-result:
		if msg != "ok" {
			t.Fatal(msg)
		}
	default:
		t.Fatal("window did not complete")
	}
}
