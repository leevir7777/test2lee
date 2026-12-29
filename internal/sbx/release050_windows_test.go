package sbx

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func TestRelease050Google(t *testing.T) {
	args := append([]string{"--remote-debugging-pipe", "--disable-sync", "--proxy-server=socks5://127.0.0.1:60001", "--user-data-dir=C:\\Test"}, LaunchURLs...)
	if !slices.Equal(accountStartPages(t.Context(), args), args) {
		t.Fatal("modified ordinary launch")
	}
	for _, page := range []string{googleAccountPage, "https://bad.invalid"} {
		if slices.Contains(args, page) {
			t.Fatal("unexpected ordinary destination")
		}
	}
	next := accountStartPages(context.WithValue(t.Context(), googleAccountIntent{}, true), args)
	if !slices.Equal(next, append(slices.Clone(args[:4]), googleAccountPage)) || !safeBrowserStartPage(googleAccountPage) {
		t.Fatal("google intent")
	}
}
func running050(t *testing.T, env string) (context.Context, string) {
	t.Helper()
	distro := os.Getenv(env)
	if distro == "" {
		t.Skip("opt-in against a running local test sandbox")
	}
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Second)
	t.Cleanup(stop)
	all, e := wsl2.RunningContext(ctx)
	if e != nil || !strings.HasPrefix(distro, "lee-sandbox-sbx-") || !slices.Contains(all, distro) {
		t.Fatal("test guest is unavailable")
	}
	return ctx, distro
}

func TestRelease050LocalMCPWSL(t *testing.T) {
	ctx, distro := running050(t, "LEE_REAL_MCP_GUEST")
	lifetime, cancel := context.WithCancel(ctx)
	defer cancel()
	b := &mcpLocalSession{service: &Service{}, ctx: lifetime, cancel: cancel}
	path, e := b.startRelay(ctx, distro)
	if e != nil {
		t.Fatal(e)
	}
	if !mcpConfigPath.MatchString(path) {
		t.Fatal("unexpected path")
	}
	// Exercise the actual guest-side stdio client, validate the config before
	// using its known client script. Never load a user's configured servers.
	script := "import json,os,sys,stat,subprocess,time\n" + mcpTestClient
	client := strings.Split(strings.Split(mcpRelay, "client = \"\"\"")[1], "\"\"\"")[0]
	cmd, e := wsl2.NewCommandContext(ctx, "-d", distro, "--cd", "/", "-u", WorkspaceUser, "--exec", "/usr/bin/python3", "-I", "-S", "-u", "-c", script, path, client)
	if e != nil {
		t.Fatal(e)
	}
	out, e := cmd.CombinedOutput()
	if e != nil || !strings.Contains(string(out), "verified 24") {
		t.Fatalf("guest relay %v %.600s", e, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}

const mcpTestClient = `
path=sys.argv[1]
assert not os.stat(path).st_mode&0o077
cfg=json.load(open(path))["mcpServers"]["lee-project"]
assert cfg["command"]=="/usr/bin/python3"
assert cfg["args"]==["-I","-S","-u","-c",sys.argv[2],os.path.dirname(path)+"/session.sock"]
p=subprocess.Popen([cfg["command"]]+cfg["args"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
def send(method,params,i=None):
    r={"jsonrpc":"2.0","method":method,"params":params}
    if i:r["id"]=i
    p.stdin.write(json.dumps(r)+"\n")
    p.stdin.flush()
    if i:
        result=json.loads(p.stdout.readline())
        assert result["id"]==i, result.keys()
        return result["result"]
info=send("initialize",{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"qa","version":"1"}},1)
assert info["serverInfo"]["name"]=="Lee Sandbox"
send("notifications/initialized",{})
tools=send("tools/list",{},2)["tools"]
names=set(t["name"] for t in tools)
assert {"host_run","host_stat","host_read_file","host_project_context"} <= names and len(names)==24, names
r=send("tools/call",{"name":"host_get_context","arguments":{}},3)
assert r["isError"]
p.stdin.close()
assert p.wait(timeout=5)==0
for i in range(100):
    if not os.path.exists(os.path.dirname(path)):break
    time.sleep(.05)
assert not os.path.exists(os.path.dirname(path))
print("verified 24 MCP tool descriptors, rejected unauthorized request, relay removed")
`

func TestRelease050WSLMapping(t *testing.T) {
	ctx, name := running050(t, "LEE_REAL_TEMP_MOUNT_GUEST")
	folder := filepath.Join(t.TempDir(), "demo 项目")
	if e := os.Mkdir(folder, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(folder, "sample.txt"), []byte("hello"), 0600); e != nil {
		t.Fatal(e)
	}
	src, e := wslPath(folder)
	if e != nil {
		t.Fatal(e)
	}
	dst := "/workspace/lee-qa-" + randomHex(16)
	run := func(user, script string) (string, error) {
		c, e := wsl2.NewCommandContext(ctx, "-d", name, "--cd", "/", "-u", user, "--exec", "/bin/bash", "--noprofile", "--norc", "-s")
		if e != nil {
			return "", e
		}
		c.Stdin = strings.NewReader(script + "\n")
		b, e := c.CombinedOutput()
		return strings.TrimSpace(string(b)), e
	}
	step := func(op string, ro bool, want string) {
		t.Helper()
		out, e := run("root", guestMountScript(op, src, dst, ro))
		if e != nil || out != want {
			t.Fatalf("%s %v: %.400s %v", op, ro, out, e)
		}
		t.Logf("%s ro=%v %s", op, ro, out)
	}
	if out, e := run("root", "mkdir -- "+dst); e != nil {
		t.Fatal(out, e)
	}
	defer func() {
		if out, e := run("root", guestMountScript("remove", src, dst, true)); e != nil {
			t.Error("release temp bind", dst, out, e)
		}
		if out, e := run("root", "rmdir -- "+dst); e != nil {
			t.Error("release empty directory", dst, out, e)
		}
	}()
	step("check", true, "missing")
	step("ensure", true, "mounted")
	step("check", true, "mounted")
	if out, e := run("workspace", "test \"$(cat "+dst+"/sample.txt)\" = hello && ! touch "+dst+"/refused.txt"); e != nil {
		t.Fatalf("guest read or readonly check %.400s %v", out, e)
	}
	if _, e := os.Stat(filepath.Join(folder, "refused.txt")); !os.IsNotExist(e) {
		t.Fatal("read-only not enforced")
	}
	step("remove", true, "removed")
	step("check", true, "missing")
	step("ensure", true, "mounted")
	step("ensure", false, "mounted")
	if out, e := run("workspace", "printf worked > "+dst+"/write.txt"); e != nil {
		t.Fatal(out, e)
	}
	if b, e := os.ReadFile(filepath.Join(folder, "write.txt")); e != nil || string(b) != "worked" {
		t.Fatal("write not visible on host")
	}
	step("ensure", true, "mounted")
	step("check", true, "mounted")
	step("remove", true, "removed")
	step("check", true, "missing")
}
