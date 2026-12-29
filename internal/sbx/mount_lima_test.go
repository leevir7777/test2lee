package sbx

import (
	"strings"
	"testing"
)

func TestLimaSharePath(t *testing.T) {
	const base = "/Users/test"
	const project = base + "/样例 项目"
	a, err := limaPathUnder(project, base)
	b, err2 := limaPathUnder(project+"2", base)
	if err != nil || err2 != nil || a == b || !strings.HasPrefix(a, "/mnt/lee/") || len(a) != len("/mnt/lee/")+32 {
		t.Fatal("mount alias")
	}
	for _, dir := range []string{"/", base, base + "2/demo", project + "/../secrets", base + "/Library/Keychains", base + "/.ssh", project + "/.git", project + "/{{.User}}", project + "\n", project + "//a", "relative"} {
		if _, e := limaPathUnder(dir, base); e == nil {
			t.Error(dir)
		}
	}
}
