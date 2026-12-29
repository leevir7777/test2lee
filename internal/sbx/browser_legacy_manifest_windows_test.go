package sbx

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Use two real release pairs as inert data. No process, profile, registry or
// network access is needed to check the manifest part of worker migration.
func TestBrowserLegacyManifest48(t *testing.T) {
	source := os.Getenv("LEE_QA_LEGACY48_ROOT")
	if source == "" {
		t.Skip("set LEE_QA_LEGACY48_ROOT to the offline LocalCheck parent directory")
	}
	if !filepath.IsAbs(source) {
		t.Fatal("expected absolute fixture source")
	}
	base := t.TempDir()
	const gui, cli = "LeeSandbox.exe", "sandbox.exe"
	type release struct {
		dir string
		raw []byte
		m   updateReleaseManifest
	}
	write := func(path string, data []byte) {
		t.Helper()
		if rel, err := filepath.Rel(base, path); err != nil || !filepath.IsLocal(rel) {
			t.Fatal("refusing to write outside the temporary fixture")
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	stage := func(prefix, version, digest string) release {
		t.Helper()
		name := "LocalCheck-" + prefix
		r := release{dir: filepath.Join(base, name)}
		if err := os.Mkdir(r.dir, 0700); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{updateManifestName, gui, cli} {
			path := filepath.Join(source, name, file)
			if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() || st.Size() > 32<<20 {
				t.Fatalf("unexpected fixture %s/%s: %v", name, file, err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if file == updateManifestName {
				r.raw = data
				if fmt.Sprintf("%x", sha256.Sum256(data)) != digest || json.Unmarshal(data, &r.m) != nil ||
					r.m.Version != version || len(r.m.GitCommit) != 40 || r.m.GitCommit[:10] != prefix {
					t.Fatalf("unrecognized %s fixture manifest", name)
				}
			}
			write(filepath.Join(r.dir, file), data)
		}
		return r
	}
	old := stage("634eea6e8e", "0.2.34-test.43", "a89d0dc53c8f53071103e6448641463d0a5aaf30ad900a6facfbd72bac7d79e9")
	cur := stage("911fcf1eab", "0.2.34-test.47", "ebf308ccf86dda9ad09a5bceb8364efb4b392ddfcd4cb77821ce699904a59321")
	beforeVersion, beforeCommit := BuildVersion, BuildCommit
	t.Cleanup(func() { BuildVersion, BuildCommit = beforeVersion, beforeCommit })
	BuildVersion, BuildCommit = cur.m.Version, cur.m.GitCommit
	self, worker := filepath.Join(cur.dir, gui), filepath.Join(old.dir, cli)
	check := func(label, here, there string, want bool) {
		t.Helper()
		if got := compatiblePriorWorker(here, there); got != want {
			t.Fatalf("%s: compatible=%t want=%t", label, got, want)
		}
		t.Logf("%s: compatible=%t", label, want)
	}
	for _, here := range []string{gui, cli} {
		for _, there := range []string{gui, cli} {
			check(here+" with prior "+there, filepath.Join(cur.dir, here), filepath.Join(old.dir, there), true)
		}
	}
	check("same install", self, filepath.Join(cur.dir, cli), false)
	check("relative worker", self, cli, false)
	check("foreign current role", filepath.Join(cur.dir, "other.exe"), worker, false)
	check("foreign worker role", self, filepath.Join(old.dir, "other.exe"), false)
	move := func(from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(base, "different-parent")
	if err := os.Mkdir(other, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{filepath.Join(other, filepath.Base(old.dir)), filepath.Join(base, "LocalCheck-0000000000")} {
		move(old.dir, name)
		check("wrong worker parent or release directory", self, filepath.Join(name, cli), false)
		move(name, old.dir)
	}
	wrong := filepath.Join(base, "LocalCheck-1111111111")
	move(cur.dir, wrong)
	check("wrong current directory", filepath.Join(wrong, gui), worker, false)
	move(wrong, cur.dir)

	// A byte-different but semantically identical, internally consistent
	// release manifest must not establish its own provenance.
	oldPath, curPath := filepath.Join(old.dir, updateManifestName), filepath.Join(cur.dir, updateManifestName)
	write(oldPath, append([]byte(" "), old.raw...))
	check("self-reported unpinned manifest", self, worker, false)
	write(oldPath, old.raw)
	for _, r := range []release{old, cur} {
		for _, name := range []string{gui, cli} {
			path := filepath.Join(r.dir, name)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			data[len(data)-1] ^= 1
			write(path, data)
			check("changed "+r.m.Version+" "+name, self, worker, false)
			data[len(data)-1] ^= 1
			write(path, data)
		}
	}
	manifest := func(m updateReleaseManifest) {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		write(curPath, raw)
	}
	// Keep both file hashes and lengths accurate, but give the GUI the CLI
	// name and vice versa. The embedded Go main-package roles still matter.
	swap := func() {
		standby, peer := filepath.Join(cur.dir, "exchange.tmp"), filepath.Join(cur.dir, cli)
		move(self, standby)
		move(peer, self)
		move(standby, peer)
	}
	swap()
	reversed := cur.m
	reversed.Files = append([]updateManifestFile(nil), cur.m.Files...)
	for i, file := range reversed.Files {
		if file.Path == gui || file.Path == cli {
			sum, size, err := hashFileWithSize(filepath.Join(cur.dir, file.Path))
			if err != nil {
				t.Fatal(err)
			}
			reversed.Files[i].SHA256, reversed.Files[i].Size = sum, size
		}
	}
	manifest(reversed)
	check("swapped roles with matching file digests", self, worker, false)
	swap()
	for _, v := range []string{old.m.Version, "0.2.34-test.42", "0.2.34", "0.2.34-test.beta", "0.2.34-test.47.1", "0.2.35-test.48"} {
		m := cur.m
		m.Version, BuildVersion = v, v
		manifest(m)
		check("current version "+v, self, worker, false)
	}
	write(curPath, cur.raw)
	BuildVersion = cur.m.Version
	for _, commit := range []string{cur.m.GitCommit[:10], cur.m.GitCommit[:10] + strings.Repeat("x", 30), cur.m.GitCommit[:10] + strings.Repeat("a", 30)} {
		BuildCommit = commit
		m := cur.m
		if strings.Contains(commit, "x") || len(commit) < 40 {
			m.GitCommit = commit
		}
		manifest(m)
		check("bad current build commit", self, worker, false)
	}
	write(curPath, cur.raw)
	BuildVersion, BuildCommit = old.m.Version, old.m.GitCommit
	check("real downgrade", worker, self, false)
	BuildVersion, BuildCommit = cur.m.Version, cur.m.GitCommit
	check("restored fixtures", self, worker, true)
}
