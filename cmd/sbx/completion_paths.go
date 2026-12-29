package main

import (
	"fmt"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func safeCompletionValue(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsAny(s, "\u2018\u2019\u201a\u201b\u2028\u2029") && strings.IndexFunc(s, unicode.IsControl) == -1
}

// A host-only option must work with no state database, even on first use.
func completeLocalPaths(args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: sandbox __complete local-dirs [prefix]")
	}
	var prefix string
	if len(args) == 1 {
		prefix = args[0]
	}
	for _, dir := range localCompletionPaths(prefix, nil) {
		fmt.Println(dir)
	}
	return nil
}

// Only emit complete, usable guest paths. Host paths are a lookup key,
// never a working directory that could escape the selected workspace.
func completionDirectories(svc *sbx.Service, id, prefix string) []string {
	if !safeCompletionValue(prefix) || strings.HasPrefix(prefix, "//") || strings.HasPrefix(prefix, "\\") {
		return nil
	}
	var results []string
	seen := map[string]bool{}
	add := func(dir string) {
		if !seen[dir] && safeCompletionValue(dir) && path.Clean(dir) == dir &&
			(dir == "/workspace" || strings.HasPrefix(dir, "/workspace/")) {
			results = append(results, dir)
			seen[dir] = true
		}
	}
	match := func(dir string) {
		if strings.HasPrefix(dir, prefix) || (!strings.HasPrefix(prefix, "/") &&
			(strings.HasPrefix(path.Base(dir), prefix) || strings.HasPrefix(strings.TrimPrefix(dir, "/workspace/"), prefix))) {
			add(dir)
		}
	}
	match("/workspace")
	match("/workspace/projects")
	if id == "" {
		return results
	}
	for _, p := range svc.CompletionProjects(id) {
		match(p.GuestPath)
	}
	mappings := svc.CompletionMappings(id)
	for _, m := range mappings {
		match(m.GuestPath)
	}
	if len(mappings) == 0 || strings.HasPrefix(prefix, "/") {
		return results
	}
	// Do not read a host directory unless the user is completing inside a
	// mapped root or the immediate parent of such a root. Never enumerate a
	// path taken from the state database.
	for _, dir := range localCompletionPaths(prefix, mappings) {
		for _, m := range mappings {
			if rel, err := filepath.Rel(m.HostPath, dir); err == nil && filepath.IsLocal(rel) {
				add(path.Join(m.GuestPath, filepath.ToSlash(rel)))
			}
		}
	}
	return results
}

func localCompletionPaths(prefix string, mappings []sbx.DirMount) []string {
	dir, leaf, ok := localCompletionPrefix(prefix)
	if !ok {
		return nil
	}
	if mappings != nil {
		eligible := false
		for _, m := range mappings {
			rel, err := filepath.Rel(m.HostPath, dir)
			if err == nil && (filepath.IsLocal(rel) || rel == "..") {
				eligible = true
				break
			}
		}
		if !eligible {
			return nil
		}
	}
	items := localCompletionChildren(dir, leaf)
	sort.Strings(items)
	return items
}
