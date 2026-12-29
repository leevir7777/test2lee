package sbx

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Bookmark is one entry in a sandbox browser profile.
type Bookmark struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Folder    string `json:"folder,omitempty"`
	DateAdded string `json:"date_added,omitempty"`
	// Root is the canonical Chrome root id: bookmark_bar | other | synced.
	// Empty means an external/legacy HTML import whose root was not carried
	// and is resolved by the existing label/default convention.
	Root string `json:"root,omitempty"`
	// GUID preserves the original Chrome node GUID on export/import. New
	// bookmarks get a unique GUID when the source does not carry one.
	GUID string `json:"guid,omitempty"`
	// segments holds the raw (unescaped) folder names the parser walked. It
	// is not serialized: Folder is the display/export path, while import
	// dedupe and folder matching need the real names (a folder literally
	// containing '/' must not be split or escaped into a new folder).
	segments []string
}

// BookmarksReport lists a profile's bookmarks.
type BookmarksReport struct {
	SandboxID string `json:"sandbox_id"`
	Profile   string `json:"profile"`
	Available bool   `json:"available"`
	// Source distinguishes a real empty profile from a missing file, a
	// read-only recovery view of Bookmarks.bak, or a failed read.
	Source string `json:"source"`
	Count  int    `json:"count"`
	// Import-only counters. Added is the number written; Duplicates skipped
	// by GUID/dedupe key; Failed counts per-item failures (a parse/IO error
	// aborts the whole import and is returned as an error instead).
	Added      int        `json:"added,omitempty"`
	Duplicates int        `json:"duplicates,omitempty"`
	Failed     int        `json:"failed,omitempty"`
	Bookmarks  []Bookmark `json:"bookmarks"`
	Backups    []string   `json:"backups"`
	Message    string     `json:"message,omitempty"`
}

func (s *Service) bookmarkFile(sandboxID string) string {
	return filepath.Join(browserProfileDir(s.Paths, sandboxID), "Default", "Bookmarks")
}

func (s *Service) bookmarkBackupDir(sandboxID string) string {
	return filepath.Join(s.Paths.Roaming, "bookmarks", sandboxID)
}

func joinPath(base, seg string) string {
	seg = strings.TrimSpace(strings.ReplaceAll(seg, "/", "／"))
	if seg == "" {
		return base
	}
	if base == "" {
		return seg
	}
	return base + "/" + seg
}

// joinFolderPath builds the display path from real folder segments, escaping
// any literal '/' inside a segment so the path stays segment-structured.
func joinFolderPath(segs []string) string {
	path := ""
	for _, seg := range segs {
		path = joinPath(path, seg)
	}
	return path
}

// unescapeFolderSeg reverses the display escaping of a single segment. It is
// only a best-effort recovery for paths produced before structured segments
// were retained; a genuine fullwidth slash is indistinguishable from an
// escaped ASCII slash, which is why the import path prefers raw segments.
func unescapeFolderSeg(seg string) string {
	return strings.ReplaceAll(seg, "／", "/")
}

// rootFolderLabels are the known Chrome root labels in the localized JSON
// and the standard English HTML export. They are stripped only from dedupe
// paths (never from folder routing), so an external HTML import without the
// Chinese root layer matches the in-profile JSON annotation.
var rootFolderLabels = map[string]bool{
	"书签栏":              true,
	"其他书签":             true,
	"移动设备书签":           true,
	"bookmarks bar":    true,
	"other bookmarks":  true,
	"mobile bookmarks": true,
}

// normalizeFolderSegs trims segments and drops a leading root label. The
// returned slice uses the real folder names and is the canonical identity
// for URL+folder dedupe.
func normalizeFolderSegs(segs []string) []string {
	out := make([]string, 0, len(segs))
	for i, raw := range segs {
		seg := strings.TrimSpace(raw)
		if seg == "" {
			continue
		}
		if i == 0 && rootFolderLabels[strings.ToLower(seg)] {
			continue
		}
		out = append(out, seg)
	}
	return out
}

// canonicalFolderSegs strips known root labels and canonicalizes the
// fullwidth/ASCII slash escaping of a segment so a legacy stored folder
// ("a／b") and an imported literal-slash folder ("a/b") share one identity.
func canonicalFolderSegs(segs []string) []string {
	norm := normalizeFolderSegs(segs)
	for i, seg := range norm {
		norm[i] = unescapeFolderSeg(seg)
	}
	return norm
}

// canonicalRealSegs trims empty segments and reverses legacy fullwidth-slash
// escaping without stripping a leading root label. It is used when the root is
// known explicitly: a folder genuinely named "书签栏" inside that root must not
// be removed as if it were the Chrome root layer.
func canonicalRealSegs(segs []string) []string {
	out := make([]string, 0, len(segs))
	for _, raw := range segs {
		seg := strings.TrimSpace(raw)
		if seg == "" {
			continue
		}
		out = append(out, unescapeFolderSeg(seg))
	}
	return out
}

// bookmarkDedupeKey is the legacy root-agnostic identity used for external
// HTML imports without a carried root and for backward-compatible tests.
func bookmarkDedupeKey(segs []string, url string) string {
	return bookmarkRootDedupeKey("", segs, url)
}

// bookmarkRootDedupeKey is the structured identity: canonical Chrome root id
// + real folder segments + URL. Two bookmarks with the same folder/URL in
// different roots (bookmark_bar vs other vs synced) get different keys and are
// preserved. The NUL separator cannot occur in a URL/folder name.
func bookmarkRootDedupeKey(rootID string, segs []string, url string) string {
	var canon []string
	if rootID == "" {
		// Unknown/external root: keep the historical root-label stripping so
		// a standard HTML export still matches the in-profile annotation.
		canon = canonicalFolderSegs(segs)
	} else {
		canon = canonicalRealSegs(segs)
	}
	return rootID + "\x00" + strings.Join(canon, "\x00") + "\x00" + url
}

// rootDisplayLabel returns the localized Chrome root label used in the
// human-readable Folder path.
func rootDisplayLabel(rootID string) string {
	switch rootID {
	case "bookmark_bar":
		return "书签栏"
	case "other":
		return "其他书签"
	case "synced":
		return "移动设备书签"
	}
	return ""
}

// canonicalRootID maps localized/English root labels and raw ids to the three
// canonical Chrome root ids. Unknown values return "" (legacy/external).
func canonicalRootID(root string) string {
	switch strings.ToLower(strings.TrimSpace(root)) {
	case "bookmark_bar", "bar", "书签栏", "bookmarks bar":
		return "bookmark_bar"
	case "other", "其他书签", "other bookmarks":
		return "other"
	case "synced", "mobile", "mobile bookmarks", "移动设备书签":
		return "synced"
	}
	return ""
}

// folderNameEqual matches an existing Chrome folder name against an incoming
// segment. The stored name may be the real name (e.g. "a/b") or the legacy
// display-escaped form ("a／b"); compare both raw and escaped forms so an
// import never creates a duplicate fullwidth-slash folder.
func folderNameEqual(existingName, wanted string) bool {
	if existingName == wanted {
		return true
	}
	return escapeFolderSeg(existingName) == escapeFolderSeg(wanted)
}

func escapeFolderSeg(seg string) string {
	return strings.ReplaceAll(seg, "/", "／")
}

// newBookmarkGUID returns a Chrome-style GUID that is unique among the GUIDs
// already present in the profile. Deterministic numeric-id GUIDs are tried
// first; a collision (e.g. a pre-existing non-numeric GUID) falls back to a
// random UUID instead of overwriting an existing node's GUID.
func newBookmarkGUID(nid int, used map[string]bool) string {
	base := fmt.Sprintf("00000000-0000-4000-a000-%012x", nid)
	if !used[strings.ToLower(base)] {
		used[strings.ToLower(base)] = true
		return base
	}
	for attempt := 0; attempt < 16; attempt++ {
		g := randomBookmarkUUID()
		if !used[strings.ToLower(g)] {
			used[strings.ToLower(g)] = true
			return g
		}
	}
	// Extremely unlikely: keep the deterministic form but mark it; Chrome
	// tolerates duplicate GUIDs poorly, so the random fallback is preferred.
	return base
}

func randomBookmarkUUID() string {
	b := make([]byte, 16)
	_, _ = crand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func parseChromeBookmarks(raw []byte) (map[string]any, []Bookmark, error) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, nil, err
	}
	out := []Bookmark{}
	var malformed bool
	var walk func(node map[string]any, rootID string, segs []string)
	walk = func(node map[string]any, rootID string, segs []string) {
		typ, _ := node["type"].(string)
		if typ == "url" {
			u, _ := node["url"].(string)
			n, _ := node["name"].(string)
			da, _ := node["date_added"].(string)
			g, _ := node["guid"].(string)
			if u == "" {
				malformed = true
			} else {
				// Folder is the display path and keeps the localized root
				// label for UI/export compatibility; the structured segments
				// and Root carry the root separately for dedupe. Build the
				// whole path from per-segment values so joining "/" separators
				// are not escaped as literal in-segment slashes.
				folderSegs := segs
				if label := rootDisplayLabel(rootID); label != "" {
					folderSegs = append([]string{label}, segs...)
				}
				folder := joinFolderPath(folderSegs)
				out = append(out, Bookmark{
					Name: n, URL: u, Folder: folder,
					DateAdded: da, Root: rootID, GUID: g, segments: append([]string(nil), segs...),
				})
			}
			return
		}
		children, ok := node["children"].([]any)
		if !ok || typ != "folder" {
			malformed = true
			return
		}
		for _, c := range children {
			if cm, ok := c.(map[string]any); ok {
				next := segs
				if t, _ := cm["type"].(string); t == "folder" {
					if nm, _ := cm["name"].(string); strings.TrimSpace(nm) != "" {
						next = append(append([]string(nil), segs...), nm)
					}
				}
				walk(cm, rootID, next)
			} else {
				malformed = true
			}
		}
	}
	roots, _ := root["roots"].(map[string]any)
	// Walk the three canonical roots with their structured id. The root label
	// is never prepended to folder segments: it is recorded in Root instead.
	found := false
	for _, key := range []string{"bookmark_bar", "other", "synced"} {
		value, present := roots[key]
		if !present {
			continue
		}
		found = true
		node, ok := value.(map[string]any)
		if !ok || node["type"] != "folder" {
			malformed = true
			break
		}
		walk(node, key, nil)
	}
	if !found || malformed {
		return nil, nil, fmt.Errorf("%w: 书签目录结构不完整", ErrInvalid)
	}
	return root, out, nil
}

// GetBookmarks reads the profile's bookmarks. It never reads cookies,
// passwords or login state.
func (s *Service) GetBookmarks(id string) (BookmarksReport, error) {
	sb, err := s.get(id)
	if err != nil {
		return BookmarksReport{}, err
	}
	rep := BookmarksReport{SandboxID: sb.ID, Profile: "Default", Bookmarks: []Bookmark{}, Backups: []string{}}
	if entries, err := os.ReadDir(s.bookmarkBackupDir(sb.ID)); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				rep.Backups = append(rep.Backups, e.Name())
			}
		}
	}
	file := s.bookmarkFile(sb.ID)
	raw, readErr := os.ReadFile(file)
	if readErr == nil {
		if _, list, err := parseChromeBookmarks(raw); err == nil {
			rep.Source, rep.Available = "primary", true
			rep.Bookmarks, rep.Count = list, len(list)
			return rep, nil
		}
	}
	// A backup can be viewed, but must not be mistaken for the current file.
	bak, bakErr := os.ReadFile(file + ".bak")
	if bakErr == nil {
		if _, list, err := parseChromeBookmarks(bak); err == nil {
			rep.Source, rep.Available = "backup", true
			rep.Bookmarks, rep.Count = list, len(list)
			rep.Message = "主书签文件缺失、不可读或无法解析，当前只读显示 Bookmarks.bak 备份内容"
			return rep, nil
		}
	}
	if os.IsNotExist(readErr) && os.IsNotExist(bakErr) {
		rep.Source = "missing"
		rep.Message = "该浏览器配置还没有书签文件（首次打开浏览器后生成）"
	} else {
		rep.Source = "unreadable"
		rep.Message = "书签文件无法读取或解析，已保留原文件和备份"
	}
	return rep, nil
}

// stripLeadingRootLabel removes a synthetic leading root-label segment when
// it matches the declared canonical root. It only applies to paths rebuilt
// from a display Folder (structured segments already exclude the root); a
// genuine subfolder whose name equals a *different* root label is preserved.
func stripLeadingRootLabel(rootID string, segs []string) []string {
	if rootID == "" || len(segs) == 0 {
		return segs
	}
	if canonicalRootID(segs[0]) == rootID {
		return segs[1:]
	}
	return segs
}

// bookmarkSegments returns the real folder segments for an export, preferring
// the structured parser segments and falling back to splitting the display
// path (which is already slash-escaped).
func bookmarkSegments(bm Bookmark) []string {
	if len(bm.segments) > 0 {
		return bm.segments
	}
	segs := []string{}
	for _, s := range strings.Split(bm.Folder, "/") {
		if s = strings.TrimSpace(s); s != "" {
			segs = append(segs, s)
		}
	}
	// Display Folder paths carry the localized root label for explicit-root
	// bookmarks; the root layer is not a real folder segment, so drop it before
	// emitting nested HTML folders (structured paths already excluded it).
	return stripLeadingRootLabel(canonicalRootID(bm.Root), segs)
}

func bookmarkHTML(list []Bookmark) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n<TITLE>Bookmarks</TITLE>\n<H1>Bookmarks</H1>\n")

	// Group by canonical root preserving first-seen order. Bookmarks without
	// a carried root (legacy/external) go into an unmarked block emitted first;
	// explicit roots each carry an app-specific marker comment so an
	// export/import round trip restores bookmark_bar/other/synced instead of
	// collapsing every root into the bar. The marker is an HTML comment and is
	// ignored by standard Netscape/Chrome importers.
	order := []string{}
	groups := map[string][]Bookmark{}
	seenRoot := map[string]bool{}
	for _, bm := range list {
		r := canonicalRootID(bm.Root) // "" for legacy/unknown
		if !seenRoot[r] {
			seenRoot[r] = true
			order = append(order, r)
		}
		groups[r] = append(groups[r], bm)
	}
	// Emit the unmarked legacy block first so it cannot inherit a previous
	// explicit root's marker state in the parser.
	emitOrder := make([]string, 0, len(order))
	if len(groups[""]) > 0 {
		emitOrder = append(emitOrder, "")
	}
	for _, r := range order {
		if r != "" {
			emitOrder = append(emitOrder, r)
		}
	}
	for _, r := range emitOrder {
		if r != "" {
			b.WriteString("<!--lee-root:" + r + "-->\n")
		}
		b.WriteString("<DL><p>\n")
		var stack []string
		openFolder := func(seg string) {
			b.WriteString("<DT><H3>" + html.EscapeString(seg) + "</H3>\n<DL><p>\n")
			stack = append(stack, seg)
		}
		closeTo := func(depth int) {
			for len(stack) > depth {
				b.WriteString("</DL><p>\n")
				stack = stack[:len(stack)-1]
			}
		}
		for _, bm := range groups[r] {
			segs := bookmarkSegments(bm)
			common := 0
			for common < len(stack) && common < len(segs) && stack[common] == segs[common] {
				common++
			}
			closeTo(common)
			for _, seg := range segs[common:] {
				openFolder(seg)
			}
			attrs := ""
			if bm.DateAdded != "" {
				attrs += ` ADD_DATE="` + html.EscapeString(bm.DateAdded) + `"`
				attrs += ` DATA-DATE-ADDED="` + html.EscapeString(bm.DateAdded) + `"`
			}
			if bm.GUID != "" {
				attrs += ` DATA-GUID="` + html.EscapeString(bm.GUID) + `"`
			}
			b.WriteString(`<DT><A HREF="` + html.EscapeString(bm.URL) + `"` + attrs + `>` + html.EscapeString(bm.Name) + `</A>` + "\n")
		}
		closeTo(0)
		b.WriteString("</DL><p>\n")
	}
	return b.String()
}

// Each snapshot gets an exclusively created file, even within one second.
// A failed write must never truncate a previous export or allow import.
func (s *Service) saveBookmarkArchive(id, pattern string, data []byte) (string, error) {
	dir := s.bookmarkBackupDir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// ExportBookmarks saves a Netscape bookmark HTML file under the roaming
// bookmark directory and returns the content and file path.
func (s *Service) ExportBookmarks(ctx context.Context, id string) (string, string, error) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	sb, err := s.get(id)
	if err != nil {
		return "", "", err
	}
	unlock, err := acquireBrowserProfileLock(s.Paths.BrowserDir(sb.ID), "bookmarks-export", "")
	if err != nil {
		return "", "", err
	}
	defer func() { _ = unlock() }()
	st, err := s.browserProcessStatusFor(ctx, sb.ID)
	if err != nil {
		return "", "", err
	}
	if !st.Capabilities.BookmarksReliable {
		return "", "", fmt.Errorf("%w: 请先关闭浏览器并确认退出后再导出书签", ErrInvalid)
	}
	rep, err := s.GetBookmarks(sb.ID)
	if err != nil {
		return "", "", err
	}
	if !rep.Available || rep.Source != "primary" {
		return "", "", fmt.Errorf("%w: %s，无法导出当前书签", ErrNotFound, rep.Message)
	}
	content := bookmarkHTML(rep.Bookmarks)
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	path, err := s.saveBookmarkArchive(rep.SandboxID, "bookmarks-"+nowCompact()+"-*.html", []byte(content))
	if err != nil {
		return "", "", err
	}
	op := s.BeginOp("bookmarks-export", rep.SandboxID, "导出书签")
	s.FinishOp(op, nil, fmt.Sprintf("%d 条 → %s", rep.Count, path))
	return content, path, nil
}

var bookmarkAnchorRe = regexp.MustCompile(`(?is)<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
var htmlTagRe = regexp.MustCompile(`(?s)<[^>]+>`)

var bookmarkRootCommentRe = regexp.MustCompile(`(?is)lee-root\s*[:=]\s*([a-z_]+)`)
var bookmarkAttrGUIDRe = regexp.MustCompile(`(?is)data-guid\s*=\s*["']([^"']*)["']`)
var bookmarkAttrDateRe = regexp.MustCompile(`(?is)data-date-added\s*=\s*["']([^"']*)["']`)
var bookmarkAttrADDDateRe = regexp.MustCompile(`(?is)\badd_date\s*=\s*["']([^"']*)["']`)

// ParseBookmarkHTML extracts bookmarks from a Netscape/HTML bookmark file.
// Nested folders are preserved as slash-separated Folder paths. The app
// export embeds a `<!--lee-root:<id>-->` marker so a root round trip restores
// bookmark_bar/other/synced; a standard external HTML file has no marker and
// keeps the legacy root-label/default mapping. Only web links are accepted;
// javascript:, data: and credential-like targets are rejected.
func ParseBookmarkHTML(content string) ([]Bookmark, error) {
	if len(content) > 4<<20 {
		return nil, fmt.Errorf("%w: 书签文件过大", ErrInvalid)
	}
	tokenRe := regexp.MustCompile(`(?is)(?P<comment><!--.*?-->)|(?P<h3><h3[^>]*>(?P<h3text>.*?)</h3>)|(?P<a><a\s+(?P<attrs>[^>]*?)href\s*=\s*["'](?P<href>[^"']+)["'][^>]*>(?P<atext>.*?)</a>)|(?P<dl><dl\b[^>]*>)|(?P<dlclose></dl\s*>)`)
	out := []Bookmark{}
	seen := map[string]bool{}
	stack := []string{}
	pending := ""
	hasPending := false
	currentRoot := ""
	for _, m := range tokenRe.FindAllStringSubmatch(content, -1) {
		// Named groups: 1 comment, 2 h3 full, 3 h3 text, 4 a full,
		// 5 attrs, 6 href, 7 a text, 8 dl, 9 /dl.
		switch {
		case m[1] != "":
			if rm := bookmarkRootCommentRe.FindStringSubmatch(m[1]); rm != nil {
				currentRoot = canonicalRootID(rm[1])
			}
		case m[2] != "":
			pending = strings.TrimSpace(html.UnescapeString(htmlTagRe.ReplaceAllString(m[3], "")))
			hasPending = true
		case m[9] != "":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case m[8] != "":
			if hasPending {
				stack = append(stack, pending)
				pending, hasPending = "", false
			} else {
				stack = append(stack, "")
			}
		case m[4] != "":
			u := strings.TrimSpace(html.UnescapeString(m[6]))
			if !isSafeBookmarkURL(u) {
				continue
			}
			name := strings.TrimSpace(html.UnescapeString(htmlTagRe.ReplaceAllString(m[7], "")))
			if name == "" {
				name = u
			}
			if len([]rune(name)) > 300 {
				name = string([]rune(name)[:300])
			}
			segs := []string{}
			for _, s := range stack {
				if s != "" {
					segs = append(segs, s)
				}
			}
			folderSegs := segs
			if label := rootDisplayLabel(currentRoot); label != "" {
				folderSegs = append([]string{label}, segs...)
			}
			folder := joinFolderPath(folderSegs)
			// HTML display paths keep a literal root H3 label when present;
			// an app export's synthetic root is carried by Root via the
			// lee-root marker and is not re-prepended here.
			// Same URL in two different folders is two distinct bookmarks;
			// for an explicit root the key also carries that root so the same
			// folder/URL in bookmark_bar and other is not merged. External
			// HTML (currentRoot=="") keeps the legacy root-stripped identity.
			bm := Bookmark{Name: name, URL: u, Folder: folder, Root: currentRoot, segments: segs}
			// GUID/DATE attributes may occur after HREF; inspect the complete
			// <a ...> match rather than only the pre-href attribute group.
			anchor := m[4]
			if g := bookmarkAttrGUIDRe.FindStringSubmatch(anchor); g != nil {
				bm.GUID = strings.TrimSpace(html.UnescapeString(g[1]))
			}
			if d := bookmarkAttrDateRe.FindStringSubmatch(anchor); d != nil {
				bm.DateAdded = strings.TrimSpace(html.UnescapeString(d[1]))
			} else if d := bookmarkAttrADDDateRe.FindStringSubmatch(anchor); d != nil {
				bm.DateAdded = strings.TrimSpace(html.UnescapeString(d[1]))
			}
			// GUID-bearing nodes are identity-distinct: two Chrome bookmarks in
			// the same folder with the same URL but different GUIDs must both
			// survive. GUID-less legacy HTML retains URL+folder idempotency.
			dedupe := bookmarkRootDedupeKey(currentRoot, segs, u)
			if bm.GUID != "" {
				dedupe += "\x00guid=" + strings.ToLower(strings.TrimSpace(bm.GUID))
			}
			if seen[dedupe] {
				continue
			}
			seen[dedupe] = true
			out = append(out, bm)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: 没有找到可导入的书签链接", ErrInvalid)
	}
	return out, nil
}

func isSafeBookmarkURL(u string) bool {
	lower := strings.ToLower(strings.TrimSpace(u))
	if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "data:") || strings.HasPrefix(lower, "vbscript:") || strings.HasPrefix(lower, "file:") {
		return false
	}
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// ImportBookmarks merges validated bookmarks into the profile's bookmark bar.
// The browser must be closed so Chrome does not overwrite the change. A backup
// of the existing Bookmarks file is kept first.
func (s *Service) ImportBookmarks(ctx context.Context, id, content string) (BookmarksReport, error) {
	s.browserMu.Lock()
	defer s.browserMu.Unlock()
	sb, err := s.get(id)
	if err != nil {
		return BookmarksReport{}, err
	}
	workDir := s.Paths.BrowserDir(sb.ID)
	unlock, lockErr := acquireBrowserProfileLock(workDir, "browser-bookmarks", "")
	if lockErr != nil {
		return BookmarksReport{}, lockErr
	}
	defer func() { _ = unlock() }()
	st, err := s.browserProcessStatusFor(ctx, sb.ID)
	if err != nil {
		return BookmarksReport{}, err
	}
	if st.Open {
		return BookmarksReport{}, fmt.Errorf("%w: 浏览器正在运行，请先关闭浏览器再导入书签", ErrInvalid)
	}
	if st.Unknown {
		return BookmarksReport{}, fmt.Errorf("%w: 无法确认浏览器进程状态，暂不修改书签", ErrInvalid)
	}
	if st.Pending || st.Closing || st.Phase == BrowserPhasePending || st.Phase == BrowserPhaseClosing || st.Phase == BrowserPhaseFailed {
		return BookmarksReport{}, fmt.Errorf("%w: 浏览器正在关闭或关闭结果尚未确认（%s），为避免覆盖书签暂不导入；请确认进程退出后重试", ErrInvalid, browserPhaseLabel(st.Phase))
	}
	newOnes, err := ParseBookmarkHTML(content)
	if err != nil {
		return BookmarksReport{}, err
	}
	file := s.bookmarkFile(sb.ID)
	raw, rerr := os.ReadFile(file)
	root := map[string]any{"version": 1, "roots": map[string]any{}}
	if rerr != nil && !os.IsNotExist(rerr) {
		return BookmarksReport{}, fmt.Errorf("读取现有书签失败（%v），为保留原资料已取消导入", rerr)
	}
	if rerr == nil {
		parsed, _, err := parseChromeBookmarks(raw)
		if err != nil {
			return BookmarksReport{}, fmt.Errorf("%w: 现有 Bookmarks 文件无法解析，为保留原资料已取消导入", ErrInvalid)
		}
		root = parsed
	} else if _, err := os.Lstat(file + ".bak"); !os.IsNotExist(err) {
		return BookmarksReport{}, fmt.Errorf("%w: 主书签文件缺失，无法确认备份已恢复，已取消导入", ErrInvalid)
	}
	roots, _ := root["roots"].(map[string]any)
	if roots == nil {
		roots = map[string]any{}
		root["roots"] = roots
	}
	bar, _ := roots["bookmark_bar"].(map[string]any)
	if bar == nil {
		bar = map[string]any{"children": []any{}, "date_added": chromeTimestamp(), "date_last_used": "0", "date_modified": chromeTimestamp(), "guid": "00000000-0000-4000-a000-000000000002", "id": "1", "name": "Bookmarks bar", "type": "folder"}
		roots["bookmark_bar"] = bar
	}
	existing := map[string]bool{}
	usedIDs := map[int]bool{}
	usedGUIDs := map[string]bool{}
	var collect func(any)
	collect = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if u, ok := t["url"].(string); ok {
				// Annotated URLs carry raw folder segments and canonical root.
				// Register both structured and legacy root-agnostic keys so
				// app round trips keep roots distinct while external HTML
				// (no root marker) still dedupes against the old annotation.
				var segs []string
				if raw, ok := t["__segs"].([]string); ok {
					segs = raw
				}
				rootID, _ := t["__root"].(string)
				existing[bookmarkRootDedupeKey(rootID, segs, u)] = true
				existing[bookmarkDedupeKey(segs, u)] = true
			}
			// All roots (bookmark_bar / other / synced) are maps without a
			// children array themselves: recurse into every value.
			for k, val := range t {
				if strings.HasPrefix(k, "__") {
					continue
				}
				if k == "children" {
					if ch, ok := val.([]any); ok {
						for _, c := range ch {
							collect(c)
						}
					}
					continue
				}
				collect(val)
			}
		case []any:
			for _, c := range t {
				collect(c)
			}
		}
	}
	// Annotate existing URLs with their raw folder-name path and canonical
	// root id for structured + legacy dedupe. The root label is not appended
	// to segments (it lives in __root), matching external-HTML normalization.
	var annotate func(node map[string]any, rootID string, segs []string)
	annotate = func(node map[string]any, rootID string, segs []string) {
		typ, _ := node["type"].(string)
		if typ == "url" {
			node["__segs"] = segs
			node["__root"] = rootID
			return
		}
		if ch, ok := node["children"].([]any); ok {
			for _, c := range ch {
				if cm, ok := c.(map[string]any); ok {
					next := make([]string, 0, len(segs)+1)
					next = append(next, segs...)
					if t, _ := cm["type"].(string); t == "folder" {
						if nm, _ := cm["name"].(string); strings.TrimSpace(nm) != "" {
							next = append(next, nm)
						}
					}
					annotate(cm, rootID, next)
				}
			}
		}
	}
	for rootKey, rv := range roots {
		if rm, ok := rv.(map[string]any); ok {
			annotate(rm, canonicalRootID(rootKey), nil)
		}
		collect(rv)
	}
	added := 0
	duplicates := 0
	failed := 0
	maxID := 100
	var bumpID func(any)
	bumpID = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			var n int
			switch idv := t["id"].(type) {
			case string:
				fmt.Sscanf(idv, "%d", &n)
			case float64:
				n = int(idv)
			}
			if n > 0 {
				if n > maxID {
					maxID = n
				}
				usedIDs[n] = true
			}
			if g, ok := t["guid"].(string); ok && strings.TrimSpace(g) != "" {
				usedGUIDs[strings.ToLower(strings.TrimSpace(g))] = true
			}
			if ch, ok := t["children"].([]any); ok {
				for _, c := range ch {
					bumpID(c)
				}
			}
		case []any:
			for _, c := range t {
				bumpID(c)
			}
		}
	}
	for _, rv := range roots {
		bumpID(rv)
	}
	nextID := func() int {
		for {
			maxID++
			if !usedIDs[maxID] {
				usedIDs[maxID] = true
				return maxID
			}
		}
	}
	placeInFolder := func(parent map[string]any, segments []string, item map[string]any) {
		for _, seg := range segments {
			children, _ := parent["children"].([]any)
			var found map[string]any
			for _, c := range children {
				if cm, ok := c.(map[string]any); ok && cm["type"] == "folder" {
					// Match both the real name and the legacy escaped name
					// (e.g. "a/b" vs "a／b") so a slash-bearing folder is
					// reused instead of duplicated with a fullwidth slash.
					if nm, _ := cm["name"].(string); folderNameEqual(nm, seg) {
						found = cm
						break
					}
				}
			}
			if found == nil {
				nid := nextID()
				found = map[string]any{
					"children": []any{}, "date_added": chromeTimestamp(), "date_last_used": "0",
					"date_modified": chromeTimestamp(),
					"guid":          newBookmarkGUID(nid, usedGUIDs),
					"id":            fmt.Sprint(nid), "name": seg, "type": "folder",
				}
				parent["children"] = append(children, found)
			}
			parent = found
		}
		ch, _ := parent["children"].([]any)
		parent["children"] = append(ch, item)
		parent["date_modified"] = chromeTimestamp()
	}
	rootFor := func(segs []string) (map[string]any, []string) {
		if len(segs) > 0 {
			switch strings.ToLower(strings.TrimSpace(segs[0])) {
			case "书签栏", "bookmarks bar":
				return bar, segs[1:]
			case "其他书签", "other bookmarks":
				if r, ok := roots["other"].(map[string]any); ok {
					return r, segs[1:]
				}
			case "移动设备书签", "mobile bookmarks":
				if r, ok := roots["synced"].(map[string]any); ok {
					return r, segs[1:]
				}
			}
		}
		return bar, segs
	}
	ensureRoot := func(rootID string) map[string]any {
		if r, ok := roots[rootID].(map[string]any); ok {
			return r
		}
		label := rootDisplayLabel(rootID)
		nid := nextID()
		r := map[string]any{
			"children": []any{}, "date_added": chromeTimestamp(), "date_last_used": "0",
			"date_modified": chromeTimestamp(),
			"guid":          newBookmarkGUID(nid, usedGUIDs), "id": fmt.Sprint(nid),
			"name": label, "type": "folder",
		}
		roots[rootID] = r
		return r
	}
	// stripLeadingRootLabel is the package-level helper; for a structured
	// import the segments already exclude the synthetic root label.
	for _, bm := range newOnes {
		// Prefer the structured raw segments from the parser; fall back to
		// unescaping the display Folder for bookmarks constructed elsewhere.
		structured := len(bm.segments) > 0
		var segs []string
		if structured {
			segs = bm.segments
		} else {
			for _, s := range strings.Split(bm.Folder, "/") {
				if s = strings.TrimSpace(s); s != "" {
					segs = append(segs, unescapeFolderSeg(s))
				}
			}
		}
		rootID := canonicalRootID(bm.Root)
		var dedupeKey string
		var target map[string]any
		var sub []string
		if rootID != "" {
			// App-generated export: root is carried structurally. Dedup is
			// scoped to root so identical folder/URL in bar vs other stays.
			// Structured segments already exclude the synthetic root label;
			// only a legacy display-Folder split may still carry it, and in that
			// case stripping is required so the key matches stored annotations.
			if !structured {
				segs = stripLeadingRootLabel(rootID, segs)
			}
			dedupeKey = bookmarkRootDedupeKey(rootID, segs, bm.URL)
			target = ensureRoot(rootID)
			sub = segs
		} else {
			// Standard external HTML: legacy root-agnostic identity and
			// label-based routing (missing root maps to the bookmark bar).
			dedupeKey = bookmarkDedupeKey(segs, bm.URL)
			target, sub = rootFor(segs)
		}
		guid := strings.TrimSpace(bm.GUID)
		if guid != "" {
			// Exact GUID is the strongest idempotency key. A same-folder/same-URL
			// node with a different GUID is a distinct Chrome bookmark and must
			// not be merged solely because the URL is identical.
			if usedGUIDs[strings.ToLower(guid)] {
				duplicates++
				continue
			}
		} else if existing[dedupeKey] {
			duplicates++
			continue
		}
		nid := nextID()
		if guid == "" || usedGUIDs[strings.ToLower(guid)] {
			guid = newBookmarkGUID(nid, usedGUIDs)
		} else {
			usedGUIDs[strings.ToLower(guid)] = true
		}
		dateAdded := strings.TrimSpace(bm.DateAdded)
		if dateAdded == "" {
			dateAdded = chromeTimestamp()
		}
		placeInFolder(target, sub, map[string]any{
			"date_added": dateAdded, "date_last_used": "0", "guid": guid,
			"id": fmt.Sprint(nid), "name": bm.Name, "type": "url", "url": bm.URL,
		})
		existing[dedupeKey] = true
		// Also register the legacy root-agnostic key so a later standard
		// external HTML import (which carries no root marker) does not
		// duplicate an app-imported bookmark.
		existing[bookmarkDedupeKey(segs, bm.URL)] = true
		added++
	}
	// A duplicate-only import must not rewrite Chrome metadata or rotate the
	// one live recovery file. Keep the report and operation record as usual.
	if added == 0 && rerr == nil {
		return s.finishBookmarkImport(sb.ID, added, duplicates, failed)
	}
	// Remove helper annotations before writing.
	var clean func(any)
	clean = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			delete(t, "__folder")
			delete(t, "__segs")
			delete(t, "__root")
			for _, val := range t {
				clean(val)
			}
		case []any:
			for _, c := range t {
				clean(c)
			}
		}
	}
	clean(root)
	bar["date_modified"] = chromeTimestamp()
	root["checksum"] = ""
	out, err := json.MarshalIndent(root, "", "   ")
	if err != nil {
		return BookmarksReport{}, err
	}
	if err := ctx.Err(); err != nil {
		return BookmarksReport{}, err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return BookmarksReport{}, err
	}
	// Keep both generations before rotating Chromium's own Bookmarks.bak.
	if rerr == nil {
		prior, bakErr := os.ReadFile(file + ".bak")
		if bakErr != nil && !os.IsNotExist(bakErr) {
			return BookmarksReport{}, fmt.Errorf("无法读取原有 Bookmarks.bak，已取消导入：%w", bakErr)
		}
		pattern := "Bookmarks-" + nowCompact() + "-*.bak"
		if bakErr == nil && !bytes.Equal(prior, raw) {
			if _, err := s.saveBookmarkArchive(sb.ID, "previous-"+pattern, prior); err != nil {
				return BookmarksReport{}, fmt.Errorf("无法保留原有 Bookmarks.bak，已取消导入：%w", err)
			}
		}
		if _, err := s.saveBookmarkArchive(sb.ID, pattern, raw); err != nil {
			return BookmarksReport{}, fmt.Errorf("备份现有书签失败，已取消导入：%w", err)
		}
		if err := writeFileAtomic(file+".bak", raw, 0o600); err != nil {
			return BookmarksReport{}, fmt.Errorf("写入 Bookmarks.bak 失败，未改动主书签：%w", err)
		}
	}
	if err := writeFileAtomic(file, out, 0o600); err != nil {
		return BookmarksReport{}, err
	}
	// Check the exact JSON written, not merely whether the reader got JSON.
	back, rberr := os.ReadFile(file)
	if rberr != nil {
		return BookmarksReport{}, fmt.Errorf("书签写入后回读失败：%w", rberr)
	}
	if !bytes.Equal(back, out) {
		return BookmarksReport{}, fmt.Errorf("书签写入后回读内容不一致，请检查书签文件与备份")
	}
	return s.finishBookmarkImport(sb.ID, added, duplicates, failed)
}

func (s *Service) finishBookmarkImport(id string, added, duplicates, failed int) (BookmarksReport, error) {
	rep, err := s.GetBookmarks(id)
	if err != nil {
		return BookmarksReport{}, err
	}
	if !rep.Available || rep.Source != "primary" {
		return BookmarksReport{}, fmt.Errorf("无法确认导入结果：%s", rep.Message)
	}
	op := s.BeginOp("bookmarks-import", id, "导入书签")
	s.FinishOp(op, nil, fmt.Sprintf("新增 %d 条，重复跳过 %d 条，失败 %d 条", added, duplicates, failed))
	rep.Added = added
	rep.Duplicates = duplicates
	rep.Failed = failed
	rep.Message = fmt.Sprintf("导入完成：新增 %d，重复跳过 %d，失败 %d", added, duplicates, failed)
	return rep, nil
}

func chromeTimestamp() string {
	// Chrome uses microseconds since 1601-01-01.
	t := time.Now().UTC()
	return fmt.Sprintf("%d", (t.Unix()+11644473600)*1000000+int64(t.Nanosecond()/1000))
}
