package sbx

// p1_08_real_chrome_roots_test.go 是 N24 的「真实 Chrome Bookmarks JSON」
// 三根保真测试（只新增测试，不修改 bookmarks.go）。
//
// 构造与 Chrome 真实导出一致的 JSON：bookmark_bar / other / synced 三个根，
// 每个根下都有同名多级文件夹，文件夹名同时包含 ASCII "/"、全角 "／"、中文；
// 覆盖跨三根的相同 URL、根内不同 URL、同 URL 不同文件夹、已有数字/字符串大
// ID、JSON 数字型 ID 与 GUID。流程为：
//
//	写入真实 Bookmarks JSON → GetBookmarks/parseChromeBookmarks 读回 →
//	ExportBookmarks 导出 HTML → 同 profile 再导入（幂等、原书签与 ID/GUID 保留）→
//	全新 profile 导入（三根/真实路径段/GUID/跨根同 URL 不合并）→ 再次导入幂等。
//
// 另见 TestP108RealChromeExactDuplicateURLInSameFolderBoundary：Chrome 允许
// 同一文件夹内存在 URL 完全相同、GUID 不同的两条书签；当前 HTML 导入去重会
// 合并它们。若实现仍如此，该用例保留为 FAIL，并在验收报告列出缺陷位置与建议
// 修法（U2 正在改 bookmarks.go，本文件不改动实现）。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rr3SharedURL = "https://shared-three-roots.example/path"

// rr3NewSandbox 用指定 ID 建一个已停止沙箱；newFeatureSandbox 的 ID 固定，
// 同一 service 需要两个 profile（源/目标迁移）时不能重复。
func rr3NewSandbox(t *testing.T, svc *Service, id string) *Sandbox {
	t.Helper()
	sb := &Sandbox{
		ID: id, Name: "测试沙箱-" + id, Status: StatusStopped,
		Timezone: "Asia/Shanghai", CreatedAt: now(), UpdatedAt: now(),
	}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	return sb
}

// rr3URL 构造一个 Chrome url 节点（字段尽量贴近真实 Bookmarks JSON）。
func rr3URL(name, url, id, guid string) map[string]any {
	n := map[string]any{
		"type":           "url",
		"name":           name,
		"url":            url,
		"date_added":     "13300000000000000",
		"date_last_used": "0",
	}
	if id != "" {
		n["id"] = id
	}
	if guid != "" {
		n["guid"] = guid
	}
	return n
}

// rr3Folder 构造一个 Chrome folder 节点。
func rr3Folder(name, id, guid string, children ...any) map[string]any {
	return map[string]any{
		"type":           "folder",
		"name":           name,
		"id":             id,
		"guid":           guid,
		"date_added":     "13300000000000000",
		"date_modified":  "13300000000000000",
		"date_last_used": "0",
		"children":       children,
	}
}

var rr3RootMeta = map[string]struct {
	Name     string
	ID       string
	GUID     string
	Prefix   string
	Hex      string
	OnlyURL  string
	LargeID  any
	SharedID string
}{
	"bookmark_bar": {
		Name: "Bookmarks bar", ID: "1", GUID: "00000000-0000-4000-a000-000000000002",
		Prefix: "bar", Hex: "0001", OnlyURL: "https://only-bar.example/",
		LargeID: "9007199254740993", SharedID: "22222222-0001-4000-a000-000000000001",
	},
	"other": {
		Name: "Other bookmarks", ID: "2", GUID: "00000000-0000-4000-a000-000000000003",
		Prefix: "other", Hex: "0002", OnlyURL: "https://only-other.example/",
		LargeID: 9007199254740994, SharedID: "22222222-0002-4000-a000-000000000002",
	},
	"synced": {
		Name: "Mobile bookmarks", ID: "3", GUID: "00000000-0000-4000-a000-000000000004",
		Prefix: "synced", Hex: "0003", OnlyURL: "https://only-synced.example/",
		LargeID: "legacy-string-id-shared", SharedID: "22222222-0003-4000-a000-000000000003",
	},
}

// rr3RootNode 构造一个 Chrome 根节点：同名三级目录
// 项目/2026（ASCII 斜杠）→ 资料／模板（全角斜杠）→ 中文目录，外加一个异目录。
func rr3RootNode(rootKey string) map[string]any {
	m := rr3RootMeta[rootKey]
	p := m.Prefix

	shared := rr3URL("跨根同链", rr3SharedURL, fmt.Sprintf("%s-103", p), m.SharedID)
	shared["id"] = m.LargeID // 大数字符串 / JSON 数字 / 非数字字符串 ID
	if rootKey == "synced" {
		delete(shared, "guid") // 遗留无 GUID 节点：导入时应被补分配且不影响其他 GUID
	}
	rootSpecific := rr3URL("根内独有 "+p, m.OnlyURL,
		fmt.Sprintf("%s-104", p), fmt.Sprintf("33333333-%s-4000-a000-000000000004", m.Hex))
	sibling := rr3URL("同链异目录", rr3SharedURL,
		fmt.Sprintf("%s-106", p), fmt.Sprintf("33333333-%s-4000-a000-000000000006", m.Hex))

	deep := rr3Folder("中文目录", fmt.Sprintf("%s-103b", p),
		fmt.Sprintf("33333333-%s-4000-a000-000000000003", m.Hex), shared, rootSpecific)
	mid := rr3Folder("资料／模板", fmt.Sprintf("%s-102", p),
		fmt.Sprintf("33333333-%s-4000-a000-000000000002", m.Hex), deep)
	first := rr3Folder("项目/2026", fmt.Sprintf("%s-101", p),
		fmt.Sprintf("33333333-%s-4000-a000-000000000001", m.Hex), mid)
	otherDir := rr3Folder("另一个目录", fmt.Sprintf("%s-105", p),
		fmt.Sprintf("33333333-%s-4000-a000-000000000005", m.Hex), sibling)

	return rr3Folder(m.Name, m.ID, m.GUID, first, otherDir)
}

// rr3CountURLs 统计文档中所有 url 节点数量。
func rr3CountURLs(v any) int {
	n := 0
	switch t := v.(type) {
	case map[string]any:
		if typ, _ := t["type"].(string); typ == "url" {
			n++
		}
		for _, val := range t {
			n += rr3CountURLs(val)
		}
	case []any:
		for _, c := range t {
			n += rr3CountURLs(c)
		}
	}
	return n
}

// rr3CollectIDs 递归收集所有节点 id（保留 JSON 原始类型）与非空 GUID。
func rr3CollectIDs(v any, ids []any, guids map[string]int) []any {
	switch t := v.(type) {
	case map[string]any:
		if id, ok := t["id"]; ok {
			ids = append(ids, id)
		}
		if g, ok := t["guid"].(string); ok && strings.TrimSpace(g) != "" {
			guids[strings.ToLower(g)]++
		}
		for _, val := range t {
			ids = rr3CollectIDs(val, ids, guids)
		}
	case []any:
		for _, c := range t {
			ids = rr3CollectIDs(c, ids, guids)
		}
	}
	return ids
}

// rr3IDEqual 按 JSON 实际类型比较两个 id（字符串 vs 数值；内存中的 int 与
// JSON 反序列化后的 float64 都视为同一整数）。
func rr3IDEqual(got, want any) bool {
	if w, ok := want.(string); ok {
		g, ok := got.(string)
		return ok && g == w
	}
	gf, okg := rr3ToFloat(got)
	wf, okw := rr3ToFloat(want)
	return okg && okw && gf == wf
}

func rr3ToFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	return 0, false
}

// rr3URLPathsByRoot 从原始 roots JSON 按根收集 url 节点：
// root -> "真实文件夹路径|URL" 集合。根节点自身名称不计入路径。
func rr3URLPathsByRoot(t *testing.T, raw []byte) map[string]map[string]bool {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	roots, _ := doc["roots"].(map[string]any)
	out := map[string]map[string]bool{}
	var walk func(node map[string]any, rootKey, folder string, isRoot bool)
	walk = func(node map[string]any, rootKey, folder string, isRoot bool) {
		if typ, _ := node["type"].(string); typ == "url" {
			u, _ := node["url"].(string)
			if out[rootKey] == nil {
				out[rootKey] = map[string]bool{}
			}
			out[rootKey][folder+"|"+u] = true
			return
		}
		name, _ := node["name"].(string)
		next := folder
		if !isRoot {
			if typ, _ := node["type"].(string); typ == "folder" && strings.TrimSpace(name) != "" {
				if next != "" {
					next += "/"
				}
				next += name
			}
		}
		if ch, ok := node["children"].([]any); ok {
			for _, c := range ch {
				if cm, ok := c.(map[string]any); ok {
					walk(cm, rootKey, next, false)
				}
			}
		}
	}
	for key, rv := range roots {
		if rm, ok := rv.(map[string]any); ok {
			walk(rm, key, "", true)
		}
	}
	return out
}

// TestP108RealChromeThreeRootsDeepFoldersRoundTrip 是 N24 主验收：
// 三根同名深层目录（ASCII/全角斜杠、中文）、跨根相同 URL、异 URL、
// 同 URL 异目录、大 ID 与 GUID，经 JSON 读回、导出、同 profile 幂等导入、
// 新 profile 迁移与再导入，根/真实段/GUID/原书签均正确。
func TestP108RealChromeThreeRootsDeepFoldersRoundTrip(t *testing.T) {
	ctx := context.Background()
	svc := newFeatureService(t)
	sbA := rr3NewSandbox(t, svc, "sbx_rr3_a")
	sbB := rr3NewSandbox(t, svc, "sbx_rr3_b")

	doc := map[string]any{"version": 1, "roots": map[string]any{}}
	for _, key := range []string{"bookmark_bar", "other", "synced"} {
		doc["roots"].(map[string]any)[key] = rr3RootNode(key)
	}
	wantURLs := rr3CountURLs(doc)
	if wantURLs != 9 { // 每根：共享URL(深目录) + 根独有 + 异目录同URL = 3
		t.Fatalf("fixture URL count = %d, want 9", wantURLs)
	}

	raw, err := json.MarshalIndent(doc, "", "   ")
	if err != nil {
		t.Fatal(err)
	}
	fileA := svc.bookmarkFile(sbA.ID)
	if err := os.MkdirAll(filepath.Dir(fileA), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileA, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1) JSON 读回：根、真实路径段、GUID、ID 边界。
	rootMap, list, err := parseChromeBookmarks(raw)
	if err != nil {
		t.Fatalf("parseChromeBookmarks: %v", err)
	}
	if len(list) != wantURLs {
		t.Fatalf("readback count = %d, want %d", len(list), wantURLs)
	}
	rootsRaw, _ := rootMap["roots"].(map[string]any)
	for _, key := range []string{"bookmark_bar", "other", "synced"} {
		node, ok := rootsRaw[key].(map[string]any)
		if !ok {
			t.Fatalf("missing root %s", key)
		}
		if typ, _ := node["type"].(string); typ != "folder" {
			t.Fatalf("root %s type = %q, want folder", key, typ)
		}
	}

	wantSegs := []string{"项目/2026", "资料／模板", "中文目录"}
	sharedByRoot := map[string][]Bookmark{}
	for _, bm := range list {
		if bm.URL == rr3SharedURL {
			sharedByRoot[bm.Root] = append(sharedByRoot[bm.Root], bm)
		}
	}
	for _, key := range []string{"bookmark_bar", "other", "synced"} {
		// 共享 URL 在每个根出现两次：深层目录一次、另一个目录一次。
		if len(sharedByRoot[key]) != 2 {
			t.Fatalf("root %s shared-URL nodes = %d, want 2: %+v", key, len(sharedByRoot[key]), sharedByRoot[key])
		}
		deep := sharedByRoot[key][0]
		if strings.Join(deep.segments, "\x00") != strings.Join(wantSegs, "\x00") {
			t.Fatalf("root %s deep segments = %v, want %v (folder display=%q)",
				key, deep.segments, wantSegs, deep.Folder)
		}
	}
	// 展示路径：段内 ASCII 斜杠在展示层被转义为全角，根标签前缀保留。
	if got := sharedByRoot["bookmark_bar"][0].Folder; got != "书签栏/项目／2026/资料／模板/中文目录" {
		t.Fatalf("bar display folder = %q", got)
	}

	// GUID 唯一（非空）；大 ID 原样保留。
	ids := []any{}
	guidCount := map[string]int{}
	ids = rr3CollectIDs(doc, ids, guidCount)
	for g, n := range guidCount {
		if n > 1 {
			t.Fatalf("duplicate GUID %s (count=%d) in seeded JSON", g, n)
		}
	}
	for _, wantID := range []any{"9007199254740993", 9007199254740994, "legacy-string-id-shared"} {
		found := false
		for _, got := range ids {
			if rr3IDEqual(got, wantID) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("large/string id %v not preserved in seed (ids=%v)", wantID, ids)
		}
	}

	// 2) 导出：三个根标记 + 共享 URL 出现 6 次（每根 2 个路径）。
	exported, exportPath, err := svc.ExportBookmarks(ctx, sbA.ID)
	if err != nil {
		t.Fatalf("ExportBookmarks: %v", err)
	}
	if _, err := os.Stat(exportPath); err != nil {
		t.Fatalf("export file not written: %v", err)
	}
	for _, marker := range []string{
		"<!--lee-root:bookmark_bar-->",
		"<!--lee-root:other-->",
		"<!--lee-root:synced-->",
	} {
		if !strings.Contains(exported, marker) {
			t.Fatalf("export missing marker %s", marker)
		}
	}
	if n := strings.Count(exported, rr3SharedURL); n != 6 {
		t.Fatalf("export shared URL count = %d, want 6", n)
	}

	// 3) 同 profile 再导入：幂等，原书签/ID/GUID 不丢。
	rep1, err := svc.ImportBookmarks(ctx, sbA.ID, exported)
	if err != nil {
		t.Fatalf("same-profile import: %v", err)
	}
	if rep1.Count != wantURLs {
		t.Fatalf("same-profile import count = %d, want %d", rep1.Count, wantURLs)
	}
	afterA, err := os.ReadFile(fileA)
	if err != nil {
		t.Fatal(err)
	}
	if got := rr3CountURLs(mustJSONValue(t, afterA)); got != wantURLs {
		t.Fatalf("post-import URL nodes = %d, want %d (original retained)", got, wantURLs)
	}
	idsA := []any{}
	guidsA := map[string]int{}
	idsA = rr3CollectIDs(mustJSONValue(t, afterA), idsA, guidsA)
	for _, wantID := range []any{"9007199254740993", 9007199254740994, "legacy-string-id-shared"} {
		found := false
		for _, got := range idsA {
			if rr3IDEqual(got, wantID) {
				found = true
			}
		}
		if !found {
			t.Fatalf("original id %v lost after same-profile import", wantID)
		}
	}
	// 同 profile 重写不丢原始 GUID（JSON 节点原样保留）。
	for _, wantGUID := range []string{
		rr3RootMeta["bookmark_bar"].SharedID,
		rr3RootMeta["other"].SharedID,
	} {
		if !strings.Contains(string(afterA), wantGUID) {
			t.Errorf("original GUID %s lost after same-profile import rewrite", wantGUID)
		}
	}
	for g, n := range guidsA {
		if n > 1 {
			t.Fatalf("GUID %s duplicated after import", g)
		}
	}

	// 4) 全新 profile 迁移导入：三根、深路径、跨根同 URL、GUID 保留。
	repB, err := svc.ImportBookmarks(ctx, sbB.ID, exported)
	if err != nil {
		t.Fatalf("fresh-profile import: %v", err)
	}
	if repB.Count != wantURLs {
		t.Fatalf("fresh import count = %d, want %d", repB.Count, wantURLs)
	}
	fileB := svc.bookmarkFile(sbB.ID)
	rawB, err := os.ReadFile(fileB)
	if err != nil {
		t.Fatal(err)
	}
	rootsB := rr3URLPathsByRoot(t, rawB)
	wantDeepKey := "项目/2026/资料／模板/中文目录|" + rr3SharedURL
	for _, key := range []string{"bookmark_bar", "other", "synced"} {
		if !rootsB[key][wantDeepKey] {
			t.Fatalf("fresh import root %s missing deep shared bookmark: %v", key, rootsB[key])
		}
		onlyKey := "项目/2026/资料／模板/中文目录|" + rr3RootMeta[key].OnlyURL
		if !rootsB[key][onlyKey] {
			t.Fatalf("fresh import root %s missing root-specific bookmark: %v", key, rootsB[key])
		}
		// 同 URL 异目录也必须保留。
		siblingKey := "另一个目录|" + rr3SharedURL
		if !rootsB[key][siblingKey] {
			t.Fatalf("fresh import root %s missing sibling-folder duplicate path: %v", key, rootsB[key])
		}
	}
	// 跨三根同名路径同 URL：每根 2 条（深目录 + 异目录），共 6，不得合并。
	totalShared := 0
	for _, set := range rootsB {
		for k := range set {
			if strings.HasSuffix(k, "|"+rr3SharedURL) {
				totalShared++
			}
		}
	}
	if totalShared != 6 {
		t.Fatalf("fresh import shared-URL entries = %d, want 6 (cross-root/path must not merge)", totalShared)
	}

	// 导入后全部 GUID 唯一。原始 GUID 经 HTML 迁移是否保留，见
	// TestP108RealChromeGUIDAndDatePreservedAcrossHTMLMigration（当前暴露
	// DATA-GUID/DATA-DATE-ADDED 位于 HREF 之后、解析正则未捕获的缺陷）。
	_, listB, err := parseChromeBookmarks(rawB)
	if err != nil {
		t.Fatal(err)
	}
	guidSeen := map[string]int{}
	for _, bm := range listB {
		if bm.GUID != "" {
			guidSeen[strings.ToLower(bm.GUID)]++
		}
	}
	for g, n := range guidSeen {
		if n > 1 {
			t.Fatalf("duplicate GUID %s after fresh import", g)
		}
	}

	// 5) 对新 profile 再导入同一份导出：幂等，不新增。
	repB2, err := svc.ImportBookmarks(ctx, sbB.ID, exported)
	if err != nil {
		t.Fatalf("second fresh-profile import: %v", err)
	}
	if repB2.Count != wantURLs {
		t.Fatalf("idempotent re-import count = %d, want %d", repB2.Count, wantURLs)
	}
	rawB2, _ := os.ReadFile(fileB)
	if got := rr3CountURLs(mustJSONValue(t, rawB2)); got != wantURLs {
		t.Fatalf("after second import URL nodes = %d, want %d", got, wantURLs)
	}
}

// TestP108RealChromeExactDuplicateURLInSameFolderBoundary 记录 N24 的 JSON
// 格式边界：真实 Chrome 允许同一文件夹内存在 URL 完全相同、GUID 不同的两条
// 书签（用户重复收藏同一页面）。原始 JSON 读回与同 profile 导入必须保留；
// 但“导出 HTML → 全新 profile 导入”的去重会按 root+真实路径+URL 合并它们。
//
// 若当前实现仍合并，本用例保留为 FAIL，并在验收报告登记缺陷（建议按 GUID/
// 节点实例做幂等，仅对无 GUID 的旧数据保留 URL+路径去重）。U2 修复
// bookmarks.go 后本测试应转 PASS，无需修改本文件。
func TestP108RealChromeExactDuplicateURLInSameFolderBoundary(t *testing.T) {
	ctx := context.Background()
	svc := newFeatureService(t)
	sbA := rr3NewSandbox(t, svc, "sbx_dup_a")
	sbB := rr3NewSandbox(t, svc, "sbx_dup_b")

	doc := map[string]any{"version": 1, "roots": map[string]any{
		"bookmark_bar": rr3Folder("Bookmarks bar", "1", "00000000-0000-4000-a000-000000000002",
			rr3Folder("重复收藏目录", "101", "44444444-0001-4000-a000-000000000001",
				rr3URL("同一页面 A", "https://dup.example/", "201", "44444444-0002-4000-a000-000000000002"),
				rr3URL("同一页面 B", "https://dup.example/", "202", "44444444-0003-4000-a000-000000000003"),
			),
		),
	}}
	raw, _ := json.MarshalIndent(doc, "", "   ")
	fileA := svc.bookmarkFile(sbA.ID)
	if err := os.MkdirAll(filepath.Dir(fileA), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileA, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// 原始 JSON 读回必须是两条（Chrome 视觉树里就是两个节点）。
	_, list, err := parseChromeBookmarks(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("seed JSON readback = %d URLs, want 2 (raw Chrome duplicates must not be merged on read)", len(list))
	}

	// 同 profile 导入：已有节点不会被删除（导入只追加/去重新增）。
	html := bookmarkHTML(list)
	if _, err := svc.ImportBookmarks(ctx, sbA.ID, html); err != nil {
		t.Fatal(err)
	}
	afterA, _ := os.ReadFile(fileA)
	if got := rr3CountURLs(mustJSONValue(t, afterA)); got != 2 {
		t.Fatalf("same-profile import deleted/merged existing duplicates: %d URLs, want 2", got)
	}

	// 全新 profile 经 HTML 导出/导入迁移。注意：不能用「folder|url 去重键集合」
	// 计数——同文件夹同 URL 的两条节点其 folder+url 键完全相同，集合基数恒为 1，
	// 无法区分节点数；必须按实际 URL 节点与 GUID 计数。
	//
	// 历史缺陷（HEAD 49fd6c8f 复现）：解析层 seen 与导入层 existing 都只用
	// root+路径+URL，且 GUID 在 HREF 之后未被解析，导致同文件夹同 URL 的两条
	// 书签在 HTML 迁移后被合并为 1 条。U2 已在工作树修复：解析从完整 <a> 匹配
	// 提取 GUID/日期（bookmarks.go:547-557），带 GUID 的去重键追加 GUID
	// （bookmarks.go:561-568），导入循环对非空 GUID 按精确 GUID 幂等、不与
	// URL+路径键混用（bookmarks.go:860-870）。本用例作为回归守卫保留。
	if _, err := svc.ImportBookmarks(ctx, sbB.ID, html); err != nil {
		t.Fatal(err)
	}
	rawB, _ := os.ReadFile(svc.bookmarkFile(sbB.ID))
	_, importedB, err := parseChromeBookmarks(rawB)
	if err != nil {
		t.Fatal(err)
	}
	const dupURL = "https://dup.example/"
	gotNodes := 0
	gotGUIDs := map[string]bool{}
	for _, bm := range importedB {
		if bm.URL == dupURL {
			gotNodes++
			gotGUIDs[strings.ToLower(bm.GUID)] = true
		}
	}
	if gotNodes != 2 || len(gotGUIDs) != 2 {
		t.Fatalf("DEFECT U4-BM-DUP-URL: exact same-folder duplicate URLs not preserved across HTML migration: "+
			"got %d nodes / %d distinct GUIDs, want 2 nodes / 2 GUIDs. "+
			"历史位置（HEAD）: bookmarks.go ParseBookmarkHTML seen 去重、ImportBookmarks existing 键去重、"+
			"bookmarkRootDedupeKey 不含 GUID/节点身份。建议: 带 GUID 按 GUID（或 root+路径+URL+GUID）幂等，"+
			"仅无 GUID 旧数据保留 URL+路径去重。", gotNodes, len(gotGUIDs))
	}
	if !gotGUIDs["44444444-0002-4000-a000-000000000002"] ||
		!gotGUIDs["44444444-0003-4000-a000-000000000003"] {
		t.Fatalf("duplicate nodes lost their distinct GUIDs after migration: %v", gotGUIDs)
	}
}

// TestP108RealChromeGUIDAndDatePreservedAcrossHTMLMigration 是 N24 的
// GUID/日期格式边界回归守卫。HEAD 49fd6c8f 上曾复现：app 导出的 HTML 把
// DATA-GUID、DATA-DATE-ADDED、ADD_DATE 写在 HREF 之后（bookmarks.go 旧
// bookmarkHTML），而 ParseBookmarkHTML 的锚点正则 attrs 分组只覆盖 HREF 之前，
// 解析仅从该分组取属性，导致 GUID/日期在“导出→另一 profile/外部 HTML 再导入”
// 时丢失并被重新分配；同 profile 导入因已有节点不被重写且按 URL 去重跳过，
// 原始 GUID 仍保留，所以问题只在迁移路径暴露。
//
// 工作树当前实现已修复：从完整 <a> 匹配 m[4] 提取 GUID/日期
// （bookmarks.go:547-557）。本用例保留为回归守卫；若未来再次把属性解析
// 退回 href 前分组，将重新 FAIL。
func TestP108RealChromeGUIDAndDatePreservedAcrossHTMLMigration(t *testing.T) {
	ctx := context.Background()
	svc := newFeatureService(t)
	sbA := rr3NewSandbox(t, svc, "sbx_guid_a")
	sbB := rr3NewSandbox(t, svc, "sbx_guid_b")

	const wantGUID = "22222222-0001-4000-a000-000000000001"
	const wantDate = "13300000000000000"
	doc := map[string]any{"version": 1, "roots": map[string]any{
		"bookmark_bar": rr3Folder("Bookmarks bar", "1", "00000000-0000-4000-a000-000000000002",
			rr3URL("带GUID与日期", "https://guid.example/", "301", wantGUID),
		),
	}}
	// 显式设置 date_added（rr3URL 已带同一时间戳）。
	raw, _ := json.MarshalIndent(doc, "", "   ")
	fileA := svc.bookmarkFile(sbA.ID)
	if err := os.MkdirAll(filepath.Dir(fileA), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileA, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	_, list, err := parseChromeBookmarks(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].GUID != wantGUID || list[0].DateAdded != wantDate {
		t.Fatalf("JSON readback GUID/date wrong: %+v", list)
	}
	html := bookmarkHTML(list)
	if !strings.Contains(html, `DATA-GUID="`+wantGUID+`"`) {
		t.Fatalf("export must carry DATA-GUID after HREF:\n%s", html)
	}

	if _, err := svc.ImportBookmarks(ctx, sbB.ID, html); err != nil {
		t.Fatal(err)
	}
	rawB, err := os.ReadFile(svc.bookmarkFile(sbB.ID))
	if err != nil {
		t.Fatal(err)
	}
	_, imported, err := parseChromeBookmarks(rawB)
	if err != nil {
		t.Fatal(err)
	}
	if len(imported) != 1 {
		t.Fatalf("imported count = %d, want 1", len(imported))
	}
	if imported[0].GUID != wantGUID {
		t.Fatalf("DEFECT U4-BM-GUID-ATTR: GUID not preserved across HTML migration: "+
			"got %q, want %q. 根因: bookmarks.go:487 锚点正则 attrs 分组仅覆盖 HREF 之前，"+
			"而 DATA-GUID/DATA-DATE-ADDED/ADD_DATE 由 bookmarks.go:430-436 写在 HREF 之后；"+
			"ParseBookmarkHTML 在 bookmarks.go:552-559 仅从 m[5] 提取，导致 GUID/日期丢失并在 "+
			"bookmarks.go:852-857 被重新分配。建议对完整 <a> 标签或 href 后属性段提取。",
			imported[0].GUID, wantGUID)
	}
	if imported[0].DateAdded != wantDate {
		t.Errorf("DEFECT U4-BM-DATE-ATTR: date_added not preserved across HTML migration: got %q, want %q",
			imported[0].DateAdded, wantDate)
	}
}

func mustJSONValue(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, string(b))
	}
	return v
}
