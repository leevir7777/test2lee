package sbx

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// Synthetic links only. No network, guest, runtime or external core is used.
const import20User = "00000000-0000-4000-8000-000000000020"

func import20Link(name string, marker byte, path string) string {
	q := url.Values{
		"encryption": {"none"}, "type": {"tcp"}, "security": {"reality"},
		"sni": {"origin.example.invalid"}, "fp": {"chrome"}, "sid": {"1234abcd"},
		"pbk": {base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{17}, 32))},
	}
	if marker != 0 {
		q.Set("flow", "xtls-rprx-vision")
		q.Set("pqv", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{marker}, 1952)))
		q.Set("spx", path)
	}
	return "vless://" + import20User + "@fixture.example.invalid:443?" + q.Encode() + "#" + name
}

func import20CheckTransport(t *testing.T, eg *Egress, want string) {
	t.Helper()
	if eg == nil || !isVLESSLink(eg.NodeLink) {
		t.Fatal("VLESS link lost its Xray transport during import")
	}
	u, _ := url.Parse(want)
	q := u.Query()
	out, err := vlessOutbound(eg.NodeLink)
	if err != nil {
		t.Fatal("manual check cannot render the stored VLESS link")
	}
	plan, err := planXrayRoutes([]*Egress{eg})
	if err != nil || len(plan) != 1 || !bytes.Equal(renderXrayConfig(1234, plan[0].outbound), renderXrayConfig(1234, out)) {
		t.Fatal("runtime relay differs from the manual check")
	}
	settings, _ := out["settings"].(map[string]any)
	stream, _ := out["streamSettings"].(map[string]any)
	reality, _ := stream["realitySettings"].(map[string]any)
	if settings["address"] != u.Hostname() || settings["id"] != import20User ||
		stream["security"] != "reality" || stream["network"] != "tcp" ||
		reality["publicKey"] != q.Get("pbk") || reality["shortId"] != q.Get("sid") ||
		reality["serverName"] != q.Get("sni") || reality["fingerprint"] != q.Get("fp") {
		t.Fatal("base REALITY settings changed")
	}
	if q.Get("pqv") == "" {
		if settings["flow"] != nil || reality["mldsa65Verify"] != nil {
			t.Fatal("ordinary REALITY unexpectedly inherited Vision or pqv")
		}
	} else if settings["flow"] != q.Get("flow") || reality["mldsa65Verify"] != q.Get("pqv") || reality["spiderX"] != q.Get("spx") {
		t.Fatal("lost or replaced Vision, pqv or spx")
	}
}

func import20CheckRedacted(t *testing.T, report any, extra ...string) {
	t.Helper()
	b, err := json.Marshal(report)
	if err != nil {
		t.Fatal("could not serialize report")
	}
	for _, sensitive := range append([]string{
		import20User, "fixture.example.invalid", "fixture-password", "fixture-private",
		"pqv=", "pbk=", "spx=", "1234abcd", "origin.example.invalid",
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{17}, 32)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{31}, 48)),
	}, extra...) {
		if sensitive != "" && bytes.Contains(b, []byte(sensitive)) {
			t.Fatal("serialized report contains private node data")
		}
	}
}

func TestImport20RawAndEncodedLinks(t *testing.T) {
	us := import20Link("US", 0, "")
	jp := import20Link("JP", 31, "/fixture-private")
	mixed := "#  俿\r\n" + us + "\r\n" + jp + "\r\ntrojan://fixture-password@fixture.example.invalid:443#T"
	type sample struct {
		name, input string
		want        []string
	}
	cases := []sample{
		{"single", jp, []string{jp}},
		{"mixed", mixed, []string{us, jp, ""}},
	}
	for _, enc := range []struct {
		name string
		code *base64.Encoding
	}{{"std", base64.StdEncoding}, {"raw-std", base64.RawStdEncoding}, {"url", base64.URLEncoding}, {"raw-url", base64.RawURLEncoding}} {
		// The Unicode comment makes the two Base64 alphabets distinguishable.
		body := mixed
		if len(body)%3 == 0 {
			body += "\n"
		}
		token := enc.code.EncodeToString([]byte(body))
		if !strings.ContainsAny(token, "+/-_") {
			t.Fatal("Base64 fixture did not exercise different alphabets")
		}
		cases = append(cases, sample{enc.name, token[:72] + "\r\n" + token[72:], []string{us, jp, ""}})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newFeatureService(t)
			preview, err := s.ImportEgresses("", tc.input, false)
			if err != nil || preview.Valid != len(tc.want) || preview.Total != len(tc.want) || preview.Saved != 0 {
				t.Fatal("unexpected preview counts")
			}
			if rows, err := s.Store.ListEgresses(); err != nil || len(rows) != 0 {
				t.Fatal("preview mutated the store")
			}
			saved, err := s.ImportEgresses("", tc.input, true)
			if err != nil || saved.Saved != len(tc.want) || len(saved.Items) != len(tc.want) {
				t.Fatal("unexpected saved node counts")
			}
			for i, want := range tc.want {
				eg, err := s.Store.GetEgress(saved.Items[i].EgressID)
				if err != nil {
					t.Fatal("saved node not found")
				}
				if want != "" {
					import20CheckTransport(t, eg, want)
				} else if p, ok := egressClashProxy(eg); !ok || p["type"] != "trojan" {
					t.Fatal("mixed non-VLESS node lost its Mihomo mapping")
				}
			}
			import20CheckRedacted(t, preview, tc.input[:48])
			import20CheckRedacted(t, saved, tc.input[:48])
		})
	}
}

func TestImport20PreviewRedaction(t *testing.T) {
	s := newFeatureService(t)
	sub := Subscription{ID: NewID(), Name: "Synthetic", URL: "https://subscription.example.invalid/"}
	link := import20Link("A", 31, "/fixture-private")
	for _, input := range []string{link, base64.StdEncoding.EncodeToString([]byte(link))} {
		r, err := s.ImportEgresses("", input, false)
		if err != nil || r.Valid != 1 {
			t.Fatal("could not preview synthetic input")
		}
		import20CheckRedacted(t, r, input[:48])
		diff, err := s.applySubscriptionBody(&sub, []byte(input), true)
		if err != nil || diff.Added != 1 || diff.TotalNodes != 1 {
			t.Fatal("could not preview synthetic subscription")
		}
		import20CheckRedacted(t, diff, input[:48])
	}
	if rows, err := s.Store.ListEgresses(); err != nil || len(rows) != 0 || len(sub.EgressIDs) != 0 {
		t.Fatal("a preview created an egress")
	}
}

func TestImport20PublicSubscription(t *testing.T) {
	const raw = "https://fixture-user:fixture-password@subscription.example.invalid:8443/private-feed/path-token?custom=private-value#private-fragment"
	const diagnosis = "failed to fetch " + raw
	sub := Subscription{ID: NewID(), Name: "Synthetic", URL: raw, LastError: diagnosis, Revision: 7}
	private := []string{"fixture-user", "fixture-password", "private-feed", "path-token", "custom=", "private-value", "private-fragment"}
	view := publicSubscription(sub)
	if view.ID != sub.ID || view.Name != sub.Name || view.Revision != sub.Revision ||
		!strings.HasPrefix(view.URL, "https://subscription.example.invalid:8443/") {
		t.Fatal("subscription view lost its public metadata")
	}
	import20CheckRedacted(t, view, private...)
	link := import20Link("synthetic", 31, "/fixture-private")
	diff := SubscriptionDiff{
		Subscription: sub, Preview: true,
		Changes: []SubscriptionNodeChange{{Type: "added", Name: "synthetic", Link: link}},
	}
	import20CheckRedacted(t, diff, private...)
	if sub.URL != raw || sub.LastError != diagnosis || diff.Subscription.URL != raw ||
		diff.Subscription.LastError != diagnosis || diff.Changes[0].Link != link {
		t.Fatal("public serialization mutated the original refresh data")
	}
	// A stored subscription still needs the original URL for the next refresh.
	b, err := json.Marshal(sub)
	var restored Subscription
	if err != nil || json.Unmarshal(b, &restored) != nil || restored.URL != raw {
		t.Fatal("internal subscription storage lost the refresh URL")
	}
}

func TestImport20NewEgressFirstValidURI(t *testing.T) {
	first := import20Link("first", 31, "/fixture-private")
	second := import20Link("second", 0, "")
	malformed := strings.Replace(first, "pqv=", "pqv=!", 1)
	list := "#  俿\r\n" + malformed + "\r\n\r\n" + first + "\r\n" + second
	if len(list)%3 == 0 {
		list += "\n"
	}
	for _, tc := range []struct {
		name, input, want string
	}{
		{"single", first, first},
		{"uppercase", strings.Replace(first, "vless:", "VLESS:", 1), first},
		{"mixed-case", strings.Replace(first, "vless:", "VlEsS:", 1), first},
		{"two-valid", first + "\n" + second, first},
		{"first-invalid", list, first},
		{"second-invalid", second + "\n" + malformed, second},
		{"std", base64.StdEncoding.EncodeToString([]byte(list)), first},
		{"raw-std", base64.RawStdEncoding.EncodeToString([]byte(list)), first},
		{"url", base64.URLEncoding.EncodeToString([]byte(list)), first},
		{"raw-url", base64.RawURLEncoding.EncodeToString([]byte(list)), first},
		{"encoded-single", base64.RawURLEncoding.EncodeToString([]byte(first)), first},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eg, err := NewEgress("", tc.input)
			if err != nil || eg == nil {
				t.Fatal("first valid share link not accepted")
			}
			if validateNodeLink(tc.input) != nil {
				t.Fatal("the workbench rejected an input accepted by the service")
			}
			if strings.ContainsAny(eg.NodeLink, "\r\n") || eg.ProxyConfigJSON == "" {
				t.Fatal("stored a list or omitted the proxy configuration")
			}
			import20CheckTransport(t, eg, tc.want)
			want, _ := url.Parse(tc.want)
			if eg.Name != want.Fragment {
				t.Fatal("name and connection parameters must be taken from the same node")
			}
			single, err := NewEgress("custom", tc.want)
			if err != nil || single.Name != "custom" || egressFingerprint(single) != egressFingerprint(eg) {
				t.Fatal("direct and wrapped forms produced different transport identities")
			}
		})
	}
}

func TestImport20NewEgressRejectsBrokenSingle(t *testing.T) {
	link := import20Link("invalid", 31, "/fixture-private")
	bad := strings.Replace(link, "pqv=", "pqv=!", 1)
	for _, tc := range []struct{ name, input string }{
		{"bad-pqv", bad},
		{"uppercase", strings.Replace(bad, "vless:", "VLESS:", 1)},
		{"base64", base64.StdEncoding.EncodeToString([]byte(bad))},
		{"missing-reality-key", strings.Replace(link, "pbk=", "other=", 1)},
		{"invalid-query-encoding", strings.Replace(link, "pqv=", "pqv=%ZZ", 1)},
		{"only-invalid", bad + "\n" + bad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eg, err := NewEgress("", tc.input)
			if err == nil || eg != nil {
				t.Fatal("invalid input was silently accepted as a different transport")
			}
			if validateNodeLink(tc.input) == nil {
				t.Fatal("the workbench accepted a broken link")
			}
			import20CheckRedacted(t, err.Error(), tc.input[:48])
		})
	}
}

func TestImport20FingerprintAndDuplicates(t *testing.T) {
	s := newFeatureService(t)
	a := import20Link("A", 31, "/fixture-private")
	key := import20Link("A", 32, "/fixture-private")
	path := import20Link("A", 31, "/fixture-private-2")
	rename := import20Link("renamed", 31, "/fixture-private")
	r, err := s.ImportEgresses("", strings.Join([]string{a, key, path, rename}, "\n"), true)
	if err != nil || r.Saved != 3 || r.Duplicate != 1 || len(r.Items) != 4 || r.Items[3].Kind != "duplicate" {
		t.Fatal("pqv and spx must affect identity, but a display name must not")
	}
	import20CheckRedacted(t, r)
	recheck, err := s.ImportEgresses("", key+"\n"+path, false)
	if err != nil || recheck.Duplicate != 2 || recheck.Valid != 0 {
		t.Fatal("already imported variants were not recognized")
	}
}

func TestImport20SubscriptionRefresh(t *testing.T) {
	s := newFeatureService(t)
	sub := Subscription{ID: NewID(), Name: "Synthetic", URL: "https://subscription.example.invalid/"}
	a := import20Link("first", 31, "/fixture-private")
	add, err := s.applySubscriptionBody(&sub, []byte(base64.StdEncoding.EncodeToString([]byte(a))), false)
	if err != nil || add.Added != 1 || len(sub.EgressIDs) != 1 {
		t.Fatal("new subscription did not add one node")
	}
	id := sub.EgressIDs[0]
	first, _ := s.Store.GetEgress(id)
	import20CheckTransport(t, first, a)
	rename := import20Link("renamed", 31, "/fixture-private")
	changed, err := s.applySubscriptionBody(&sub, []byte(rename), false)
	if err != nil || changed.Updated != 1 || len(sub.EgressIDs) != 1 || sub.EgressIDs[0] != id {
		t.Fatal("subscription rename must preserve the egress ID")
	}
	for _, next := range []string{
		import20Link("renamed", 32, "/fixture-private"),
		import20Link("renamed", 32, "/fixture-private-2"),
	} {
		before := sub.Revision
		preview, err := s.applySubscriptionBody(&sub, []byte(next), true)
		if err != nil || !preview.Preview || preview.Updated+preview.Added != 1 || preview.PreviewRevision != before || sub.Revision != before {
			t.Fatal("subscription transport change not detected in preview")
		}
		import20CheckRedacted(t, preview)
		applied, err := s.applySubscriptionBody(&sub, []byte(next), false)
		if err != nil || applied.Updated+applied.Added != 1 || len(sub.EgressIDs) != 1 || sub.Revision <= before {
			t.Fatal("subscription transport change was not committed")
		}
		eg, _ := s.Store.GetEgress(sub.EgressIDs[0])
		import20CheckTransport(t, eg, next)
		import20CheckRedacted(t, applied)
	}
}

func TestImport20RejectMalformedPQV(t *testing.T) {
	s := newFeatureService(t)
	link := import20Link("bad", 31, "/fixture-private")
	u, _ := url.Parse(link)
	q := u.Query()
	q.Set("pqv", "invalid")
	u.RawQuery = q.Encode()
	for _, input := range []string{u.String(), base64.RawURLEncoding.EncodeToString([]byte(u.String()))} {
		report, err := s.ImportEgresses("", input, false)
		if err != nil || report.Invalid != 1 || report.Valid != 0 || len(report.Issues) != 1 || report.Issues[0].Reason == "" {
			t.Fatal("invalid pqv silently accepted or missing itemized error")
		}
		import20CheckRedacted(t, report, input[:48])
	}
}

func TestImport20YAMLKeepsMihomo(t *testing.T) {
	const doc = `proxies:
  - name: YAML
    type: socks5
    server: fixture.example.invalid
    port: 1080
    username: fixture-user
    password: fixture-password
`
	s := newFeatureService(t)
	r, err := s.ImportEgresses("", doc, true)
	if err != nil || r.Saved != 1 || len(r.Items) != 1 {
		t.Fatal("multiline YAML was split or rejected")
	}
	eg, err := s.Store.GetEgress(r.Items[0].EgressID)
	if err != nil || isVLESSLink(eg.NodeLink) {
		t.Fatal("YAML lost its native format")
	}
	cfg, ok := egressClashProxy(eg)
	if !ok || cfg["type"] != "socks5" || cfg["password"] != "fixture-password" {
		t.Fatal("native Mihomo mapping lost YAML fields")
	}
	import20CheckRedacted(t, r)
}
