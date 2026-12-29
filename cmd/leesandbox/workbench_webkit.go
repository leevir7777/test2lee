package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
)

// This policy is also tested on non-Apple builders. The cookie never enters
// the injected script or URL. The script never contains a focus credential.
type webKitSession struct {
	cookieName, cookieValue string
	script, rules           string
}

func newWebKitSession(page, origin, token string) (webKitSession, error) {
	var invalid = errors.New("无法验证工作台地址或会话")
	u, err := url.Parse(page)
	if err != nil || u == nil || u.User != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		return webKitSession{}, invalid
	}
	p, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || p == 0 || origin != "http://127.0.0.1:"+strconv.FormatUint(p, 10) || page != origin+"/" {
		return webKitSession{}, invalid
	}
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != token {
		return webKitSession{}, invalid
	}
	var randomness [48]byte
	if _, err = rand.Read(randomness[:]); err != nil {
		return webKitSession{}, err
	}
	// WebKit's cookie scope excludes ports. Filter every network resource
	// (not only navigations) to the precise, ephemeral loopback port.
	item := func(match, action string) map[string]map[string]string {
		return map[string]map[string]string{
			"trigger": {"url-filter": match}, "action": {"type": action},
		}
	}
	allow := "^" + regexp.QuoteMeta(page)
	rules, err := json.Marshal([]map[string]map[string]string{
		item(".*", "block"),
		item(allow, "ignore-previous-rules"),
		item("^blob:"+regexp.QuoteMeta(page), "ignore-previous-rules"),
		item("^data:image/", "ignore-previous-rules"),
	})
	if err != nil {
		return webKitSession{}, err
	}
	js := fmt.Sprintf("if (window===window.top && location.href.split('#',1)[0]===%q) {"+
		"Object.defineProperties(window,{alert:{value:()=>{}},confirm:{value:()=>false},prompt:{value:()=>null},"+
		"__leeDesktopKey:{value:%q}});}", page, token)
	return webKitSession{
		cookieName:  "lee_" + hex.EncodeToString(randomness[:16]),
		cookieValue: hex.EncodeToString(randomness[16:]),
		script:      js, rules: string(rules),
	}, nil
}
