package sbx

import "testing"

func TestVlessOutboundParse(t *testing.T) {
	link := "vless://00000000-0000-4000-8000-000000000001@node.example.invalid:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=service.example.invalid&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef&type=tcp&headerType=none&spx=%2Fsample#fixture"
	ob, err := vlessOutbound(link)
	if err != nil {
		t.Fatal(err)
	}
	if ob["protocol"] != "vless" {
		t.Fatalf("protocol=%v", ob["protocol"])
	}
	ss := ob["streamSettings"].(map[string]any)
	if ss["security"] != "reality" || ss["network"] != "tcp" {
		t.Fatalf("stream=%v", ss)
	}
	if ss["sockopt"].(map[string]any)["domainStrategy"] != "UseIP" {
		t.Fatalf("sockopt=%v", ss["sockopt"])
	}
	rs := ss["realitySettings"].(map[string]any)
	if rs["publicKey"] != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || rs["spiderX"] != "/sample" || rs["shortId"] != "0123456789abcdef" {
		t.Fatalf("reality=%v", rs)
	}
}

func TestXrayConfigHasDoH(t *testing.T) {
	ob, err := vlessOutbound("vless://00000000-0000-4000-8000-000000000001@node.example.invalid:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=service.example.invalid&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef&type=tcp")
	if err != nil {
		t.Fatal(err)
	}
	data := string(renderXrayConfig(18999, ob))
	if !contains(data, "https+local://1.1.1.1/dns-query") || !contains(data, "UseIP") || !contains(data, "18999") {
		t.Fatalf("bad xray config: %s", data)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
