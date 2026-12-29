package sbx

import (
	"strings"
	"testing"
)

func TestCLISecondSandboxPorts68(t *testing.T) {
	g := fixtureGrant67()
	g.prior = "52135,52137,65535"
	if g.publicPorts(true) != "1-52134,52138-65534" || g.publicPorts(false) != "1-52134,52136,52138-65534" {
		t.Fatal("neighbor ports")
	}
	if !g.matchesPublicPorts([]string{"52138-65534", "1-52134"}, true) || g.matchesPublicPorts([]string{"1-52134,52137-65534"}, true) || g.matchesPublicPorts([]string{"*"}, false) {
		t.Fatal("exact range comparison")
	}
	g.prior = "52137"
	if g.publicPorts(false) != cliPublicExclusion(52137) || g.publicPorts(true) != "1-52135,52138-65535" {
		t.Fatal("rollback scope")
	}
	for _, s := range []string{"52136", "52135,52135", "52138,52135", "abc", "65536", "0", "80", "05555", "52138,", strings.Repeat("0", 4100)} {
		g.prior = s
		if g.publicPorts(false) != "" || g.publicPorts(true) != "" || g.matchesPublicPorts([]string{"*"}, false) {
			t.Fatal("invalid old ports")
		}
	}
}
