package subscriptionrules

import (
	"strings"
	"testing"

	"trojan-panel/model/constant"
)

func TestManualRulesNormalizeBareDomainsAndKeepSpecificForms(t *testing.T) {
	got := ManualRules(
		"https://proxy.example/path\nDOMAIN-KEYWORD,OpenAI\nnot a domain\n# comment",
		"www.direct.example\n*.wild.example\nDOMAIN,only.example.com\nhttps://0996zp.com/\na.com, b.com\nMATCH,DIRECT\nRULE-SET,direct,DIRECT",
	)
	for _, want := range []string{
		"DOMAIN-SUFFIX,proxy.example,PROXY",
		"DOMAIN-KEYWORD,openai,PROXY",
		"DOMAIN-SUFFIX,direct.example,DIRECT",
		"DOMAIN-SUFFIX,wild.example,DIRECT",
		"DOMAIN,only.example.com,DIRECT",
		"DOMAIN-SUFFIX,0996zp.com,DIRECT",
		"DOMAIN-SUFFIX,a.com,DIRECT",
		"DOMAIN-SUFFIX,b.com,DIRECT",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "MATCH,") || strings.Contains(got, "RULE-SET,") || strings.Contains(got, "not a domain") {
		t.Fatalf("invalid lines were emitted:\n%s", got)
	}
	proxyAt := strings.Index(got, "DOMAIN-SUFFIX,proxy.example,PROXY")
	directAt := strings.Index(got, "DOMAIN-SUFFIX,direct.example,DIRECT")
	if proxyAt < 0 || directAt < 0 || proxyAt > directAt {
		t.Fatalf("proxy rules must precede direct rules:\n%s", got)
	}
	if ManualRules("", " \r\n# nothing\n") != "" {
		t.Fatal("empty website lists must not produce rules")
	}
}

func TestManualRulesKeepExplicitHostAndIPForms(t *testing.T) {
	got := ManualRules("DOMAIN,www.example.com\nIP-CIDR,203.0.113.0/24,DIRECT,no-resolve", "PROCESS-NAME,Custom.exe")
	for _, want := range []string{
		"DOMAIN,www.example.com,PROXY",
		"IP-CIDR,203.0.113.0/24,PROXY,no-resolve",
		"PROCESS-NAME,Custom.exe,DIRECT",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %s in:\n%s", want, got)
		}
	}
}

func TestSavedManualSitesAppearAfterProcessRules(t *testing.T) {
	custom := ManualRules("proxy.example.com\nhttps://both.example/a", "direct.example.com\nDOMAIN,only-this.example.com\nboth.example")
	got, err := Compose(constant.ClashRules, custom, constant.ClashLocalRules)
	if err != nil {
		t.Fatal(err)
	}
	rules := ruleList(t, got)
	assertProcessBlock(t, rules)
	order := []string{
		constant.ClashProcessDirectRuleWeixin,
		"DOMAIN-SUFFIX,proxy.example.com,PROXY",
		"DOMAIN-SUFFIX,both.example,PROXY",
		"DOMAIN-SUFFIX,direct.example.com,DIRECT",
		"DOMAIN,only-this.example.com,DIRECT",
		"DOMAIN-SUFFIX,both.example,DIRECT",
		"DOMAIN-SUFFIX,qq.com,DIRECT",
		"RULE-SET,direct,DIRECT",
		"RULE-SET,cncidr,DIRECT,no-resolve",
		"MATCH,PROXY",
	}
	previous := -1
	for _, rule := range order {
		at := indexOf(rules, rule)
		if at < 0 || at <= previous {
			t.Fatalf("%s at %d, previous %d\n%s", rule, at, previous, strings.Join(rules, "\n"))
		}
		previous = at
	}
	if !strings.Contains(got, "rule-providers:") || !strings.Contains(got, "Loyalsoldier/clash-rules@release/direct.txt") || !strings.Contains(got, "Loyalsoldier/clash-rules@release/cncidr.txt") {
		t.Fatal("rule providers were dropped")
	}
	comment := strings.Index(got, "手动网站例外在本地规则之后生效")
	manual := strings.Index(got, "DOMAIN-SUFFIX,proxy.example.com,PROXY")
	mainland := strings.Index(got, "常用国内站点保底")
	if comment < 0 || mainland < 0 || !(comment < manual && manual < mainland) {
		t.Fatalf("manual rules are not under the template comment:\n%s", got)
	}
	if policyFor(rules, conn{process: "WeChat.exe", host: "proxy.example.com"}) != "DIRECT" {
		t.Fatal("WeChat must stay direct even for a saved proxy website")
	}
	if policyFor(rules, conn{process: "chrome.exe", host: "proxy.example.com"}) != "PROXY" {
		t.Fatal("saved proxy website did not win over the rule sets")
	}
	if policyFor(rules, conn{host: "direct.example.com"}) != "DIRECT" || policyFor(rules, conn{host: "www.direct.example.com"}) != "DIRECT" {
		t.Fatal("saved direct website did not match the domain and its subdomains")
	}
	if policyFor(rules, conn{host: "only-this.example.com"}) != "DIRECT" || policyFor(rules, conn{host: "www.only-this.example.com"}) != "PROXY" {
		t.Fatal("explicit DOMAIN rule must match only that host")
	}
	if policyFor(rules, conn{host: "both.example"}) != "PROXY" {
		t.Fatal("a domain saved in both fields must be proxied")
	}
	if policyFor(rules, conn{host: "www.qq.com"}) != "DIRECT" || policyFor(rules, conn{host: "www.google.com"}) != "PROXY" {
		t.Fatal("mainland baseline or foreign fallback changed")
	}

	empty, err := Compose(constant.ClashRules, ManualRules("", ""), constant.ClashLocalRules)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(empty, "proxy.example.com") || strings.Contains(empty, "direct.example.com") {
		t.Fatal("empty website lists changed the subscription")
	}
	bare, err := Compose(constant.ClashRules, "", constant.ClashLocalRules)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(empty) != strings.TrimSpace(bare) {
		t.Fatal("empty website lists changed the composed rules")
	}
}
