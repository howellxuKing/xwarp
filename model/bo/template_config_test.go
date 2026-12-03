package bo

import (
	"encoding/json"
	"testing"
)

func TestTemplateConfigJSONKeepsManualDomains(t *testing.T) {
	saved := SystemTemplateConfigBo{
		SystemName:         "XWarp",
		ClashDirectDomains: "direct.example\nhttps://0996zp.com/",
		ClashProxyDomains:  "proxy.example",
	}
	raw, err := json.Marshal(saved)
	if err != nil {
		t.Fatal(err)
	}
	var got SystemTemplateConfigBo
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.SystemName != saved.SystemName || got.ClashDirectDomains != saved.ClashDirectDomains || got.ClashProxyDomains != saved.ClashProxyDomains {
		t.Fatalf("template config dropped manual websites: %+v", got)
	}

	var legacy SystemTemplateConfigBo
	if err := json.Unmarshal([]byte(`{"systemName":"XWarp"}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.ClashDirectDomains != "" || legacy.ClashProxyDomains != "" {
		t.Fatalf("missing lists must stay empty: %+v", legacy)
	}
}
