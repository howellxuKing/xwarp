package security

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSubscriptionLinkOmitsPanelPortAndAdminPath(t *testing.T) {
	cfg := GatewayConfig{
		PanelPath:        "/p-0123456789abcdef0123456789abcdef/",
		PanelPort:        50240,
		SubscriptionPort: 443,
		SubscriptionBase: "https://aa.xwarp.me",
	}
	link, err := SubscriptionLink("Abcd1234TokenValue", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if link != "https://aa.xwarp.me/api/auth/subscribe/Abcd1234TokenValue" {
		t.Fatalf("link = %s", link)
	}
	if strings.Contains(link, "50240") || strings.Contains(link, ":443") || strings.Contains(link, "/p-") {
		t.Fatalf("public link exposes the panel: %s", link)
	}
	register, err := RegisterLink(cfg)
	if err != nil || register != "https://aa.xwarp.me/register" {
		t.Fatalf("register link = %s (%v)", register, err)
	}
	if strings.Contains(register, "50240") || strings.Contains(register, "/p-") {
		t.Fatal(register)
	}
}

func TestExplicit443IsOmittedFromIssuedLinks(t *testing.T) {
	cfg := GatewayConfig{PanelPort: 50240, SubscriptionPort: 443, SubscriptionBase: "https://aa.xwarp.me:443/"}
	link, err := SubscriptionLink("abcdefghijklmnop", cfg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := http.NewRequest(http.MethodGet, link, nil)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.URL.Port() != "" || parsed.URL.Hostname() != "aa.xwarp.me" || parsed.URL.Path != "/api/auth/subscribe/abcdefghijklmnop" {
		t.Fatalf("normalized URL = %s", link)
	}
}

func TestConfiguredPanelPortIsNeverIssued(t *testing.T) {
	cases := []GatewayConfig{
		{PanelPort: 50240, SubscriptionPort: 443, SubscriptionBase: "https://aa.xwarp.me:50240"},
		{PanelPort: 50240, SubscriptionPort: 443, SubscriptionBase: "https://aa.xwarp.me/p-secret/"},
		{PanelPort: 50240, SubscriptionPort: 443, SubscriptionBase: "http://aa.xwarp.me"},
		{PanelPort: 443, SubscriptionPort: 443, SubscriptionBase: "https://aa.xwarp.me"},
		{PanelPort: 50240, SubscriptionPort: 8443, SubscriptionBase: "https://aa.xwarp.me"},
		{PanelPort: 50240, SubscriptionPort: 443, SubscriptionBase: "https://user:pass@aa.xwarp.me"},
	}
	for _, cfg := range cases {
		link, err := SubscriptionLink("abcdefghijklmnop", cfg)
		if err == nil || link != "" || !strings.Contains(err.Error(), "port 443") {
			t.Fatalf("accepted %q -> %s %v", cfg.SubscriptionBase, link, err)
		}
		if strings.Contains(err.Error(), "50240") || strings.Contains(err.Error(), "p-secret") || strings.Contains(err.Error(), "pass") {
			t.Fatalf("error echoes the rejected origin: %v", err)
		}
		register, registerErr := RegisterLink(cfg)
		if register != "" || registerErr == nil {
			t.Fatalf("register link issued for %q", cfg.SubscriptionBase)
		}
	}
}

func TestUnconfiguredOriginKeepsRelativeSubscriptionLink(t *testing.T) {
	link, err := SubscriptionLink("abcdefghijklmnop", GatewayConfig{PanelPort: 50240, PanelPath: "/p-secret/"})
	if err != nil {
		t.Fatal(err)
	}
	if link != "/api/auth/subscribe/abcdefghijklmnop" {
		t.Fatal(link)
	}
	if strings.Contains(link, "50240") || strings.Contains(link, "p-secret") || strings.Contains(link, "https://") {
		t.Fatal(link)
	}
	register, err := RegisterLink(GatewayConfig{})
	if err != nil || register != "" {
		t.Fatalf("unset register link = %q %v", register, err)
	}
}

func TestInstallerGatewayFileDoesNotLeakPanelMaterial(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.json")
	body := `{
		"panel_domain": "aa.xwarp.me",
		"subscription_domain": "aa.xwarp.me",
		"panel_path": "/p-0123456789abcdef0123456789abcdef/",
		"panel_port": 50240,
		"subscription_port": 443,
		"subscription_base": "https://aa.xwarp.me:50240/admin",
		"certificate": "/tpdata/cert/secret.crt",
		"private_key": "/tpdata/cert/secret.key"
	}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	getenv := func(key string) string {
		if key == "XWARP_GATEWAY_FILE" {
			return path
		}
		if key == "XWARP_SUBSCRIPTION_BASE_URL" {
			return "https://aa.xwarp.me"
		}
		return ""
	}
	cfg := LoadGateway(getenv)
	link, err := SubscriptionLink("abcdefghijklmnop", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if link != "https://aa.xwarp.me/api/auth/subscribe/abcdefghijklmnop" {
		t.Fatal(link)
	}
	for _, secret := range []string{"50240", "secret.key", "secret.crt", "/p-0123456789abcdef", "/admin"} {
		if strings.Contains(link, secret) {
			t.Fatalf("link contains %s", secret)
		}
	}
}

func TestPublicGateRejectsAdminSurface(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	engine.Use(PublicSurfaceGate())
	engine.NoRoute(func(c *gin.Context) { c.Status(http.StatusNoContent) })

	denied := []struct{ method, path string }{
		{http.MethodPost, "/api/auth/login"},
		{http.MethodGet, "/api/auth/entry/verify"},
		{http.MethodPost, "/api/auth/entry/open"},
		{http.MethodGet, "/api/auth/entry/open?key=secret"},
		{http.MethodGet, "/api/account/clashSubscribe"},
		{http.MethodPost, "/api/account/createAccount"},
		{http.MethodGet, "/api/node/selectNodePage"},
		{http.MethodPost, "/api/system/updateSystemById"},
		{http.MethodGet, "/api/security/status"},
		{http.MethodGet, "/api/security/diagnostics"},
		{http.MethodGet, "/p-0123456789abcdef/api/auth/subscribe/abcdefghijklmnop"},
		{http.MethodGet, "/api/auth/subscribe"},
		{http.MethodGet, "/api/auth/subscribe/"},
		{http.MethodPost, "/api/auth/subscribe/abcdefghijklmnop"},
		{http.MethodGet, "/api/auth/subscribe/abc/def"},
		{http.MethodGet, "/api/%2e%2e/auth/login"},
		{http.MethodGet, "/api/auth/subscribe/%2e%2e"},
		{http.MethodGet, "/api/auth/register"},
	}
	for _, tc := range denied {
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("%s %s reached the public surface: %d", tc.method, tc.path, recorder.Code)
		}
	}

	allowed := []struct{ method, path string }{
		{http.MethodGet, "/api/auth/health"},
		{http.MethodPost, "/api/auth/register"},
		{http.MethodGet, "/api/auth/setting"},
		{http.MethodGet, "/api/auth/subscribe/abcdefghijklmnop"},
		{http.MethodGet, "/api/auth/generateCaptcha"},
		{http.MethodGet, "/api/auth/generateCaptcha/"},
		{http.MethodGet, "/api/image/logo"},
	}
	for _, tc := range allowed {
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, httptest.NewRequest(tc.method, tc.path, nil))
		if recorder.Code != http.StatusNoContent {
			t.Fatalf("%s %s blocked on the public surface: %d", tc.method, tc.path, recorder.Code)
		}
	}
}

func TestPublicListenStaysOffThePanelAndExternalPorts(t *testing.T) {
	addr, err := PublicListenAddress(func(string) string { return "" }, 8081)
	if err != nil || addr != "" {
		t.Fatalf("default listener = %q %v", addr, err)
	}
	enabled := map[string]string{"XWARP_PUBLIC_LISTEN": "1"}
	addr, err = PublicListenAddress(func(key string) string { return enabled[key] }, 8081)
	if err != nil || addr != "127.0.0.1:8083" {
		t.Fatalf("enabled listener = %q %v", addr, err)
	}
	for _, raw := range []string{"443", "80", "8081", "0"} {
		_, err = PublicListenAddress(func(key string) string {
			if key == "XWARP_PUBLIC_LISTEN" {
				return "1"
			}
			if key == "XWARP_PUBLIC_PORT" {
				return raw
			}
			return ""
		}, 8081)
		if err == nil {
			t.Fatalf("port %s accepted", raw)
		}
	}
	_, err = PublicListenAddress(func(key string) string {
		if key == "XWARP_PUBLIC_LISTEN" {
			return "1"
		}
		if key == "XWARP_PUBLIC_BIND" {
			return "0.0.0.0"
		}
		return ""
	}, 8081)
	if err == nil {
		t.Fatal("public listener accepted a non-loopback bind")
	}
}
