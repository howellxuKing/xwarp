package security

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	// PublicHTTPSPort is the external port for registration and subscription.
	// The admin panel keeps its own port (commonly 50240) and is never written into these URLs.
	PublicHTTPSPort = 443
	// PublicAPIPort is the loopback port the public listener uses when XWARP_PUBLIC_LISTEN=1.
	// It is not the external HTTPS port. The reverse proxy on port 443 forwards to this port.
	PublicAPIPort = 8083
)

var (
	// ErrPublicOrigin means subscription_base is set but is not an https origin on port 443
	// with an empty path. The configured value is intentionally not included.
	ErrPublicOrigin = errors.New("public subscription base must be https on port 443 with no path")
	// ErrSubscriptionToken means the token cannot be placed in a public path.
	ErrSubscriptionToken = errors.New("subscription token cannot be placed in a public URL")
)

var subscriptionTokenPattern = regexp.MustCompile(`^[A-Za-z0-9+=_-]{1,256}$`)

// PublicOrigin returns the canonical https origin used for registration and subscription links.
// An empty subscription_base returns "", nil so existing installs keep relative links until configured.
func PublicOrigin(cfg GatewayConfig) (string, error) {
	raw := strings.TrimSpace(cfg.SubscriptionBase)
	if raw == "" {
		return "", nil
	}
	if cfg.PanelPort != 0 && (cfg.PanelPort < 1 || cfg.PanelPort > 65535 || cfg.PanelPort == PublicHTTPSPort) {
		return "", ErrPublicOrigin
	}
	if cfg.SubscriptionPort != 0 && cfg.SubscriptionPort != PublicHTTPSPort {
		return "", ErrPublicOrigin
	}
	parsed, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.User != nil {
		return "", ErrPublicOrigin
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return "", ErrPublicOrigin
	}
	path := parsed.EscapedPath()
	if path != "" && path != "/" {
		return "", ErrPublicOrigin
	}
	if port := parsed.Port(); port != "" && port != strconv.Itoa(PublicHTTPSPort) {
		return "", ErrPublicOrigin
	}
	host := parsed.Hostname()
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\@*") {
		return "", ErrPublicOrigin
	}
	if strings.Contains(host, ":") {
		return "https://[" + host + "]", nil
	}
	return "https://" + host, nil
}

// RegisterLink is the user-facing registration page on the public origin.
// Empty when the public origin is not configured. Invalid configuration returns ErrPublicOrigin.
func RegisterLink(cfg GatewayConfig) (string, error) {
	origin, err := PublicOrigin(cfg)
	if err != nil || origin == "" {
		return "", err
	}
	return origin + "/register", nil
}

// SubscriptionLink builds the Clash subscription URL.
// A configured 443 origin produces an absolute URL with no port and no admin path.
// An unset origin produces a relative path so an upgrade does not change unconfigured servers.
func SubscriptionLink(token string, cfg GatewayConfig) (string, error) {
	if !subscriptionTokenPattern.MatchString(token) {
		return "", ErrSubscriptionToken
	}
	escaped := url.PathEscape(token)
	path := "/api/auth/subscribe/" + escaped
	origin, err := PublicOrigin(cfg)
	if err != nil {
		return "", err
	}
	if origin == "" {
		return path, nil
	}
	return origin + path, nil
}

// AllowPublicRequest reports whether a request may be served on the public 443 surface.
// The admin panel routes, including login and the entry gate, are rejected.
func AllowPublicRequest(method, requestPath string) bool {
	if requestPath == "" || requestPath[0] != '/' {
		return false
	}
	if strings.Contains(requestPath, `\`) || strings.Contains(requestPath, "..") || strings.Contains(requestPath, "//") {
		return false
	}
	lower := strings.ToLower(requestPath)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return false
	}
	switch {
	case method == http.MethodGet && requestPath == "/api/auth/health":
		return true
	case method == http.MethodPost && requestPath == "/api/auth/register":
		return true
	case method == http.MethodGet && requestPath == "/api/auth/setting":
		return true
	case method == http.MethodGet && strings.HasPrefix(requestPath, "/api/auth/subscribe/"):
		token := strings.TrimPrefix(requestPath, "/api/auth/subscribe/")
		return token != "" && subscriptionTokenPattern.MatchString(token)
	case method == http.MethodGet && (requestPath == "/api/auth/generateCaptcha" || requestPath == "/api/auth/generateCaptcha/"):
		return true
	case method == http.MethodGet && requestPath == "/api/image/logo":
		return true
	default:
		return false
	}
}

func unsafeEncodedPath(path string) bool {
	lower := strings.ToLower(path)
	return strings.Contains(path, "..") || strings.Contains(path, `\`) || strings.Contains(path, "//") ||
		strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c")
}

// PublicSurfaceGate rejects every route that is not part of the public registration
// and subscription surface. Mount it only on the public listener.
func PublicSurfaceGate() gin.HandlerFunc {
	return func(c *gin.Context) {
		encoded := c.Request.URL.EscapedPath()
		if encoded == "" {
			encoded = c.Request.URL.Path
		}
		if !AllowPublicRequest(c.Request.Method, c.Request.URL.Path) || unsafeEncodedPath(encoded) {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		c.Next()
	}
}

// PublicListenAddress is the loopback socket for the public listener.
// An empty address with a nil error means the listener is disabled.
// External HTTPS stays on port 443 at the reverse proxy; this socket is not 443 and not the panel port.
func PublicListenAddress(getenv func(string) string, adminPort int) (string, error) {
	if getenv == nil || getenv("XWARP_PUBLIC_LISTEN") != "1" {
		return "", nil
	}
	bind := getenv("XWARP_PUBLIC_BIND")
	if bind == "" {
		bind = "127.0.0.1"
	}
	ip := net.ParseIP(bind)
	if ip == nil || !ip.IsLoopback() {
		return "", errors.New("public listener must bind a loopback address")
	}
	port := PublicAPIPort
	if raw := getenv("XWARP_PUBLIC_PORT"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1024 || parsed > 65535 {
			return "", errors.New("public listener port must be between 1024 and 65535")
		}
		port = parsed
	}
	if port == adminPort || port == PublicHTTPSPort {
		return "", errors.New("public listener must not use the admin API port or external port 443")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
}
