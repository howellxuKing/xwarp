package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/sirupsen/logrus"
	"trojan-panel/api"
	"trojan-panel/core"
	"trojan-panel/dao"
	"trojan-panel/dao/redis"
	"trojan-panel/middleware"
	"trojan-panel/model/constant"
	"trojan-panel/router"
	"trojan-panel/security"
)

func main() {
	defer releaseResource()
	serverConfig := core.Config.ServerConfig
	r := newEngine()
	router.Router(r)
	startPublicSurface(serverConfig.Port)
	warnRejectedPublicOrigin()
	bind := os.Getenv("XWARP_API_BIND")
	if bind == "" {
		bind = "127.0.0.1"
	}
	if err := r.Run(fmt.Sprintf("%s:%d", bind, serverConfig.Port)); err != nil {
		panic(err)
	}
}

func trustedProxies() []string {
	raw := os.Getenv("XWARP_TRUSTED_PROXIES")
	if raw == "" {
		return []string{"127.0.0.1", "::1"}
	}
	return strings.Split(raw, ",")
}

func newEngine() *gin.Engine {
	r := gin.New()
	r.Use(middleware.SafeRecovery())
	if err := r.SetTrustedProxies(trustedProxies()); err != nil {
		panic(err)
	}
	return r
}

// startPublicSurface listens on loopback for registration and subscription when XWARP_PUBLIC_LISTEN=1.
// External port 443 is the reverse proxy's job. The admin API keeps serverConfig.Port.
func startPublicSurface(adminPort int) {
	addr, err := security.PublicListenAddress(os.Getenv, adminPort)
	if err != nil {
		panic(err)
	}
	if addr == "" {
		return
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	engine := newEngine()
	router.PublicRouter(engine)
	server := &http.Server{Addr: addr, Handler: engine, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			panic(err)
		}
	}()
}

func warnRejectedPublicOrigin() {
	gateway := security.RuntimeGateway()
	if strings.TrimSpace(gateway.SubscriptionBase) == "" {
		return
	}
	if _, err := security.PublicOrigin(gateway); err != nil {
		logrus.Warn("public subscription base is set but was rejected; subscription links are withheld until it is an https origin on port 443 with an empty path")
	}
}

func init() {
	core.InitConfig()
	middleware.InitLog()
	dao.InitMySQL()
	if err := dao.InitSecurity(); err != nil {
		panic(err)
	}
	redis.InitRedis()
	if core.ResetAdminPassword {
		plain, err := security.RandomPassword(16)
		if err != nil {
			panic(err)
		}
		path := filepath.Join(constant.ConfigPath, "recovered-admin-"+security.Digest(plain)[:12]+".txt")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			panic(err)
		}
		_, writeErr := f.WriteString(plain + "\n")
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			os.Remove(path)
			panic("cannot persist recovered password")
		}
		username, resetErr := dao.ResetAdministrator(plain)
		if resetErr != nil {
			os.Remove(path)
			panic(resetErr)
		}
		if err := redis.Client.Key.RetryDel("trojan-panel:token:" + username); err != nil {
			panic(err)
		}
		fmt.Printf("Administrator login recovered. Read %s locally; remove after changing the password.\n", path)
		os.Exit(0)
	}
	middleware.InitCron()
	middleware.InitRateLimiter()
	api.InitValidator()
}

func releaseResource() {
	dao.CloseDb()
	redis.CloseRedis()
}
