package router

import (
	"github.com/gin-gonic/gin"
	"trojan-panel/api"
	"trojan-panel/middleware"
	"trojan-panel/security"
)

// PublicRouter is the registration and subscription listener forwarded from external port 443.
// It does not serve login, the panel entry gate, or any management API.
// The admin listener keeps those public routes as well until an upgraded proxy stops sending users to the panel port.
func PublicRouter(router *gin.Engine) {
	router.Use(middleware.RateLimiterHandler(), middleware.LogHandler(), security.PublicSurfaceGate())
	public := router.Group("/api")
	auth := public.Group("/auth")
	auth.GET("/health", func(c *gin.Context) { c.Status(204) })
	auth.POST("/register", middleware.LoginRateLimit(), api.Register)
	auth.GET("/setting", api.Setting)
	auth.GET("/subscribe/:token", api.Subscribe)
	auth.GET("/generateCaptcha", api.GenerateCaptcha)
	public.GET("/image/logo", api.GetLogo)
}
