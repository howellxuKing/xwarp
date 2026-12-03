package security

import (
	"encoding/json"
	"os"
	"strconv"
)

// GatewayConfig is the on-disk contract shared with xwarp-install.
// config/gateway.json may contain certificate paths and other installer fields;
// only the fields below are read, and certificate material is never returned.
type GatewayConfig struct {
	PanelPath        string `json:"panel_path"`
	PanelPort        int    `json:"panel_port"`
	SubscriptionPort int    `json:"subscription_port"`
	SubscriptionBase string `json:"subscription_base"`
}

// RuntimeGateway loads the public-surface settings.
// File values are overlaid by environment variables when those variables are non-empty:
// XWARP_GATEWAY_FILE, XWARP_PANEL_PATH, XWARP_PANEL_PORT, XWARP_SUBSCRIPTION_PORT, XWARP_SUBSCRIPTION_BASE_URL.
func RuntimeGateway() GatewayConfig {
	return LoadGateway(os.Getenv)
}

func LoadGateway(getenv func(string) string) GatewayConfig {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	path := getenv("XWARP_GATEWAY_FILE")
	if path == "" {
		path = "config/gateway.json"
	}
	cfg := GatewayConfig{PanelPath: "/"}
	if data, err := os.ReadFile(path); err == nil {
		var parsed GatewayConfig
		if json.Unmarshal(data, &parsed) == nil {
			cfg = parsed
			if cfg.PanelPath == "" {
				cfg.PanelPath = "/"
			}
		}
	}
	if v := getenv("XWARP_PANEL_PATH"); v != "" {
		cfg.PanelPath = v
	}
	if v := getenv("XWARP_PANEL_PORT"); v != "" {
		port, err := strconv.Atoi(v)
		if err != nil {
			cfg.PanelPort = -1
		} else {
			cfg.PanelPort = port
		}
	}
	if v := getenv("XWARP_SUBSCRIPTION_PORT"); v != "" {
		port, err := strconv.Atoi(v)
		if err != nil {
			cfg.SubscriptionPort = -1
		} else {
			cfg.SubscriptionPort = port
		}
	}
	if v := getenv("XWARP_SUBSCRIPTION_BASE_URL"); v != "" {
		cfg.SubscriptionBase = v
	}
	return cfg
}
