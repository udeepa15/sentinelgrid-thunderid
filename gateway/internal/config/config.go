package config

import (
	"os"
	"strings"
)

// Config holds runtime configuration for the SentinelGrid MCP + A2A Gateway.
type Config struct {
	GatewayPort               string
	GatewayBaseURL            string
	AuthEnforce               bool
	ThunderIDBaseURL          string
	ThunderIDIssuer           string
	ThunderIDAudience         string
	ThunderIDJWKSURL          string
	ThunderIDAuthZENURL       string
	ThunderIDDirectAuthSecret string
	ESP32ActuatorURL          string
}

// Load reads gateway configuration from environment variables with Phase 1 defaults.
func Load() Config {
	thunderBase := getEnv("THUNDERID_BASE_URL", "http://localhost:8090")
	port := getEnv("GATEWAY_PORT", "8080")

	return Config{
		GatewayPort:               port,
		GatewayBaseURL:            strings.TrimRight(getEnv("GATEWAY_BASE_URL", "http://localhost:"+port), "/"),
		AuthEnforce:               parseBool(getEnv("AUTH_ENFORCE", "false")),
		ThunderIDBaseURL:          strings.TrimRight(thunderBase, "/"),
		ThunderIDIssuer:           getEnv("THUNDERID_ISSUER", thunderBase),
		ThunderIDAudience:         getEnv("THUNDERID_AUDIENCE", "actuator-gateway"),
		ThunderIDJWKSURL:          getEnv("THUNDERID_JWKS_URL", strings.TrimRight(thunderBase, "/")+"/.well-known/jwks.json"),
		ThunderIDAuthZENURL:       getEnv("THUNDERID_AUTHZEN_URL", strings.TrimRight(thunderBase, "/")+"/access/v1/evaluation"),
		ThunderIDDirectAuthSecret: getEnv("THUNDERID_DIRECT_AUTH_SECRET", ""),
		ESP32ActuatorURL:          strings.TrimRight(getEnv("ESP32_ACTUATOR_URL", "http://192.168.1.51:80"), "/"),
	}
}

func getEnv(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok && strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}

func parseBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}
