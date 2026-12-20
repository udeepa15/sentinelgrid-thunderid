package mcp

import (
	"encoding/json"
	"net/http"

	"github.com/udeepa15/sentinelgrid/gateway/internal/config"
)

// ProtectedResourceMetadata models RFC 9728 OAuth 2.0 Protected Resource Metadata.
type ProtectedResourceMetadata struct {
	Resource                      string   `json:"resource"`
	AuthorizationServers          []string `json:"authorization_servers"`
	JWKSURI                       string   `json:"jwks_uri"`
	ScopesSupported               []string `json:"scopes_supported"`
	BearerMethodsSupported        []string `json:"bearer_methods_supported"`
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported"`
}

// AgentCard models the Agent-to-Agent (A2A) /.well-known/agent-card.json discovery document.
type AgentCard struct {
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	URL            string          `json:"url"`
	Version        string          `json:"version"`
	Capabilities   AgentCapability `json:"capabilities"`
	Authentication AgentAuthScheme `json:"authentication"`
	Skills         []AgentSkill    `json:"skills"`
}

type AgentCapability struct {
	Streaming         bool `json:"streaming"`
	PushNotifications bool `json:"pushNotifications"`
	HITLStepUp        bool `json:"hitlStepUp"`
}

type AgentAuthScheme struct {
	Schemes              []string `json:"schemes"`
	ProtectedResourceURL string   `json:"protectedResourceUrl"`
}

type AgentSkill struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Scopes      []string `json:"scopes"`
}

// RegisterDiscoveryRoutes mounts RFC 9728 and A2A discovery endpoints onto mux.
func RegisterDiscoveryRoutes(mux *http.ServeMux, cfg config.Config) {
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", func(w http.ResponseWriter, _ *http.Request) {
		meta := ProtectedResourceMetadata{
			Resource:             cfg.ThunderIDAudience,
			AuthorizationServers: []string{cfg.ThunderIDIssuer},
			JWKSURI:              cfg.ThunderIDJWKSURL,
			ScopesSupported: []string{
				"rack:telemetry:read",
				"rack:cooling:start",
				"rack:power:cut",
				"rack:hitl:decide",
			},
			BearerMethodsSupported:        []string{"header", "dpop"},
			DPoPSigningAlgValuesSupported: []string{"ES256"},
		}
		writeJSON(w, http.StatusOK, meta)
	})

	mux.HandleFunc("GET /.well-known/agent-card.json", func(w http.ResponseWriter, _ *http.Request) {
		card := AgentCard{
			Name:        "SentinelGrid Actuator Gateway",
			Description: "Zero-Trust MCP + A2A Edge Actuator Gateway secured by ThunderID DPoP & AuthZEN.",
			URL:         cfg.GatewayBaseURL + "/mcp",
			Version:     "0.1.0",
			Capabilities: AgentCapability{
				Streaming:         false,
				PushNotifications: false,
				HITLStepUp:        true,
			},
			Authentication: AgentAuthScheme{
				Schemes:              []string{"DPoP"},
				ProtectedResourceURL: cfg.GatewayBaseURL + "/.well-known/oauth-protected-resource",
			},
			Skills: []AgentSkill{
				{
					ID:          "get_rack_status",
					Name:        "Get Rack Status",
					Description: "Read temperature, cooling fan state, and main power status.",
					Scopes:      []string{"rack:telemetry:read"},
				},
				{
					ID:          "start_cooling",
					Name:        "Start Auxiliary Cooling",
					Description: "Enable auxiliary rack cooling fans on the ESP32 actuator node.",
					Scopes:      []string{"rack:cooling:start"},
				},
				{
					ID:          "cut_power",
					Name:        "Emergency Cut Power (HITL-gated)",
					Description: "Queue an emergency rack power cut requiring physical HITL hardware switch approval.",
					Scopes:      []string{"rack:power:cut"},
				},
				{
					ID:          "check_approval",
					Name:        "Check HITL Approval Status",
					Description: "Poll the current approval state of a queued HITL request_id.",
					Scopes:      []string{"rack:telemetry:read"},
				},
			},
		}
		writeJSON(w, http.StatusOK, card)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
