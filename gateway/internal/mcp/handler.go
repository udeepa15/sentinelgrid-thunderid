package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/udeepa15/sentinelgrid/gateway/internal/auth"
	"github.com/udeepa15/sentinelgrid/gateway/internal/config"
	"github.com/udeepa15/sentinelgrid/gateway/internal/hitl"
)

// RackTelemetry models the current physical/simulated state of the server rack.
type RackTelemetry struct {
	RackID        string    `json:"rack_id"`
	TemperatureC  float64   `json:"temperature_c"`
	CurrentAmps   float64   `json:"current_amps"`
	CoolingActive bool      `json:"cooling_active"`
	PowerEnabled  bool      `json:"power_enabled"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// JSONRPCRequest models an incoming MCP JSON-RPC 2.0 request envelope.
type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// JSONRPCResponse models an outgoing MCP JSON-RPC 2.0 response envelope.
type JSONRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id"`
	Result  any           `json:"result,omitempty"`
	Error   *JSONRPCError `json:"error,omitempty"`
}

type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// Handler coordinates Zero-Trust authentication, AuthZEN policy checks, MCP tool execution, and HITL state.
type Handler struct {
	cfg       config.Config
	jwks      *auth.JWKSVerifier
	dpop      *auth.DPoPVerifier
	pdp       auth.Evaluator
	hitlStore *hitl.Store

	rackMu sync.RWMutex
	rack   RackTelemetry
}

// NewHandler creates the MCP + HITL HTTP handler.
func NewHandler(
	cfg config.Config,
	jwks *auth.JWKSVerifier,
	dpop *auth.DPoPVerifier,
	pdp auth.Evaluator,
	store *hitl.Store,
) *Handler {
	return &Handler{
		cfg:       cfg,
		jwks:      jwks,
		dpop:      dpop,
		pdp:       pdp,
		hitlStore: store,
		rack: RackTelemetry{
			RackID:        "rack-alpha-01",
			TemperatureC:  48.7,
			CurrentAmps:   14.2,
			CoolingActive: false,
			PowerEnabled:  true,
			UpdatedAt:     time.Now().UTC(),
		},
	}
}

// RegisterRoutes mounts health, MCP JSON-RPC, direct ESP32 tool endpoints, and HITL switch endpoints.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", h.handleHealth)
	mux.HandleFunc("POST /mcp", h.handleMCPJSONRPC)
	mux.HandleFunc("POST /mcp/tools/{tool}", h.handleDirectToolHTTP)
	mux.HandleFunc("GET /hitl/pending", h.handleListPendingHITL)
	mux.HandleFunc("POST /hitl/decide", h.handleDecideHITL)
}

func (h *Handler) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"service":      "sentinelgrid-gateway",
		"auth_enforce": h.cfg.AuthEnforce,
		"timestamp":    time.Now().UTC(),
	})
}

func (h *Handler) handleMCPJSONRPC(w http.ResponseWriter, r *http.Request) {
	var rpcReq JSONRPCRequest
	if err := json.NewDecoder(r.Body).Decode(&rpcReq); err != nil {
		writeJSON(w, http.StatusBadRequest, JSONRPCResponse{
			JSONRPC: "2.0",
			Error:   &JSONRPCError{Code: -32700, Message: "invalid JSON payload"},
		})
		return
	}

	switch rpcReq.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcReq.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo": map[string]string{
					"name":    "sentinelgrid-gateway",
					"version": "0.1.0",
				},
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
			},
		})
	case "tools/list":
		writeJSON(w, http.StatusOK, JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcReq.ID,
			Result: map[string]any{
				"tools": toolManifest(),
			},
		})
	case "tools/call":
		var params toolCallParams
		if err := json.Unmarshal(rpcReq.Params, &params); err != nil || params.Name == "" {
			writeJSON(w, http.StatusBadRequest, JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      rpcReq.ID,
				Error:   &JSONRPCError{Code: -32602, Message: "invalid tools/call params"},
			})
			return
		}

		res, status, err := h.authorizeAndExecuteTool(r, params.Name, params.Arguments)
		if err != nil {
			writeJSON(w, status, JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      rpcReq.ID,
				Error:   &JSONRPCError{Code: -32001, Message: err.Error()},
			})
			return
		}

		writeJSON(w, http.StatusOK, JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcReq.ID,
			Result:  res,
		})
	default:
		writeJSON(w, http.StatusNotFound, JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      rpcReq.ID,
			Error:   &JSONRPCError{Code: -32601, Message: "method not found: " + rpcReq.Method},
		})
	}
}

func (h *Handler) handleDirectToolHTTP(w http.ResponseWriter, r *http.Request) {
	toolName := r.PathValue("tool")
	var rawArgs json.RawMessage
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&rawArgs)
	}

	res, status, err := h.authorizeAndExecuteTool(r, toolName, rawArgs)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *Handler) handleListPendingHITL(w http.ResponseWriter, r *http.Request) {
	if _, status, err := h.authenticateAndAuthorize(r, "rack:telemetry:read", "hitl_queue", "pending"); err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pending": h.hitlStore.ListPending(),
	})
}

func (h *Handler) handleDecideHITL(w http.ResponseWriter, r *http.Request) {
	principal, status, err := h.authenticateAndAuthorize(r, "rack:hitl:decide", "hitl_request", "decide")
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	var body struct {
		RequestID string      `json:"request_id"`
		Decision  hitl.Status `json:"decision"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.RequestID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request_id and decision (APPROVED|DENIED) required"})
		return
	}

	updated, err := h.hitlStore.Decide(body.RequestID, body.Decision, principal)
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, hitl.ErrRequestNotFound) {
			code = http.StatusNotFound
		} else if errors.Is(err, hitl.ErrAlreadyDecided) {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return
	}

	if updated.Status == hitl.StatusApproved && updated.Action == "cut_power" {
		h.applyActuatorPowerCut()
	}

	writeJSON(w, http.StatusOK, updated)
}

func (h *Handler) authorizeAndExecuteTool(r *http.Request, toolName string, rawArgs json.RawMessage) (any, int, error) {
	requiredScope, err := requiredScopeForTool(toolName)
	if err != nil {
		return nil, http.StatusNotFound, err
	}

	principal, status, err := h.authenticateAndAuthorize(r, requiredScope, "mcp_tool", toolName)
	if err != nil {
		return nil, status, err
	}

	switch toolName {
	case "get_rack_status":
		h.rackMu.RLock()
		snapshot := h.rack
		h.rackMu.RUnlock()
		return snapshot, http.StatusOK, nil

	case "start_cooling":
		h.rackMu.Lock()
		h.rack.CoolingActive = true
		h.rack.TemperatureC = 41.2
		h.rack.UpdatedAt = time.Now().UTC()
		snapshot := h.rack
		h.rackMu.Unlock()

		// TODO(Phase 2): Forward POST /actuate/cooling {"enable":true} to h.cfg.ESP32ActuatorURL.
		log.Printf("[actuator] cooling activated by principal=%s (target=%s)", principal, h.cfg.ESP32ActuatorURL)
		return map[string]any{
			"status":  "EXECUTED",
			"action":  "start_cooling",
			"message": "Auxiliary rack cooling fans activated.",
			"rack":    snapshot,
		}, http.StatusOK, nil

	case "cut_power":
		var args struct {
			Reason string `json:"reason"`
		}
		if len(rawArgs) > 0 {
			_ = json.Unmarshal(rawArgs, &args)
		}
		if strings.TrimSpace(args.Reason) == "" {
			args.Reason = "Thermal runaway threshold exceeded"
		}

		pendingReq := h.hitlStore.Create("cut_power", args.Reason, principal)
		log.Printf("[hitl] queued emergency cut_power request_id=%s by=%s", pendingReq.ID, principal)
		return map[string]any{
			"status":     pendingReq.Status,
			"request_id": pendingReq.ID,
			"action":     pendingReq.Action,
			"reason":     pendingReq.Reason,
			"message":    "Physical HITL hardware switch confirmation required before relay cutoff.",
		}, http.StatusOK, nil

	case "check_approval":
		var args struct {
			RequestID string `json:"request_id"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil || args.RequestID == "" {
			return nil, http.StatusBadRequest, errors.New("check_approval requires request_id argument")
		}
		req, ok := h.hitlStore.Get(args.RequestID)
		if !ok {
			return nil, http.StatusNotFound, fmt.Errorf("unknown request_id %q", args.RequestID)
		}
		h.rackMu.RLock()
		powerEnabled := h.rack.PowerEnabled
		h.rackMu.RUnlock()
		return map[string]any{
			"request_id":    req.ID,
			"action":        req.Action,
			"status":        req.Status,
			"decided_by":    req.DecidedBy,
			"power_enabled": powerEnabled,
			"updated_at":    req.UpdatedAt,
		}, http.StatusOK, nil

	default:
		return nil, http.StatusNotFound, fmt.Errorf("unknown MCP tool %q", toolName)
	}
}

func (h *Handler) authenticateAndAuthorize(
	r *http.Request,
	requiredScope, resourceType, resourceID string,
) (string, int, error) {
	dpopHeader := strings.TrimSpace(r.Header.Get("DPoP"))
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	fullURI := h.reconstructRequestURI(r)

	if !h.cfg.AuthEnforce {
		// In Phase 1 simulation mode (AUTH_ENFORCE=false), validate DPoP proof structure if supplied.
		if dpopHeader != "" {
			if _, err := h.dpop.VerifyProof(dpopHeader, r.Method, fullURI, "", ""); err != nil {
				return "", http.StatusUnauthorized, err
			}
		}
		if clientHint := strings.TrimSpace(r.Header.Get("X-Simulated-Client")); clientHint != "" {
			return clientHint, http.StatusOK, nil
		}
		return "simulated-agent", http.StatusOK, nil
	}

	rawToken, err := extractDPoPToken(authHeader)
	if err != nil {
		return "", http.StatusUnauthorized, err
	}
	if dpopHeader == "" {
		return "", http.StatusUnauthorized, errors.New("missing DPoP proof header")
	}

	claims, err := h.jwks.VerifyAccessToken(r.Context(), rawToken)
	if err != nil {
		return "", http.StatusUnauthorized, err
	}
	if !claims.HasScope(requiredScope) {
		return "", http.StatusForbidden, fmt.Errorf("missing required scope %q", requiredScope)
	}

	expectedJKT := ""
	if claims.Confirmation != nil {
		expectedJKT = claims.Confirmation.JKT
	}
	if expectedJKT == "" {
		return "", http.StatusUnauthorized, errors.New("access token missing cnf.jkt DPoP thumbprint binding")
	}

	proof, err := h.dpop.VerifyProof(dpopHeader, r.Method, fullURI, expectedJKT, rawToken)
	if err != nil {
		return "", http.StatusUnauthorized, err
	}

	if h.pdp != nil {
		evalResp, err := h.pdp.Evaluate(context.Background(), auth.EvaluationRequest{
			Subject: auth.AuthZENEntity{
				Type: "workload_agent",
				ID:   claims.Principal(),
				Properties: map[string]any{
					"jkt": proof.Thumbprint,
				},
			},
			Action: auth.AuthZENAction{
				Name: requiredScope,
			},
			Resource: auth.AuthZENEntity{
				Type: resourceType,
				ID:   resourceID,
			},
			Context: map[string]any{
				"rack_temperature_c": h.currentTemperature(),
			},
		})
		if err != nil {
			return "", http.StatusBadGateway, fmt.Errorf("authzen PDP evaluation error: %w", err)
		}
		if !evalResp.Decision {
			return "", http.StatusForbidden, errors.New("denied by ThunderID AuthZEN policy")
		}
	}

	return claims.Principal(), http.StatusOK, nil
}

func (h *Handler) applyActuatorPowerCut() {
	h.rackMu.Lock()
	h.rack.PowerEnabled = false
	h.rack.CurrentAmps = 0.0
	h.rack.UpdatedAt = time.Now().UTC()
	h.rackMu.Unlock()

	// TODO(Phase 2): Forward POST /actuate/power {"cut":true} to h.cfg.ESP32ActuatorURL.
	log.Printf("[actuator] EMERGENCY POWER CUT executed after HITL approval (target=%s)", h.cfg.ESP32ActuatorURL)
}

func (h *Handler) currentTemperature() float64 {
	h.rackMu.RLock()
	defer h.rackMu.RUnlock()
	return h.rack.TemperatureC
}

func (h *Handler) reconstructRequestURI(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	if r.Host != "" {
		return scheme + "://" + r.Host + r.URL.Path
	}
	return h.cfg.GatewayBaseURL + r.URL.Path
}

func extractDPoPToken(authHeader string) (string, error) {
	parts := strings.Fields(authHeader)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "DPoP") {
		return "", errors.New("Authorization header must use DPoP scheme (Authorization: DPoP <token>)")
	}
	return parts[1], nil
}

func requiredScopeForTool(toolName string) (string, error) {
	switch toolName {
	case "get_rack_status", "check_approval":
		return "rack:telemetry:read", nil
	case "start_cooling":
		return "rack:cooling:start", nil
	case "cut_power":
		return "rack:power:cut", nil
	default:
		return "", fmt.Errorf("unknown MCP tool %q", toolName)
	}
}

func toolManifest() []map[string]any {
	return []map[string]any{
		{
			"name":        "get_rack_status",
			"description": "Retrieve current rack temperature, current draw, cooling state, and power relay state.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "start_cooling",
			"description": "Activate auxiliary cooling fans on the ESP32 actuator node.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			"name":        "cut_power",
			"description": "Request emergency rack power cutoff (queued for physical HITL switch approval).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"reason": map[string]string{"type": "string"},
				},
			},
		},
		{
			"name":        "check_approval",
			"description": "Check HITL approval status for a previously queued request_id.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"request_id"},
				"properties": map[string]any{
					"request_id": map[string]string{"type": "string"},
				},
			},
		},
	}
}
