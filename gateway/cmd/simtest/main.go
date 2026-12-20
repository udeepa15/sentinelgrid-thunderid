package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"time"

	"github.com/udeepa15/sentinelgrid/gateway/internal/auth"
	"github.com/udeepa15/sentinelgrid/gateway/internal/config"
	"github.com/udeepa15/sentinelgrid/gateway/internal/hitl"
	"github.com/udeepa15/sentinelgrid/gateway/internal/mcp"
)

// simulatedPDP implements auth.Evaluator for full Zero-Trust in-process verification.
type simulatedPDP struct{}

func (simulatedPDP) Evaluate(_ context.Context, req auth.EvaluationRequest) (auth.EvaluationResponse, error) {
	switch req.Subject.ID {
	case "observer-agent":
		allowed := req.Action.Name == "rack:telemetry:read" ||
			req.Action.Name == "rack:cooling:start" ||
			req.Action.Name == "rack:power:cut"
		return auth.EvaluationResponse{Decision: allowed}, nil
	case "hitl-switch":
		allowed := req.Action.Name == "rack:telemetry:read" || req.Action.Name == "rack:hitl:decide"
		return auth.EvaluationResponse{Decision: allowed}, nil
	default:
		return auth.EvaluationResponse{Decision: false}, nil
	}
}

func main() {
	inProc := flag.Bool("inproc", true, "Spin up an in-process Zero-Trust gateway with AUTH_ENFORCE=true")
	targetURL := flag.String("url", "http://localhost:8080", "Target gateway base URL when -inproc=false")
	flag.Parse()

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "generate ThunderID signing key")

	observerDPoPKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "generate observer ESP32 P-256 DPoP key")

	hitlDPoPKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err, "generate hitl-switch ESP32 P-256 DPoP key")

	baseURL := *targetURL
	const issuer = "http://thunderid.local:8090"
	const audience = "actuator-gateway"

	if *inProc {
		cfg := config.Load()
		cfg.AuthEnforce = true
		cfg.ThunderIDIssuer = issuer
		cfg.ThunderIDAudience = audience

		jwks := auth.NewJWKSVerifier(cfg.ThunderIDJWKSURL, issuer, audience)
		jwks.RegisterKey("sim-thunderid-es256", &issuerKey.PublicKey)
		dpop := auth.NewDPoPVerifier()
		store := hitl.NewStore()

		mux := http.NewServeMux()
		ts := httptest.NewServer(mux)
		defer ts.Close()

		baseURL = ts.URL
		cfg.GatewayBaseURL = baseURL
		mcp.RegisterDiscoveryRoutes(mux, cfg)
		mcp.NewHandler(cfg, jwks, dpop, simulatedPDP{}, store).RegisterRoutes(mux)

		fmt.Printf("=== SentinelGrid E2E Zero-Trust Simulation (in-process @ %s, AUTH_ENFORCE=true) ===\n", baseURL)
	} else {
		fmt.Printf("=== SentinelGrid E2E Simulation (remote gateway @ %s) ===\n", baseURL)
	}

	observerJKT, err := auth.ComputeECDSAThumbprint(&observerDPoPKey.PublicKey)
	must(err, "compute observer JKT")
	hitlJKT, err := auth.ComputeECDSAThumbprint(&hitlDPoPKey.PublicKey)
	must(err, "compute hitl-switch JKT")

	observerToken := mintES256Token(issuerKey, "sim-thunderid-es256", auth.Claims{
		Issuer:       issuer,
		Subject:      "observer-agent",
		ClientID:     "observer-agent",
		Audience:     auth.AudienceList{audience},
		Scope:        "rack:telemetry:read rack:cooling:start rack:power:cut",
		IssuedAt:     time.Now().Unix(),
		ExpiresAt:    time.Now().Add(10 * time.Minute).Unix(),
		Confirmation: &auth.ConfirmationClaim{JKT: observerJKT},
	})

	hitlToken := mintES256Token(issuerKey, "sim-thunderid-es256", auth.Claims{
		Issuer:       issuer,
		Subject:      "hitl-switch",
		ClientID:     "hitl-switch",
		Audience:     auth.AudienceList{audience},
		Scope:        "rack:telemetry:read rack:hitl:decide",
		IssuedAt:     time.Now().Unix(),
		ExpiresAt:    time.Now().Add(10 * time.Minute).Unix(),
		Confirmation: &auth.ConfirmationClaim{JKT: hitlJKT},
	})

	// Step 1: Discovery endpoints
	fmt.Println("\n[1/5] Verifying RFC 9728 & A2A Agent Card discovery...")
	mustGetJSON(baseURL + "/.well-known/oauth-protected-resource")
	mustGetJSON(baseURL + "/.well-known/agent-card.json")

	// Step 2: Observer reads rack status via MCP JSON-RPC
	fmt.Println("\n[2/5] Observer Agent -> MCP tools/call get_rack_status...")
	statusOut := callMCPTool(baseURL+"/mcp", observerDPoPKey, observerToken, "observer-agent", "get_rack_status", map[string]any{})
	fmt.Printf("      Result: %s\n", statusOut)

	// Step 3: Observer activates auxiliary cooling
	fmt.Println("\n[3/5] Observer Agent -> MCP tools/call start_cooling...")
	coolOut := callMCPTool(baseURL+"/mcp", observerDPoPKey, observerToken, "observer-agent", "start_cooling", map[string]any{})
	fmt.Printf("      Result: %s\n", coolOut)

	// Step 4: Observer escalates to emergency cut_power (returns PENDING_APPROVAL)
	fmt.Println("\n[4/5] Observer Agent -> MCP tools/call cut_power (expecting PENDING_APPROVAL)...")
	cutOut := callMCPTool(baseURL+"/mcp", observerDPoPKey, observerToken, "observer-agent", "cut_power", map[string]any{
		"reason": "Rack temperature remained critical after auxiliary cooling",
	})
	fmt.Printf("      Result: %s\n", cutOut)

	var cutResult struct {
		RequestID string `json:"request_id"`
		Status    string `json:"status"`
	}
	must(json.Unmarshal([]byte(cutOut), &cutResult), "parse cut_power result")
	if cutResult.Status != string(hitl.StatusPendingApproval) || cutResult.RequestID == "" {
		log.Fatalf("unexpected cut_power state: %+v", cutResult)
	}

	// Step 5: HITL hardware switch approves the pending request, Observer confirms via check_approval
	fmt.Printf("\n[5/5] HITL Hardware Switch -> POST /hitl/decide (approving %s)...\n", cutResult.RequestID)
	decideOut := postSignedJSON(baseURL+"/hitl/decide", hitlDPoPKey, hitlToken, "hitl-switch", map[string]any{
		"request_id": cutResult.RequestID,
		"decision":   "APPROVED",
	})
	fmt.Printf("      HITL Switch Decision: %s\n", decideOut)

	verifyOut := callMCPTool(baseURL+"/mcp", observerDPoPKey, observerToken, "observer-agent", "check_approval", map[string]any{
		"request_id": cutResult.RequestID,
	})
	fmt.Printf("      Observer check_approval: %s\n", verifyOut)
	fmt.Println("\nSUCCESS: End-to-end Observer + DPoP + AuthZEN + HITL flow completed cleanly.")
}

func callMCPTool(
	mcpEndpoint string,
	dpopKey *ecdsa.PrivateKey,
	accessToken, clientHint, toolName string,
	args map[string]any,
) string {
	rpcPayload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	}
	rawResp := postSignedJSON(mcpEndpoint, dpopKey, accessToken, clientHint, rpcPayload)

	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	must(json.Unmarshal([]byte(rawResp), &envelope), "decode JSON-RPC envelope")
	if envelope.Error != nil {
		log.Fatalf("MCP tool %s returned error (%d): %s", toolName, envelope.Error.Code, envelope.Error.Message)
	}
	return string(envelope.Result)
}

func postSignedJSON(
	endpoint string,
	dpopKey *ecdsa.PrivateKey,
	accessToken, clientHint string,
	payload any,
) string {
	body, err := json.Marshal(payload)
	must(err, "marshal payload")

	proof, _, err := auth.SignES256DPoPProof(dpopKey, http.MethodPost, endpoint, accessToken)
	must(err, "sign DPoP proof")

	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	must(err, "build request")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+accessToken)
	req.Header.Set("DPoP", proof)
	req.Header.Set("X-Simulated-Client", clientHint)

	resp, err := http.DefaultClient.Do(req)
	must(err, "execute HTTP request")
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	must(err, "read HTTP response")
	if resp.StatusCode >= 300 {
		log.Fatalf("POST %s failed with HTTP %d: %s", endpoint, resp.StatusCode, string(respBytes))
	}
	return string(bytes.TrimSpace(respBytes))
}

func mustGetJSON(endpoint string) {
	resp, err := http.Get(endpoint)
	must(err, "GET "+endpoint)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("GET %s returned status %d", endpoint, resp.StatusCode)
	}
	var doc map[string]any
	must(json.NewDecoder(resp.Body).Decode(&doc), "decode JSON from "+endpoint)
	fmt.Printf("      OK %s\n", endpoint)
}

func mintES256Token(priv *ecdsa.PrivateKey, kid string, claims auth.Claims) string {
	hdr := map[string]string{
		"alg": "ES256",
		"typ": "at+jwt",
		"kid": kid,
	}
	hdrJSON, err := json.Marshal(hdr)
	must(err, "marshal JWT header")
	payJSON, err := json.Marshal(claims)
	must(err, "marshal JWT claims")

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	sum := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	must(err, "sign JWT")

	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func must(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL (%s): %v\n", msg, err)
		os.Exit(1)
	}
}
