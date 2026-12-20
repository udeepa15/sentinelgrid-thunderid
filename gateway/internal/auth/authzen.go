package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// AuthZENEntity identifies a subject or resource in an OpenID AuthZEN 1.0 evaluation request.
type AuthZENEntity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// AuthZENAction identifies the action being authorized.
type AuthZENAction struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

// EvaluationRequest models the OpenID AuthZEN POST /access/v1/evaluation payload.
type EvaluationRequest struct {
	Subject  AuthZENEntity  `json:"subject"`
	Action   AuthZENAction  `json:"action"`
	Resource AuthZENEntity  `json:"resource"`
	Context  map[string]any `json:"context,omitempty"`
}

// EvaluationResponse models the AuthZEN PDP decision response.
type EvaluationResponse struct {
	Decision bool           `json:"decision"`
	Context  map[string]any `json:"context,omitempty"`
}

// Evaluator abstracts the Policy Decision Point (PDP) client for unit/simulation testing.
type Evaluator interface {
	Evaluate(ctx context.Context, req EvaluationRequest) (EvaluationResponse, error)
}

// AuthZENClient acts as the Policy Enforcement Point (PEP) client calling ThunderID's PDP.
type AuthZENClient struct {
	endpointURL string
	authSecret  string
	httpClient  *http.Client
}

// NewAuthZENClient creates an AuthZEN evaluation client targeting ThunderID's /access/v1/evaluation endpoint.
func NewAuthZENClient(endpointURL, authSecret string) *AuthZENClient {
	return &AuthZENClient{
		endpointURL: endpointURL,
		authSecret:  authSecret,
		httpClient: &http.Client{
			Timeout: 4 * time.Second,
		},
	}
}

// Evaluate sends an AuthZEN evaluation request to ThunderID and returns the policy decision.
func (c *AuthZENClient) Evaluate(ctx context.Context, evalReq EvaluationRequest) (EvaluationResponse, error) {
	body, err := json.Marshal(evalReq)
	if err != nil {
		return EvaluationResponse{}, fmt.Errorf("authzen: marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpointURL, bytes.NewReader(body))
	if err != nil {
		return EvaluationResponse{}, fmt.Errorf("authzen: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	// TODO(Phase 2): Confirm ThunderID PDP PEP authentication header (Bearer vs X-ThunderID-Secret).
	if c.authSecret != "" {
		req.Header.Set("Authorization", "Bearer "+c.authSecret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return EvaluationResponse{}, fmt.Errorf("authzen: call %s: %w", c.endpointURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return EvaluationResponse{}, fmt.Errorf("authzen: unexpected HTTP status %d", resp.StatusCode)
	}

	var evalResp EvaluationResponse
	if err := json.NewDecoder(resp.Body).Decode(&evalResp); err != nil {
		return EvaluationResponse{}, fmt.Errorf("authzen: decode response: %w", err)
	}
	return evalResp, nil
}
