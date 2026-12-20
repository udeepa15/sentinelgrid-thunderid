package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// AudienceList unmarshals either a single JWT "aud" string or a JSON string array.
type AudienceList []string

func (a *AudienceList) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = AudienceList{single}
		return nil
	}
	var multi []string
	if err := json.Unmarshal(data, &multi); err != nil {
		return err
	}
	*a = AudienceList(multi)
	return nil
}

// ConfirmationClaim holds the RFC 9449 cnf.jkt JWK SHA-256 thumbprint binding.
type ConfirmationClaim struct {
	JKT string `json:"jkt"`
}

// Claims represents validated OAuth2 / ThunderID JWT access token claims.
type Claims struct {
	Issuer       string             `json:"iss"`
	Subject      string             `json:"sub"`
	ClientID     string             `json:"client_id,omitempty"`
	Audience     AudienceList       `json:"aud"`
	Scope        string             `json:"scope,omitempty"`
	ExpiresAt    int64              `json:"exp"`
	IssuedAt     int64              `json:"iat,omitempty"`
	Confirmation *ConfirmationClaim `json:"cnf,omitempty"`
}

// Principal returns the acting workload client identifier.
func (c *Claims) Principal() string {
	if c.ClientID != "" {
		return c.ClientID
	}
	return c.Subject
}

// HasScope reports whether target is present in the space-delimited scope claim.
func (c *Claims) HasScope(target string) bool {
	return slices.Contains(strings.Fields(c.Scope), target)
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// JWKSVerifier caches ThunderID public keys and performs offline JWT verification.
type JWKSVerifier struct {
	jwksURL    string
	issuer     string
	audience   string
	httpClient *http.Client

	mu   sync.RWMutex
	keys map[string]crypto.PublicKey
}

// NewJWKSVerifier creates a JWT verifier bound to ThunderID's JWKS endpoint, issuer, and audience.
func NewJWKSVerifier(jwksURL, issuer, audience string) *JWKSVerifier {
	return &JWKSVerifier{
		jwksURL:  jwksURL,
		issuer:   issuer,
		audience: audience,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
		},
		keys: make(map[string]crypto.PublicKey),
	}
}

// RegisterKey injects a trusted public key directly (used in local Phase 1 tests/simulations).
func (v *JWKSVerifier) RegisterKey(kid string, pub crypto.PublicKey) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keys[kid] = pub
}

// Refresh fetches and caches public keys from ThunderID's JWKS endpoint.
func (v *JWKSVerifier) Refresh(ctx context.Context) error {
	// TODO(Phase 2): Add background ticker + cache-control / rate-limited JWKS rotation refresh.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return fmt.Errorf("jwks: build request: %w", err)
	}

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("jwks: fetch %s: %w", v.jwksURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: unexpected status %d", resp.StatusCode)
	}

	var doc jwksDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return fmt.Errorf("jwks: decode response: %w", err)
	}

	parsed := make(map[string]crypto.PublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		pub, err := parseJWKPublicKey(entry)
		if err != nil {
			continue
		}
		parsed[entry.Kid] = pub
	}

	v.mu.Lock()
	for kid, pub := range parsed {
		v.keys[kid] = pub
	}
	v.mu.Unlock()
	return nil
}

// VerifyAccessToken validates signature, exp, iss, and aud against cached ThunderID JWKS keys.
func (v *JWKSVerifier) VerifyAccessToken(ctx context.Context, rawToken string) (*Claims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("jwks: malformed JWT compact serialization")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("jwks: decode header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return nil, fmt.Errorf("jwks: parse header: %w", err)
	}

	pub, ok := v.lookupKey(hdr.Kid)
	if !ok {
		if err := v.Refresh(ctx); err != nil {
			return nil, fmt.Errorf("jwks: key %q not cached and refresh failed: %w", hdr.Kid, err)
		}
		pub, ok = v.lookupKey(hdr.Kid)
		if !ok {
			return nil, fmt.Errorf("jwks: unknown kid %q", hdr.Kid)
		}
	}

	signingInput := parts[0] + "." + parts[1]
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("jwks: decode signature: %w", err)
	}

	if err := verifySignature(hdr.Alg, pub, []byte(signingInput), sigBytes); err != nil {
		return nil, err
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("jwks: decode payload: %w", err)
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("jwks: parse claims: %w", err)
	}

	now := time.Now().Unix()
	if claims.ExpiresAt <= now {
		return nil, errors.New("jwks: access token expired")
	}
	if v.issuer != "" && claims.Issuer != v.issuer {
		return nil, fmt.Errorf("jwks: issuer mismatch: got %q, want %q", claims.Issuer, v.issuer)
	}
	if v.audience != "" && !slices.Contains(claims.Audience, v.audience) {
		return nil, fmt.Errorf("jwks: audience %q not in %v", v.audience, claims.Audience)
	}

	return &claims, nil
}

func (v *JWKSVerifier) lookupKey(kid string) (crypto.PublicKey, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	pub, ok := v.keys[kid]
	return pub, ok
}

func parseJWKPublicKey(entry jwkEntry) (crypto.PublicKey, error) {
	switch entry.Kty {
	case "EC":
		if entry.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", entry.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(entry.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(entry.Y)
		if err != nil {
			return nil, err
		}
		return &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}, nil
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(entry.N)
		if err != nil {
			return nil, err
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(entry.E)
		if err != nil {
			return nil, err
		}
		return &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: int(new(big.Int).SetBytes(eBytes).Int64()),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported kty %q", entry.Kty)
	}
}

func verifySignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	digest := sha256.Sum256(signingInput)

	switch alg {
	case "ES256":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("jwks: ES256 token requires ECDSA public key")
		}
		if len(sig) != 64 {
			return errors.New("jwks: invalid ES256 signature length")
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ecPub, digest[:], r, s) {
			return errors.New("jwks: ES256 signature verification failed")
		}
		return nil
	case "RS256":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("jwks: RS256 token requires RSA public key")
		}
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("jwks: RS256 signature verification failed")
		}
		return nil
	default:
		return fmt.Errorf("jwks: unsupported JWT alg %q", alg)
	}
}
