package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// PublicJWK represents an embedded EC P-256 public key inside a DPoP proof header.
type PublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// DPoPProof represents a verified RFC 9449 DPoP proof JWT.
type DPoPProof struct {
	JTI        string `json:"jti"`
	HTM        string `json:"htm"`
	HTU        string `json:"htu"`
	IAT        int64  `json:"iat"`
	ATH        string `json:"ath,omitempty"`
	Thumbprint string `json:"-"`
}

type dpopHeader struct {
	Typ string    `json:"typ"`
	Alg string    `json:"alg"`
	JWK PublicJWK `json:"jwk"`
}

// DPoPVerifier validates RFC 9449 DPoP proof headers, replay jti tokens, and cnf.jkt bindings.
type DPoPVerifier struct {
	maxClockSkew time.Duration
	mu           sync.Mutex
	seenJTI      map[string]time.Time
}

// NewDPoPVerifier constructs a DPoP proof verifier with replay protection.
func NewDPoPVerifier() *DPoPVerifier {
	return &DPoPVerifier{
		maxClockSkew: 2 * time.Minute,
		seenJTI:      make(map[string]time.Time),
	}
}

// VerifyProof validates a DPoP header JWT against HTTP method/URI, optional access token hash, and expected cnf.jkt.
func (d *DPoPVerifier) VerifyProof(proofJWT, expectedMethod, expectedURI, expectedJKT, rawAccessToken string) (*DPoPProof, error) {
	parts := strings.Split(proofJWT, ".")
	if len(parts) != 3 {
		return nil, errors.New("dpop: malformed compact JWT")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("dpop: decode header: %w", err)
	}
	var hdr dpopHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("dpop: parse header: %w", err)
	}
	if !strings.EqualFold(hdr.Typ, "dpop+jwt") {
		return nil, fmt.Errorf("dpop: invalid typ %q (want dpop+jwt)", hdr.Typ)
	}
	if hdr.Alg != "ES256" {
		return nil, fmt.Errorf("dpop: unsupported alg %q (want ES256)", hdr.Alg)
	}

	pubKey, thumbprint, err := parseAndThumbprintEC(hdr.JWK)
	if err != nil {
		return nil, fmt.Errorf("dpop: invalid header jwk: %w", err)
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("dpop: decode signature: %w", err)
	}
	if err := verifySignature("ES256", pubKey, []byte(parts[0]+"."+parts[1]), sigBytes); err != nil {
		return nil, fmt.Errorf("dpop: proof signature invalid: %w", err)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("dpop: decode payload: %w", err)
	}
	var proof DPoPProof
	if err := json.Unmarshal(payloadBytes, &proof); err != nil {
		return nil, fmt.Errorf("dpop: parse payload: %w", err)
	}
	proof.Thumbprint = thumbprint

	if proof.JTI == "" {
		return nil, errors.New("dpop: missing jti claim")
	}
	if !strings.EqualFold(proof.HTM, expectedMethod) {
		return nil, fmt.Errorf("dpop: htm mismatch: got %q, want %q", proof.HTM, expectedMethod)
	}
	if expectedURI != "" && !strings.EqualFold(stripQueryAndFragment(proof.HTU), stripQueryAndFragment(expectedURI)) {
		return nil, fmt.Errorf("dpop: htu mismatch: got %q, want %q", proof.HTU, expectedURI)
	}

	now := time.Now()
	issuedAt := time.Unix(proof.IAT, 0)
	if now.Sub(issuedAt) > d.maxClockSkew || issuedAt.Sub(now) > d.maxClockSkew {
		return nil, errors.New("dpop: proof iat outside allowed clock skew")
	}

	if expectedJKT != "" && thumbprint != expectedJKT {
		return nil, fmt.Errorf("dpop: cnf.jkt binding mismatch (proof=%s, token=%s)", thumbprint, expectedJKT)
	}

	if rawAccessToken != "" && proof.ATH != "" {
		athDigest := sha256.Sum256([]byte(rawAccessToken))
		wantATH := base64.RawURLEncoding.EncodeToString(athDigest[:])
		if proof.ATH != wantATH {
			return nil, errors.New("dpop: ath access token hash mismatch")
		}
	}

	if !d.recordJTI(proof.JTI, now) {
		return nil, errors.New("dpop: replayed jti detected")
	}

	return &proof, nil
}

func (d *DPoPVerifier) recordJTI(jti string, now time.Time) bool {
	// TODO(Phase 2): Replace or back with bounded TTL ring buffer for multi-replica deployments.
	d.mu.Lock()
	defer d.mu.Unlock()

	for k, ts := range d.seenJTI {
		if now.Sub(ts) > 2*d.maxClockSkew {
			delete(d.seenJTI, k)
		}
	}
	if _, exists := d.seenJTI[jti]; exists {
		return false
	}
	d.seenJTI[jti] = now
	return true
}

// ComputeECDSAThumbprint computes the RFC 7638 JWK SHA-256 thumbprint for an ECDSA P-256 public key.
func ComputeECDSAThumbprint(pub *ecdsa.PublicKey) (string, error) {
	jwk, err := PublicJWKFromECDSA(pub)
	if err != nil {
		return "", err
	}
	_, thumbprint, err := parseAndThumbprintEC(jwk)
	return thumbprint, err
}

// PublicJWKFromECDSA converts a P-256 *ecdsa.PublicKey into its base64url JWK representation.
func PublicJWKFromECDSA(pub *ecdsa.PublicKey) (PublicJWK, error) {
	if pub == nil || pub.Curve != elliptic.P256() {
		return PublicJWK{}, errors.New("dpop: expected P-256 ECDSA public key")
	}
	xBytes := pub.X.FillBytes(make([]byte, 32))
	yBytes := pub.Y.FillBytes(make([]byte, 32))
	return PublicJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}, nil
}

// SignES256DPoPProof generates a fresh RFC 9449 ES256 DPoP proof JWT (used by simtest & tests).
func SignES256DPoPProof(priv *ecdsa.PrivateKey, method, uri, rawAccessToken string) (string, string, error) {
	jwk, err := PublicJWKFromECDSA(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}
	thumbprint, err := ComputeECDSAThumbprint(&priv.PublicKey)
	if err != nil {
		return "", "", err
	}

	hdr := dpopHeader{
		Typ: "dpop+jwt",
		Alg: "ES256",
		JWK: jwk,
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	payload := DPoPProof{
		JTI: hex.EncodeToString(nonce),
		HTM: strings.ToUpper(method),
		HTU: stripQueryAndFragment(uri),
		IAT: time.Now().Unix(),
	}
	if rawAccessToken != "" {
		sum := sha256.Sum256([]byte(rawAccessToken))
		payload.ATH = base64.RawURLEncoding.EncodeToString(sum[:])
	}

	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return "", "", err
	}
	payJSON, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(payJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", "", err
	}

	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), thumbprint, nil
}

func parseAndThumbprintEC(jwk PublicJWK) (*ecdsa.PublicKey, string, error) {
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, "", fmt.Errorf("expected EC P-256 key, got kty=%q crv=%q", jwk.Kty, jwk.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(xBytes) != 32 {
		return nil, "", errors.New("invalid P-256 X coordinate")
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(yBytes) != 32 {
		return nil, "", errors.New("invalid P-256 Y coordinate")
	}

	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	if !elliptic.P256().IsOnCurve(pub.X, pub.Y) {
		return nil, "", errors.New("point is not on P-256 curve")
	}

	// RFC 7638 lexicographical member order for EC JWK: crv, kty, x, y.
	canonical := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, jwk.X, jwk.Y)
	sum := sha256.Sum256([]byte(canonical))
	return pub, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

func stripQueryAndFragment(rawURI string) string {
	if idx := strings.IndexAny(rawURI, "?#"); idx >= 0 {
		return rawURI[:idx]
	}
	return rawURI
}
