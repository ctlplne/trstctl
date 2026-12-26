// SPDX-License-Identifier: BUSL-1.1

// Package smallstepfake is an in-process test double of the Smallstep step-ca
// HTTP API, enough to exercise the Smallstep CA plugin end-to-end without a real
// step-ca. It behaves as step-ca 0.30.2 does with the provisioner that `step ca
// init` creates: an EC P-256 JWK provisioner whose tokens name the key by its
// RFC 7638 thumbprint, a requested notBefore and notAfter within the default
// 5 minutes to 24 hours, and step-ca's own refusal messages. The plugin's
// stock test proves the same requests against step-ca itself. It verifies tokens
// and signs through the crypto boundary, so it holds no crypto/* itself.
package smallstepfake

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	cryptoca "trstctl.com/trstctl/internal/crypto/ca"
	"trstctl.com/trstctl/internal/crypto/jose"
)

const (
	provisionerName = "admin"
	minValidity     = 5 * time.Minute
	maxValidity     = 24 * time.Hour
	backdate        = time.Minute

	// What step-ca answers for any refused token; the reason is only in its log.
	unauthorized = "The request lacked necessary authorization to be completed. Please see the certificate authority logs for more info."
)

// WithAddress is the address the CA is configured to be known by (one of its
// dnsNames), for a client that reaches the fake through a proxying transport.
func WithAddress(address string) Option { return func(s *Server) { s.address = address } }

// Server is a running fake step-ca.
type Server struct {
	ts        *httptest.Server
	authority *cryptoca.Authority
	key       []byte // the provisioner's private key, PEM
	public    crypto.JWK
	revoked   revocations

	mu      sync.Mutex
	used    map[string]bool // token IDs: step-ca refuses one twice
	max     time.Duration
	address string
}

// Option changes the fake from step-ca's defaults.
type Option func(*Server)

// WithMaxDuration is a provisioner whose claims raise maxTLSCertDuration.
func WithMaxDuration(max time.Duration) Option { return func(s *Server) { s.max = max } }

// NewServer starts a fake step-ca backed by a fresh software CA and a fresh
// EC P-256 JWK provisioner.
func NewServer(opts ...Option) (*Server, error) {
	authority, err := cryptoca.NewAuthority("Smallstep Test Intermediate CA")
	if err != nil {
		return nil, err
	}
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return nil, err
	}
	defer signer.Destroy()
	key, err := signer.PrivateKeyPEM()
	if err != nil {
		return nil, err
	}
	tokenKey, err := jose.LoadTokenKey(key, nil)
	if err != nil {
		return nil, err
	}
	defer tokenKey.Destroy()
	public, err := crypto.PublicJWK(signer.Public(), tokenKey.KeyID())
	if err != nil {
		return nil, err
	}
	s := &Server{authority: authority, key: key, public: public,
		revoked: revocations{reasons: map[string]int{}}, used: map[string]bool{}, max: maxValidity}
	for _, opt := range opts {
		opt(s)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("GET /provisioners", s.handleProvisioners)
	mux.HandleFunc("POST /1.0/sign", s.handleSign)
	mux.HandleFunc("POST /1.0/revoke", s.handleRevoke)
	s.ts = httptest.NewServer(mux)
	if s.address == "" {
		s.address = s.ts.URL
	}
	return s, nil
}

// URL is the step-ca base URL.
func (s *Server) URL() string { return s.ts.URL }

// ProvisionerName is the JWK provisioner's name (the OTT "iss").
func (s *Server) ProvisionerName() string { return provisionerName }

// ProvisionerKey is the provisioner's private key, as PEM.
func (s *Server) ProvisionerKey() []byte { return s.key }

// Close shuts the server down.
func (s *Server) Close() { s.ts.Close() }

type tokenClaims struct {
	Iss  string   `json:"iss"`
	Aud  string   `json:"aud"`
	Sub  string   `json:"sub"`
	Sans []string `json:"sans"`
	Exp  int64    `json:"exp"`
	Nbf  int64    `json:"nbf"`
	Jti  string   `json:"jti"`
}

// authorize does what step-ca does with a JWK provisioner's token: find the
// provisioner by issuer and key ID, verify the signature, the audience and the
// times, and take each token once.
func (s *Server) authorize(token, path string) (tokenClaims, bool) {
	var claims tokenClaims
	header, _, _ := strings.Cut(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(header)
	var named struct {
		Kid string `json:"kid"`
	}
	if err != nil || json.Unmarshal(raw, &named) != nil || named.Kid != s.public.Kid {
		return claims, false
	}
	payload, err := crypto.VerifyJWT(token, crypto.JWKS{Keys: []crypto.JWK{s.public}})
	if err != nil || json.Unmarshal(payload, &claims) != nil {
		return claims, false
	}
	now := time.Now().Unix()
	if claims.Iss != provisionerName || claims.Aud != s.address+path || claims.Sub == "" ||
		claims.Exp < now || claims.Nbf > now {
		return claims, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[claims.Jti] {
		return claims, false
	}
	s.used[claims.Jti] = true
	return claims, true
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// handleProvisioners publishes the provisioner as step-ca does: without claims
// when the CA-wide defaults apply.
func (s *Server) handleProvisioners(w http.ResponseWriter, _ *http.Request) {
	provisioner := map[string]any{"type": "JWK", "name": provisionerName, "key": s.public}
	if s.max != maxValidity {
		provisioner["claims"] = map[string]any{"maxTLSCertDuration": s.max.String()}
	}
	writeJSON(w, http.StatusOK, map[string]any{"provisioners": []any{provisioner}, "nextCursor": ""})
}

func (s *Server) handleSign(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CSR       string     `json:"csr"`
		OTT       string     `json:"ott"`
		NotBefore *time.Time `json:"notBefore"`
		NotAfter  *time.Time `json:"notAfter"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "could not parse sign request")
		return
	}
	block, _ := pem.Decode([]byte(body.CSR))
	if block == nil {
		writeErr(w, http.StatusBadRequest, "The request could not be completed: missing csr.")
		return
	}
	claims, ok := s.authorize(body.OTT, "/1.0/sign")
	info, err := crypto.InspectCSR(block.Bytes)
	if !ok || err != nil || !sameNames(claims.Sans, append(append([]string(nil), info.DNSNames...), info.IPAddresses...)) {
		writeErr(w, http.StatusUnauthorized, unauthorized)
		return
	}
	notBefore, notAfter := time.Now().Add(-backdate), time.Time{}
	if body.NotBefore != nil {
		notBefore = *body.NotBefore
	}
	if notAfter = notBefore.Add(maxValidity); body.NotAfter != nil {
		notAfter = *body.NotAfter
	}
	switch lifetime := notAfter.Sub(notBefore); {
	case lifetime < minValidity:
		writeErr(w, http.StatusForbidden, fmt.Sprintf("The request was forbidden by the certificate authority: requested duration of %s is less than the authorized minimum certificate duration of %s.", lifetime, minValidity))
		return
	case lifetime > s.max+backdate:
		writeErr(w, http.StatusForbidden, fmt.Sprintf("The request was forbidden by the certificate authority: requested duration of %s is more than the authorized maximum certificate duration of %s.", lifetime, s.max+backdate))
		return
	}
	issued, err := s.authority.IssueFromCSRBetween(block.Bytes, notBefore, notAfter)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	leaf, caChain := splitChain(issued.CertificatePEM)
	chain := make([]string, 0, 2)
	if leaf != "" {
		chain = append(chain, leaf)
	}
	if caChain != "" {
		chain = append(chain, caChain)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"crt": leaf, "ca": caChain, "certChain": chain})
}

func sameNames(token, request []string) bool {
	slices.Sort(token)
	slices.Sort(request)
	return slices.Equal(token, request)
}

// splitChain returns the first CERTIFICATE block (the leaf) and the remaining
// blocks (the issuing chain), each as PEM text.
func splitChain(pemBytes []byte) (leaf, chain string) {
	rest := pemBytes
	first := true
	for {
		block, r := pem.Decode(rest)
		if block == nil {
			break
		}
		enc := string(pem.EncodeToMemory(block))
		if first {
			leaf = enc
			first = false
		} else {
			chain += enc
		}
		rest = r
	}
	return leaf, chain
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"status": status, "message": message})
}
