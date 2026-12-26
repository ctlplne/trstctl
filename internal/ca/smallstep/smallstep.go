// SPDX-License-Identifier: BUSL-1.1

// Package smallstep is the Smallstep (step-ca) CA plugin (F4, sprint S4.11),
// built from the CA-plugin template (internal/ca/catemplate): it implements only
// the CA-specific Backend and the template contributes the rest.
//
// step-ca's distinctive enrollment is its /1.0/sign endpoint, authorized by a
// one-time token (OTT) — a short-lived JWS the client mints with the key of a
// JWK provisioner, the one that `step ca init` creates. The algorithm follows
// the key and the token names it by "kid". The plugin POSTs {csr, ott,
// notBefore, notAfter} to /1.0/sign and assembles the returned leaf and chain
// into a PEM chain. The key is read and used inside the jose crypto boundary, so
// the package holds no crypto/* (AN-3); it is []byte, never a string (AN-8). It custodies no issuing key — step-ca
// does — so AN-4 is not implicated; on the platform it runs behind
// ca.IssuanceService for idempotency (AN-5) and the outbox (AN-6).
package smallstep

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/catemplate"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/secrettext"
)

const (
	signPath    = "/1.0/sign"
	maxBody     = 1 << 20
	ottValidity = 5 * time.Minute
	// clockSkew backdates the requested start, as step-ca does itself, without
	// adding to the lifetime that was asked for.
	clockSkew = time.Minute
)

// Config holds the step-ca connection and JWK-provisioner settings.
type Config struct {
	Name            string
	BaseURL         string // step-ca URL, e.g. https://ca.internal:9000
	ProvisionerName string // the JWK provisioner's name (OTT "iss")
	// ProvisionerKey is the provisioner's signing key: PEM, JWK, its encrypted
	// key (JWE) or, for a symmetric provisioner, the shared secret.
	ProvisionerKey      []byte
	ProvisionerPassword []byte // opens an encrypted key
}

// backend mints OTTs and calls step-ca's /1.0/sign. It is the only CA-specific
// code; the template supplies the ca.CA behavior.
type backend struct {
	cfg          Config
	client       *http.Client
	now          func() time.Time
	customClient bool
	privateCIDRs []netip.Prefix
}

// Option configures the plugin.
type Option func(*backend)

// WithHTTPClient sets the HTTP client (custom timeout/transport, tests, or a
// process egress-guard client). The supplied client owns endpoint policy.
func WithHTTPClient(c *http.Client) Option {
	return func(b *backend) {
		if c != nil {
			b.client = c
			b.customClient = true
		}
	}
}

// WithPrivateEndpointCIDRs allowlists private step-ca endpoint CIDRs while keeping
// the default SSRF guard for all other resolved addresses.
func WithPrivateEndpointCIDRs(cidrs ...netip.Prefix) Option {
	return func(b *backend) {
		b.privateCIDRs = append([]netip.Prefix(nil), cidrs...)
		if !b.customClient {
			b.client = ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
		}
	}
}

// New builds the Smallstep plugin. The returned *catemplate.Plugin is a ca.CA.
func New(cfg Config, opts ...Option) *catemplate.Plugin {
	cfg.ProvisionerKey = secrettext.Clone(cfg.ProvisionerKey)
	cfg.ProvisionerPassword = secrettext.Clone(cfg.ProvisionerPassword)
	b := &backend{cfg: cfg, client: ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{}), now: time.Now}
	for _, o := range opts {
		o(b)
	}
	return catemplate.New(b)
}

// CAName identifies the authority.
func (b *backend) CAName() string { return b.cfg.Name }

// Destroy erases the one-shot JWK provisioner secret and drops idle sockets.
func (b *backend) Destroy() {
	secret.Wipe(b.cfg.ProvisionerKey)
	secret.Wipe(b.cfg.ProvisionerPassword)
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
}

// Issue mints a one-time token and submits the CSR to step-ca's /1.0/sign.
func (b *backend) Issue(ctx context.Context, req ca.IssueRequest) ([]byte, error) {
	if err := b.validateEndpoint(); err != nil {
		return nil, err
	}
	if len(req.DNSNames) == 0 {
		return nil, fmt.Errorf("smallstep: at least one DNS name is required")
	}
	if req.TTL > 0 {
		if err := b.checkLifetime(ctx, req.TTL); err != nil {
			return nil, err
		}
	}
	sans, err := requestedSANs(req)
	if err != nil {
		return nil, err
	}
	ott, err := b.mintOTT(signPath, req.DNSNames[0], sans)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(ott)
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.CSR})
	defer secret.Wipe(csrPEM)
	payload := map[string]any{
		"csr": secretjson.StringBytes(csrPEM),
		"ott": secretjson.StringBytes(ott),
	}
	if req.TTL > 0 {
		notBefore := b.now().UTC().Truncate(time.Second).Add(-clockSkew)
		payload["notBefore"] = notBefore.Format(time.RFC3339)
		payload["notAfter"] = notBefore.Add(req.TTL).Format(time.RFC3339)
	}
	var out struct {
		Crt       string   `json:"crt"`
		CA        string   `json:"ca"`
		CertChain []string `json:"certChain"`
	}
	if err := b.post(ctx, b.endpoint(signPath), payload, &out, ott); err != nil {
		return nil, err
	}
	return assembleChain(out.Crt, out.CA, out.CertChain)
}

func (b *backend) validateEndpoint() error {
	if b.customClient {
		return nil
	}
	return ca.ValidateExternalCAEndpoint("smallstep", b.cfg.BaseURL, ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
}

// requestedSANs is every name of the request. step-ca refuses a token whose
// names are not exactly the names in the CSR.
func requestedSANs(req ca.IssueRequest) ([]string, error) {
	info, err := crypto.InspectCSR(req.CSR)
	if err != nil {
		return nil, fmt.Errorf("smallstep: read the certificate request: %w", err)
	}
	sans := append(append(append(append([]string(nil), info.DNSNames...), info.IPAddresses...), info.EmailAddresses...), info.URIs...)
	if len(sans) == 0 {
		sans = req.DNSNames
	}
	return sans, nil
}

// endpoint joins a path to the configured address. The address is also the
// token's audience, so a trailing slash must not double.
func (b *backend) endpoint(path string) string {
	return strings.TrimRight(b.cfg.BaseURL, "/") + path
}

// mintOTT builds and signs a step-ca one-time token for one request path.
func (b *backend) mintOTT(path, subject string, sans []string) ([]byte, error) {
	key, err := jose.LoadTokenKey(b.cfg.ProvisionerKey, b.cfg.ProvisionerPassword)
	if err != nil {
		return nil, ca.Answered(err, "The provisioner key could not be used: "+strings.TrimPrefix(err.Error(), "jose: ")+".")
	}
	defer key.Destroy()
	nonce, err := crypto.RandomBytes(16)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(nonce)
	now := b.now()
	claims := map[string]any{
		"iss": b.cfg.ProvisionerName,
		"aud": b.endpoint(path),
		"sub": subject,
		"iat": now.Unix(),
		"nbf": now.Add(-clockSkew).Unix(),
		"exp": now.Add(ottValidity).Unix(),
		"jti": hex.EncodeToString(nonce),
	}
	if len(sans) > 0 {
		claims["sans"] = sans
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(payload)
	return key.Sign(payload)
}

// assembleChain prefers the certChain (leaf first) and falls back to crt+ca.
func assembleChain(crt, ca string, certChain []string) ([]byte, error) {
	parts := certChain
	if len(parts) == 0 {
		if crt != "" {
			parts = append(parts, crt)
		}
		if ca != "" {
			parts = append(parts, ca)
		}
	}
	if len(parts) == 0 {
		return nil, fmt.Errorf("smallstep: sign response carried no certificate")
	}
	var out []byte
	for _, p := range parts {
		out = append(out, []byte(p)...)
		if !strings.HasSuffix(p, "\n") {
			out = append(out, '\n')
		}
	}
	return out, nil
}

// post issues a JSON POST, decoding the response into out and mapping a step-ca
// error to a Go error.
func (b *backend) post(ctx context.Context, url string, body, out any, sent []byte) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	defer secret.Wipe(buf)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	resp, err := b.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.New("smallstep: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return errors.New("smallstep: read response failed")
	}
	defer secret.Wipe(data)
	if resp.StatusCode == http.StatusBadRequest && bytes.Contains(data, []byte("is already revoked")) {
		return errAlreadyRevoked
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiError(resp.StatusCode, data, sent)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("smallstep: decode response: %w", err)
		}
	}
	return nil
}

// apiError keeps the sentence step-ca sends with a refusal. step-ca says only
// "lacked necessary authorization" about a refused token and writes the reason
// in its own log, so the likely causes go with it.
func apiError(status int, data, sent []byte) error {
	var body struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(data, &body)
	refusal := ca.Refusal(status, body.Message, sent)
	if status == http.StatusUnauthorized {
		refusal = ca.Answered(refusal, ca.AnswerText(refusal)+" Check provisioner_name and the provisioner key, "+
			"and that the endpoint is one of step-ca's dnsNames. step-ca's log names the reason.")
	}
	return fmt.Errorf("smallstep: api error %d: %w", status, refusal)
}
