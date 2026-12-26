// SPDX-License-Identifier: BUSL-1.1

// Package vaultpki is the HashiCorp Vault PKI CA plugin. It implements the
// CA-specific backend behind internal/ca/catemplate: PEM-encode the CSR, POST it
// to Vault's /v1/{mount}/sign/{role} endpoint, and return the leaf+chain PEM.
//
// Vault custodies the signing key, so this package never handles private-key
// material and does not import crypto/* (AN-3/AN-4). The Vault token is held as
// []byte and is only converted to the string form required by net/http at the
// header edge (AN-8). On the platform this CA runs behind ca.IssuanceService,
// which supplies idempotency and the outbox/audit rails for external issuance
// attempts (AN-5/AN-6).
package vaultpki

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/catemplate"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/secrettext"
)

const (
	defaultMount = "pki"
	defaultName  = "vaultpki"
	defaultTTL   = 365 * 24 * time.Hour
	maxBody      = 1 << 20
)

// Config holds the Vault PKI connection and issuance settings.
type Config struct {
	Name       string
	BaseURL    string        // Vault address, e.g. https://vault.example.com:8200
	Token      []byte        // Vault token (AN-8: []byte, never logged)
	Mount      string        // PKI mount path; default "pki"
	Role       string        // Vault PKI role used for signing
	DefaultTTL time.Duration // used when ca.IssueRequest.TTL is empty
}

// String renders Config without secret material so accidental fmt/slog bridges do
// not expose the Vault token.
func (c Config) String() string {
	return fmt.Sprintf("vaultpki.Config{Name:%q BaseURL:%q Token:%s Mount:%q Role:%q DefaultTTL:%s}",
		c.Name, c.BaseURL, tokenLabel(c.Token), c.Mount, c.Role, c.DefaultTTL)
}

// GoString redacts Token for %#v renders.
func (c Config) GoString() string { return c.String() }

// LogValue redacts Token for slog.Any("config", cfg).
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", c.Name),
		slog.String("base_url", c.BaseURL),
		slog.String("token", tokenLabel(c.Token)),
		slog.String("mount", c.Mount),
		slog.String("role", c.Role),
		slog.Duration("default_ttl", c.DefaultTTL),
	)
}

func tokenLabel(token []byte) string {
	if len(token) == 0 {
		return "<empty>"
	}
	return "[redacted]"
}

type backend struct {
	cfg          Config
	client       *http.Client
	customClient bool
	privateCIDRs []netip.Prefix
}

// Option configures the plugin.
type Option func(*backend)

// WithHTTPClient sets the HTTP client (custom timeout/transport/mTLS, tests, or a
// process egress-guard client). The supplied client owns endpoint policy.
func WithHTTPClient(c *http.Client) Option {
	return func(b *backend) {
		if c != nil {
			b.client = c
			b.customClient = true
		}
	}
}

// WithPrivateEndpointCIDRs allowlists private Vault endpoint CIDRs while keeping
// the default SSRF guard for all other resolved addresses.
func WithPrivateEndpointCIDRs(cidrs ...netip.Prefix) Option {
	return func(b *backend) {
		b.privateCIDRs = append([]netip.Prefix(nil), cidrs...)
		if !b.customClient {
			b.client = ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
		}
	}
}

// New builds the Vault PKI plugin. The returned *catemplate.Plugin is a ca.CA.
func New(cfg Config, opts ...Option) *catemplate.Plugin {
	cfg = normalizeConfig(cfg)
	cfg.Token = secrettext.Clone(cfg.Token)
	b := &backend{cfg: cfg, client: ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{})}
	for _, o := range opts {
		o(b)
	}
	return catemplate.New(b)
}

// LifetimeOption freezes the adapter fallback alongside the signing role's
// backdate so profiled outbox deliveries and audit recovery use the same TTL.
func LifetimeOption(backdate, fallback time.Duration) ca.Option {
	if fallback <= 0 {
		fallback = defaultTTL
	}
	return ca.WithIssuerLifetime(backdate, fallback)
}

func normalizeConfig(cfg Config) Config {
	cfg.Name = strings.TrimSpace(cfg.Name)
	if cfg.Name == "" {
		cfg.Name = defaultName
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	cfg.Mount = strings.Trim(strings.TrimSpace(cfg.Mount), "/")
	if cfg.Mount == "" {
		cfg.Mount = defaultMount
	}
	cfg.Role = strings.Trim(strings.TrimSpace(cfg.Role), "/")
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = defaultTTL
	}
	return cfg
}

// CAName identifies the authority.
func (b *backend) CAName() string { return b.cfg.Name }

// Destroy erases the one-shot Vault token and drops idle sockets.
func (b *backend) Destroy() {
	secret.Wipe(b.cfg.Token)
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
}

// SigningAuditReference lets an operator find the original command in Vault's
// audit device. Vault does not deduplicate requests by this header. A match
// needs independent confirmation and cannot authorize another signature.
func SigningAuditReference(tenantID, providerKey string) string {
	if tenantID == "" || providerKey == "" {
		return ""
	}
	// Frame both identifiers so different tenants cannot share a reference
	// even if they submit identical requests or use the same upstream role.
	data := fmt.Sprintf("vault-pki-sign:v1:%d:%s:%d:%s", len(tenantID), tenantID, len(providerKey), providerKey)
	return "trstctl-v1-" + crypto.SHA256Hex([]byte(data))
}

// Issue submits the CSR to Vault PKI and returns the PEM chain Vault issued.
func (b *backend) Issue(ctx context.Context, req ca.IssueRequest) ([]byte, error) {
	if b.cfg.BaseURL == "" {
		return nil, fmt.Errorf("vaultpki: base URL is required")
	}
	if err := b.validateEndpoint(); err != nil {
		return nil, err
	}
	if len(b.cfg.Token) == 0 {
		return nil, fmt.Errorf("vaultpki: token is required")
	}
	if b.cfg.Role == "" {
		return nil, fmt.Errorf("vaultpki: role is required")
	}
	if len(req.DNSNames) == 0 {
		return nil, fmt.Errorf("vaultpki: at least one DNS name is required")
	}
	for _, name := range req.DNSNames {
		// alt_names is comma separated: one name must stay one name (N0122).
		if strings.ContainsAny(name, ", \t\r\n;") {
			return nil, fmt.Errorf("vaultpki: a DNS name holds a separator")
		}
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.CSR})
	defer secret.Wipe(csrPEM)
	payload := map[string]any{
		"csr":         secretjson.StringBytes(csrPEM),
		"common_name": req.DNSNames[0],
		"alt_names":   strings.Join(req.DNSNames, ","),
		"ttl":         vaultTTL(req.TTL, b.cfg.DefaultTTL),
	}
	var env vaultEnvelope
	defer env.destroy()
	ref := SigningAuditReference(req.TenantID, req.ProviderIdempotencyKey)
	if err := b.postJSON(ctx, b.signURL(), ref, payload, &env); err != nil {
		return nil, signingError{err}
	}
	if len(env.Errors) > 0 {
		return nil, signingError{errors.New("vaultpki: provider reported an application error")}
	}
	chain, err := assembleChain(env.Data)
	if err != nil {
		return nil, signingError{err}
	}
	return chain, nil
}

func (b *backend) validateEndpoint() error {
	if b.customClient {
		return nil
	}
	return ca.ValidateExternalCAEndpoint("vaultpki", b.cfg.BaseURL, ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
}

func vaultTTL(requested, fallback time.Duration) string {
	d := requested
	if d <= 0 {
		d = fallback
	}
	if d <= 0 {
		d = defaultTTL
	}
	secs := int64(d / time.Second)
	if d%time.Second != 0 {
		secs++
	}
	if secs < 1 {
		secs = 1
	}
	return strconv.FormatInt(secs, 10) + "s"
}

func (b *backend) signURL() string {
	return b.cfg.BaseURL + "/v1/" + b.cfg.Mount + "/sign/" + b.cfg.Role
}

type vaultEnvelope struct {
	Data   signData                 `json:"data"`
	Errors []secretjson.StringBytes `json:"errors,omitempty"`
}

func (e *vaultEnvelope) destroy() {
	for i := range e.Errors {
		secret.Wipe(e.Errors[i])
		e.Errors[i] = nil
	}
	e.Errors = nil
}

type signData struct {
	Certificate  string   `json:"certificate"`
	IssuingCA    string   `json:"issuing_ca"`
	CAChain      []string `json:"ca_chain"`
	SerialNumber string   `json:"serial_number"`
	Expiration   int64    `json:"expiration"`
}

func (b *backend) postJSON(ctx context.Context, url, signingRef string, body, out any) error {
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
	if signingRef != "" {
		httpReq.Header.Set("X-Correlation-Id", signingRef)
	}
	httpReq.Header.Set("X-Vault-Token", secrettext.String(b.cfg.Token))
	resp, err := b.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.New("vaultpki: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return errors.New("vaultpki: read response failed")
	}
	defer secret.Wipe(data)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Vault says why in "errors"; the caller shows that sentence.
		var refused struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(data, &refused)
		return ca.Answered(vaultStatus(resp.StatusCode), ca.AnswerText(ca.Refusal(resp.StatusCode, strings.Join(refused.Errors, "; "), b.cfg.Token)))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("vaultpki: decode response: %w", err)
		}
	}
	return nil
}

type vaultStatus int

func (s vaultStatus) Error() string { return fmt.Sprintf("vaultpki: api error %d", int(s)) }

// A refusal is distinct from losing a response. Neither proves that signing
// never started. Keep the at-most-once claim in both cases. Revocation uses
// the same HTTP helper but must never receive a signing diagnosis.
type signingError struct{ cause error }

func (e signingError) Error() string { return e.cause.Error() }
func (e signingError) Unwrap() error { return e.cause }
func (e signingError) SafeDeliveryClass() string {
	var status vaultStatus
	if errors.As(e.cause, &status) {
		switch status {
		case http.StatusBadRequest:
			return enrollmentdiag.VaultSigningRefused
		case http.StatusUnauthorized, http.StatusForbidden:
			return enrollmentdiag.VaultSigningDenied
		case http.StatusNotFound:
			return enrollmentdiag.VaultSigningRoute
		}
	}
	return enrollmentdiag.VaultSigningUnknown
}

func assembleChain(data signData) ([]byte, error) {
	if strings.TrimSpace(data.Certificate) == "" {
		return nil, fmt.Errorf("vaultpki: sign response carried no certificate")
	}
	parts := []string{data.Certificate}
	if len(data.CAChain) > 0 {
		parts = append(parts, data.CAChain...)
	} else if strings.TrimSpace(data.IssuingCA) != "" {
		parts = append(parts, data.IssuingCA)
	}
	var out []byte
	for _, part := range parts {
		if strings.TrimSpace(part) == "" {
			continue
		}
		out = append(out, []byte(part)...)
		if !strings.HasSuffix(part, "\n") {
			out = append(out, '\n')
		}
	}
	return out, nil
}

var _ catemplate.RevokingBackend = (*backend)(nil)

// Revoke revokes through Vault's PKI secrets engine (epic R2).
//
// Vault revokes by serial number — POST {mount}/revoke with a serial_number —
// so unlike ACME this needs no copy of the certificate. The serial is required,
// and a request without one is refused rather than sent: Vault would answer
// with an error the operator would have to interpret, and "trstctl had nothing
// to revoke with" is the more useful sentence.
func (b *backend) Revoke(ctx context.Context, req ca.RevokeRequest) error {
	serial, err := vaultSerial(req.Serial)
	if err != nil {
		return err
	}
	if err := b.validateEndpoint(); err != nil {
		return err
	}
	var env struct {
		Data struct {
			RevocationTime int64 `json:"revocation_time"`
		} `json:"data"`
		Errors []secretjson.StringBytes `json:"errors,omitempty"`
	}
	defer func() {
		for _, value := range env.Errors {
			secret.Wipe(value)
		}
	}()
	if err := b.postJSON(ctx, b.revokeURL(), "", map[string]string{"serial_number": serial}, &env); err != nil {
		return fmt.Errorf("vaultpki: revoke %s: %w", serial, err)
	}
	// Vault can answer 200 with data:null and an expiry warning without
	// revoking anything. Only its documented positive timestamp confirms
	// revocation; missing/pending/error responses must not create a receipt.
	if len(env.Errors) != 0 || env.Data.RevocationTime <= 0 {
		return errors.New("vaultpki: issuing authority did not confirm revocation")
	}
	return nil
}

// Inventory stores an integer's hexadecimal digits. Vault's certificate lookup
// uses lowercase, colon-separated bytes, including a padded first nibble.
func vaultSerial(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("vaultpki: revocation needs a serial number; none supplied")
	}
	if strings.ContainsAny(value, ":-") {
		separator := ":"
		if strings.Contains(value, "-") {
			separator = "-"
		}
		parts := strings.Split(value, separator)
		for _, part := range parts {
			if len(part) != 2 {
				return "", errors.New("vaultpki: invalid certificate serial byte format")
			}
		}
		value = strings.Join(parts, "")
	}
	if len(value)%2 != 0 {
		value = "0" + value
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", errors.New("vaultpki: invalid hexadecimal certificate serial")
	}
	parts := make([]string, 0, len(value)/2)
	for i := 0; i < len(value); i += 2 {
		parts = append(parts, strings.ToLower(value[i:i+2]))
	}
	return strings.Join(parts, ":"), nil
}

func (b *backend) revokeURL() string {
	return b.cfg.BaseURL + "/v1/" + b.cfg.Mount + "/revoke"
}
