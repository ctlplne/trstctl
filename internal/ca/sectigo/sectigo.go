// SPDX-License-Identifier: BUSL-1.1

// Package sectigo is the Sectigo Certificate Manager (SCM) CA plugin (F4, sprint
// S4.8), built from the CA-plugin template (internal/ca/catemplate): it
// implements only the CA-specific Backend and the template contributes the rest.
// It speaks the SCM SSL REST API — enroll with the CSR, then poll collect until
// the order is issued — authenticating with the login/password/customerUri
// headers. SCM issues asynchronously, so collect reports code -183 ("being
// processed") until the chain is ready.
//
// CSRs are PEM-encoded for the API with encoding/pem; the package holds no
// crypto/* (AN-3). It carries no signing key — Sectigo custodies issuance — so
// AN-4 is not implicated; on the platform it runs behind ca.IssuanceService for
// idempotency (AN-5) and the outbox (AN-6).
package sectigo

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/catemplate"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
)

const (
	apiBase            = "/api/ssl/v1"
	defaultTermDays    = 365
	defaultPoll        = 2 * time.Second
	maxPolls           = 60
	maxBody            = 1 << 20
	codeBeingProcessed = -183 // SCM "order still being processed"
)

// Config holds the SCM connection and enrollment settings.
//
// Password is the SCM API secret; it is held as []byte, never a string, so it can
// be wiped and is not freely copied by the GC (AN-8). Login/CustomerURI are
// non-secret identifiers.
type Config struct {
	Name        string
	BaseURL     string // e.g. https://cert-manager.com
	Login       string
	Password    []byte // SCM API password (AN-8: []byte, never logged)
	CustomerURI string
	OrgID       int // organization/department the certificate is issued under
	CertType    int // SCM certificate profile/type id
}

// backend talks the SCM SSL REST API. It is the only CA-specific code; the
// template supplies the ca.CA behavior.
type backend struct {
	cfg          Config
	client       *http.Client
	poll         time.Duration
	customClient bool
	privateCIDRs []netip.Prefix
	// dcv completes SCM's DNS TXT validation unattended (A165); nil leaves
	// validation to Sectigo's console.
	dcv ca.TXTPublisher
	// dcvTimeout bounds the wait for SCM's validation (A165-L4).
	dcvTimeout time.Duration
}

// WithDCVTimeout bounds how long SCM's domain validation is waited for
// (A165-L4); ca.DefaultDCVTimeout when unset.
func WithDCVTimeout(d time.Duration) Option {
	return func(b *backend) {
		if d > 0 {
			b.dcvTimeout = d
		}
	}
}

// Option configures the plugin.
type Option func(*backend)

// WithHTTPClient sets the HTTP client (custom timeouts/transport, tests, or a
// process egress-guard client). The supplied client owns endpoint policy.
func WithHTTPClient(c *http.Client) Option {
	return func(b *backend) {
		if c != nil {
			b.client = c
			b.customClient = true
		}
	}
}

// WithPrivateEndpointCIDRs allowlists private Sectigo endpoint CIDRs while keeping
// the default SSRF guard for all other resolved addresses.
func WithPrivateEndpointCIDRs(cidrs ...netip.Prefix) Option {
	return func(b *backend) {
		b.privateCIDRs = append([]netip.Prefix(nil), cidrs...)
		if !b.customClient {
			b.client = ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
		}
	}
}

// WithPollInterval sets the delay between collect polls while SCM is issuing.
func WithPollInterval(d time.Duration) Option {
	return func(b *backend) {
		if d > 0 {
			b.poll = d
		}
	}
}

// New builds the Sectigo plugin. The returned *catemplate.Plugin is a ca.CA.
func New(cfg Config, opts ...Option) *catemplate.Plugin {
	cfg.Password = secrettext.Clone(cfg.Password)
	b := &backend{cfg: cfg, client: ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{}), poll: defaultPoll, dcvTimeout: ca.DefaultDCVTimeout}
	for _, o := range opts {
		o(b)
	}
	return catemplate.New(b)
}

// CAName identifies the authority.
func (b *backend) CAName() string { return b.cfg.Name }

// Destroy erases the one-shot SCM password and drops idle sockets.
func (b *backend) Destroy() {
	secret.Wipe(b.cfg.Password)
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
}

// Issue enrolls the CSR with SCM and collects the issued chain.
func (b *backend) Issue(ctx context.Context, req ca.IssueRequest) ([]byte, error) {
	if err := b.validateEndpoint(); err != nil {
		return nil, err
	}
	if len(req.DNSNames) == 0 {
		return nil, fmt.Errorf("sectigo: at least one DNS name is required")
	}
	if b.dcv != nil {
		if err := b.validateDomains(ctx, req.TenantID, req.DNSNames); err != nil {
			if ca.Interrupted(err) {
				// The CSR is submitted only after the names are validated, so
				// an interrupted order can safely go on later.
				err = fmt.Errorf("%w: %w", ca.ErrIssuanceNotSubmitted, err)
			}
			return nil, err
		}
	}
	if err := ca.BeginSigning(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ca.ErrIssuanceNotSubmitted, err)
	}
	sslID, err := b.enroll(ctx, req)
	if err != nil {
		return nil, err
	}
	return b.collect(ctx, sslID)
}

func (b *backend) validateEndpoint() error {
	if b.customClient {
		return nil
	}
	return ca.ValidateExternalCAEndpoint("sectigo", b.cfg.BaseURL, ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
}

// ValidateValidity checks that Sectigo Certificate Manager can express a
// requested lifetime: its terms are whole days.
func ValidateValidity(ttl time.Duration) error {
	if ttl > 0 && ttl < 24*time.Hour {
		return fmt.Errorf("sectigo: the terms are whole days and cannot express a %s certificate; select a compatible profile or issuing authority", ttl)
	}
	return nil
}

// enroll submits the CSR and returns the SCM certificate id (sslId).
func (b *backend) enroll(ctx context.Context, req ca.IssueRequest) (int, error) {
	if err := ValidateValidity(req.TTL); err != nil {
		return 0, fmt.Errorf("%w: %w", ca.ErrIssuanceNotSubmitted, err)
	}
	term := int(req.TTL / (24 * time.Hour))
	if term < 1 {
		term = defaultTermDays
	}
	if err := ca.ValidateRequestedDNSNames(req.DNSNames); err != nil {
		return 0, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.CSR})
	payload := map[string]any{
		"orgId":         b.cfg.OrgID,
		"csr":           string(csrPEM),
		"certType":      b.cfg.CertType,
		"term":          term,
		"numberServers": 1,
		"serverType":    -1,
		"subjAltNames":  strings.Join(req.DNSNames, ","),
		"comments":      "Issued by trstctl",
	}
	var out struct {
		SSLID   int    `json:"sslId"`
		RenewID string `json:"renewId"`
	}
	if err := b.postJSON(ctx, b.cfg.BaseURL+apiBase+"/enroll", payload, &out); err != nil {
		return 0, err
	}
	if out.SSLID == 0 {
		return 0, fmt.Errorf("sectigo: enroll returned no sslId")
	}
	return out.SSLID, nil
}

// collect polls for the issued chain, returning it once SCM stops reporting
// "being processed". The bounded poll covers a double's immediate issuance and a
// brief real delay; the outbox (AN-6) absorbs longer waits on the platform.
func (b *backend) collect(ctx context.Context, sslID int) ([]byte, error) {
	url := b.cfg.BaseURL + apiBase + "/collect/" + strconv.Itoa(sslID) + "/pem"
	for attempt := 0; attempt < maxPolls; attempt++ {
		chain, pending, err := b.tryCollect(ctx, url)
		if err != nil {
			return nil, err
		}
		if !pending {
			return chain, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(b.poll):
		}
	}
	return nil, fmt.Errorf("sectigo: certificate %d was not issued within the polling window", sslID)
}

// tryCollect performs one collect: the PEM chain on 200, pending=true when SCM
// reports code -183, or a fatal error otherwise.
func (b *backend) tryCollect(ctx context.Context, url string) (chain []byte, pending bool, err error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	b.setAuth(httpReq)
	resp, err := b.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, false, err
		}
		return nil, false, errors.New("sectigo: collect request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return nil, false, errors.New("sectigo: read collect response failed")
	}
	if resp.StatusCode == http.StatusOK {
		return data, false, nil
	}
	defer secret.Wipe(data)
	if code, ok := parseErrorCode(data); ok && code == codeBeingProcessed {
		return nil, true, nil
	}
	return nil, false, fmt.Errorf("sectigo: collect: api error %d", resp.StatusCode)
}

// postJSON issues a JSON POST, decoding the response into out and mapping an SCM
// error response to a status-only Go error.
func (b *backend) postJSON(ctx context.Context, url string, body, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	defer secret.Wipe(buf)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	b.setAuth(httpReq)
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.New("sectigo: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return errors.New("sectigo: read response failed")
	}
	defer secret.Wipe(data)
	if resp.StatusCode >= 400 {
		return ca.WithStatus(resp.StatusCode, fmt.Errorf("sectigo: api error %d", resp.StatusCode))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("sectigo: decode response: %w", err)
		}
	}
	return nil
}

func (b *backend) setAuth(r *http.Request) {
	r.Header.Set("login", b.cfg.Login)
	// net/http forces header values to string. Keep that conversion at the final
	// wire edge and never retain or format the resulting value.
	r.Header.Set("password", secrettext.String(b.cfg.Password))
	r.Header.Set("customerUri", b.cfg.CustomerURI)
	r.Header.Set("Accept", "application/json")
}

// parseErrorCode reads only SCM's bounded numeric classifier. The free-form
// description is intentionally never decoded because a gateway may echo the
// password or request body into it.
func parseErrorCode(data []byte) (code int, ok bool) {
	var env struct {
		Code int `json:"code"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		return 0, false
	}
	return env.Code, true
}
