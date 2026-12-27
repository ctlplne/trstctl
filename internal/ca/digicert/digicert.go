// SPDX-License-Identifier: BUSL-1.1

// Package digicert is the DigiCert CertCentral CA plugin (F4, sprint S4.7), built
// from the CA-plugin template (internal/ca/catemplate): it implements only the
// CA-specific Backend and the template contributes the rest. It speaks the
// DigiCert CertCentral Services API — submit an order with the CSR, poll the
// order until it is issued, then download the PEM chain — authenticating with the
// X-DC-DEVKEY header.
//
// CSRs are PEM-encoded for the API with encoding/pem; the package holds no
// crypto/* (AN-3). It carries no signing key — DigiCert custodies issuance — so
// AN-4 is not implicated; on the platform it runs behind ca.IssuanceService for
// idempotency (AN-5) and the outbox (AN-6).
package digicert

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/catemplate"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
)

const (
	defaultProduct = "ssl_plus"
	defaultTTL     = 90 * 24 * time.Hour
	apiBase        = "/services/v2"
	pollInterval   = 500 * time.Millisecond
	maxPolls       = 60
	maxBody        = 1 << 20
)

// backend talks the CertCentral Services API. It is the only CA-specific code;
// the template supplies the ca.CA behavior.
type backend struct {
	name         string
	baseURL      string
	apiKey       []byte
	product      string
	client       *http.Client
	customClient bool
	privateCIDRs []netip.Prefix
	// dcv completes CertCentral DNS TXT validation unattended (A165); nil
	// leaves validation to the DigiCert console.
	dcv ca.TXTPublisher
	// poll spaces order and validation checks; dcvTimeout bounds the wait
	// for validation (A165-L4).
	poll       time.Duration
	dcvTimeout time.Duration
}

// WithPollInterval sets the first spacing between checks (A165-L4).
func WithPollInterval(d time.Duration) Option {
	return func(b *backend) {
		if d > 0 {
			b.poll = d
		}
	}
}

// WithDCVTimeout bounds how long CertCentral's domain validation is waited
// for (A165-L4); ca.DefaultDCVTimeout when unset.
func WithDCVTimeout(d time.Duration) Option {
	return func(b *backend) {
		if d > 0 {
			b.dcvTimeout = d
		}
	}
}

// Option configures the plugin.
type Option func(*backend)

// WithHTTPClient sets the HTTP client (for custom timeouts, mTLS transport, tests,
// or a process egress-guard client). The supplied client owns endpoint policy.
func WithHTTPClient(c *http.Client) Option {
	return func(b *backend) {
		if c != nil {
			b.client = c
			b.customClient = true
		}
	}
}

// WithPrivateEndpointCIDRs allowlists private CA endpoint CIDRs while keeping the
// default SSRF guard for all other resolved addresses.
func WithPrivateEndpointCIDRs(cidrs ...netip.Prefix) Option {
	return func(b *backend) {
		b.privateCIDRs = append([]netip.Prefix(nil), cidrs...)
		if !b.customClient {
			b.client = ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
		}
	}
}

// WithProduct sets the CertCentral product identifier (default "ssl_plus").
func WithProduct(product string) Option {
	return func(b *backend) {
		if product != "" {
			b.product = product
		}
	}
}

// New builds the DigiCert plugin for the CertCentral API at baseURL (for example
// https://www.digicert.com) authenticating with apiKey. The returned
// *catemplate.Plugin is a ca.CA.
func New(name, baseURL string, apiKey []byte, opts ...Option) *catemplate.Plugin {
	b := &backend{name: name, baseURL: baseURL, apiKey: secrettext.Clone(apiKey), product: defaultProduct, client: ca.DefaultExternalCAHTTPClient(ca.HTTPClientConfig{}),
		poll: pollInterval, dcvTimeout: ca.DefaultDCVTimeout}
	for _, o := range opts {
		o(b)
	}
	return catemplate.New(b)
}

// CAName identifies the authority.
func (b *backend) CAName() string { return b.name }

// Destroy erases the one-shot CertCentral credential and drops idle sockets.
func (b *backend) Destroy() {
	secret.Wipe(b.apiKey)
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
}

// Issue runs the CertCentral issuance flow: submit the order, await issuance,
// download the chain.
func (b *backend) Issue(ctx context.Context, req ca.IssueRequest) ([]byte, error) {
	if err := b.validateEndpoint(); err != nil {
		return nil, err
	}
	if len(req.DNSNames) == 0 {
		return nil, fmt.Errorf("digicert: at least one DNS name is required")
	}
	orderID, certID, dcvRandom, err := b.submitOrder(ctx, req)
	if err != nil {
		return nil, err
	}
	if b.dcv != nil {
		if err := b.validateDomains(ctx, req.TenantID, orderID, req.DNSNames, dcvRandom); err != nil {
			return nil, err
		}
	}
	certID, err = b.awaitIssued(ctx, orderID, certID)
	if err != nil {
		return nil, err
	}
	return b.downloadChain(ctx, certID)
}

func (b *backend) validateEndpoint() error {
	if b.customClient {
		return nil
	}
	return ca.ValidateExternalCAEndpoint("digicert", b.baseURL, ca.HTTPClientConfig{AllowPrivateCIDRs: b.privateCIDRs})
}

// ValidateValidity checks that CertCentral can express a requested lifetime in whole days.
func ValidateValidity(ttl time.Duration) error {
	if ttl > 0 && ttl < 24*time.Hour {
		return fmt.Errorf("DigiCert CertCentral orders use whole days and cannot request a %s certificate; select a compatible profile or issuing authority", ttl)
	}
	return nil
}

// submitOrder POSTs the order with the CSR (PEM) and returns the order and (if
// the order is issued without approval) certificate ids.
func (b *backend) submitOrder(ctx context.Context, req ca.IssueRequest) (orderID, certID int, dcvRandom string, err error) {
	ttl := req.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if err := ValidateValidity(ttl); err != nil {
		return 0, 0, "", fmt.Errorf("%w: %w", ca.ErrIssuanceNotSubmitted, err)
	}
	days := int(ttl / (24 * time.Hour))
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: req.CSR})
	payload := map[string]any{
		"certificate": map[string]any{
			"common_name":     req.DNSNames[0],
			"dns_names":       req.DNSNames,
			"csr":             string(csrPEM),
			"signature_hash":  "sha256",
			"server_platform": map[string]any{"id": -1},
		},
		"order_validity": map[string]any{"days": days},
		"skip_approval":  true,
		"payment_method": "balance",
	}
	if b.dcv != nil {
		payload["dcv_method"] = "dns-txt-token"
	}
	var out struct {
		ID             int    `json:"id"`
		CertificateID  int    `json:"certificate_id"`
		DCVRandomValue string `json:"dcv_random_value"`
	}
	if err := b.do(ctx, http.MethodPost, b.orderURL(b.product), payload, &out); err != nil {
		return 0, 0, "", err
	}
	if out.ID == 0 {
		return 0, 0, "", fmt.Errorf("digicert: order response carried no order id")
	}
	return out.ID, out.CertificateID, out.DCVRandomValue, nil
}

// awaitIssued polls the order until it reaches the issued status, returning the
// certificate id. CertCentral OV/EV orders may require validation before issuing;
// the bounded poll covers a double's immediate issuance and a brief real delay,
// while the outbox (AN-6) absorbs longer waits on the platform.
func (b *backend) awaitIssued(ctx context.Context, orderID, certID int) (int, error) {
	for attempt := 0; attempt < maxPolls; attempt++ {
		var info struct {
			Status      string `json:"status"`
			Certificate struct {
				ID int `json:"id"`
			} `json:"certificate"`
		}
		if err := b.do(ctx, http.MethodGet, b.orderURL(strconv.Itoa(orderID)), nil, &info); err != nil {
			return 0, err
		}
		cid := certID
		if info.Certificate.ID != 0 {
			cid = info.Certificate.ID
		}
		switch info.Status {
		case "issued":
			if cid == 0 {
				return 0, errors.New("digicert: issued order carried no certificate id")
			}
			return cid, nil
		case "rejected", "canceled":
			return 0, errors.New("digicert: order terminated without issuance")
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(b.poll):
		}
	}
	return 0, errors.New("digicert: order was not issued within the polling window")
}

// downloadChain fetches the full PEM chain (pem_all) for the certificate.
func (b *backend) downloadChain(ctx context.Context, certID int) ([]byte, error) {
	url := b.baseURL + apiBase + "/certificate/" + strconv.Itoa(certID) + "/download/format/pem_all"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("X-DC-DEVKEY", secrettext.String(b.apiKey))
	resp, err := b.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, errors.New("digicert: download request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return nil, errors.New("digicert: read certificate response failed")
	}
	if resp.StatusCode >= 400 {
		secret.Wipe(data)
		return nil, apiError(resp.StatusCode, data)
	}
	return data, nil
}

func (b *backend) orderURL(suffix string) string {
	return b.baseURL + apiBase + "/order/certificate/" + suffix
}

// do issues a JSON request, decoding the response into out (when non-nil) and
// normalizing CertCentral failures to status-only errors.
func (b *backend) do(ctx context.Context, method, url string, body, out any) error {
	var reader io.Reader
	var buf []byte
	if body != nil {
		var err error
		buf, err = json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(buf)
	}
	defer secret.Wipe(buf)
	httpReq, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return err
	}
	httpReq.Header.Set("X-DC-DEVKEY", secrettext.String(b.apiKey))
	httpReq.Header.Set("Accept", "application/json")
	if body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.client.Do(httpReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return errors.New("digicert: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := secret.ReadBounded(resp.Body, maxBody)
	if err != nil {
		return errors.New("digicert: read response failed")
	}
	defer secret.Wipe(data)
	if resp.StatusCode >= 400 {
		return apiError(resp.StatusCode, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("digicert: decode response: %w", err)
		}
	}
	return nil
}

// apiError deliberately ignores CertCentral's free-form error envelope.
func apiError(status int, _ []byte) error {
	return ca.WithStatus(status, fmt.Errorf("digicert: api error %d", status))
}
