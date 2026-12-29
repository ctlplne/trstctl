// SPDX-License-Identifier: BUSL-1.1

// Package ns1 is the NS1 (IBM NS1 Connect) DNS-01 provider (S8b.9), built from the
// DNS-provider plugin template — the acme.DNSProvider interface plus the
// acme.ConformDNSProvider harness, the same shape as the Route 53 reference provider
// (internal/dns/route53). It publishes and retracts the _acme-challenge TXT records
// the DNS-01 solver needs by calling the NS1 v1 records API over HTTPS, authenticated
// with an NS1 API key in the X-NSONE-Key header.
//
// A provider does exactly two things — present and clean up a TXT record in one
// zone — and makes no other outbound calls; its capability grant is net.dial to the
// NS1 API host only (the least-privilege pattern of the connector SDK, S5.5). The
// API key is carried as an opaque value, is never logged, and is sealed at rest by
// the caller via the platform secret store (AN-8). This package imports no crypto/*
// (AN-3): NS1 authenticates with a bearer-style header, so there is no client-side
// signing to route through the crypto boundary.
//
// Idempotency (AN-5): an NS1 record PUT is create-or-replace, so PresentTXT is an
// upsert and re-presenting the same record is a no-op; CleanupTXT treats a 404
// (record already gone) as success, so a retried cleanup never errors and never
// orphans records. When the solver runs inside the issuance path, that path provides
// the outbox delivery (AN-6).
package ns1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"time"
	"trstctl.com/trstctl/internal/cloudhttp"
	"trstctl.com/trstctl/internal/dns/egress"
	"trstctl.com/trstctl/internal/dns/recordset"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/secrettext"
)

// defaultEndpoint is the public NS1 API base URL.
const defaultEndpoint = "https://api.nsone.net/v1"

// apiKeyHeader is the NS1 authentication header carrying the API key.
const apiKeyHeader = "X-NSONE-Key" // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)

// Provider satisfies the DNS-01 plugin template.
var _ acme.DNSProvider = (*Provider)(nil)

// Credentials are the NS1 API credentials used to authenticate requests. The API key
// is opaque to this package, never logged, and sealed at rest by the caller (AN-8).
type Credentials struct {
	APIKey []byte
}

// HTTPDoer is the minimal HTTP client seam: production uses http.DefaultClient, tests
// inject the in-process NS1 double's client.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Provider is an NS1 DNS-01 provider bound to a single zone.
type Provider struct {
	zone     string
	endpoint string // base URL, no trailing slash
	host     string // host[:port] of endpoint, for the net.dial grant
	creds    Credentials
	doer     HTTPDoer
}

// Option configures a Provider.
type Option func(*Provider)

// WithEndpoint overrides the NS1 API endpoint (for tests or a private NS1 Connect
// deployment).
func WithEndpoint(endpoint string) Option {
	return func(p *Provider) { p.setEndpoint(endpoint) }
}

// WithHTTPClient injects the HTTP doer (tests pass the NS1 double's client).
func WithHTTPClient(d HTTPDoer) Option {
	return func(p *Provider) { p.doer = d }
}

// New returns an NS1 provider that manages TXT records in zone, authenticating with
// creds. The endpoint defaults to the public NS1 API host.
func New(zone string, creds Credentials, opts ...Option) *Provider {
	creds.APIKey = secrettext.Clone(creds.APIKey)
	p := &Provider{
		zone:  strings.TrimSuffix(zone, "."),
		creds: creds,
		doer:  netsec.SafeClient(30 * time.Second),
	}
	p.setEndpoint(defaultEndpoint)
	for _, o := range opts {
		o(p)
	}
	return p
}

func (p *Provider) setEndpoint(endpoint string) {
	if err := egress.CheckEndpointScheme(endpoint); err != nil {
		// Fail closed: an empty base makes every request fail before dialing.
		p.endpoint, p.host = "", ""
		return
	}
	p.endpoint = strings.TrimRight(endpoint, "/")
	if u, err := url.Parse(endpoint); err == nil {
		p.host = u.Host
	}
}

// Name identifies the provider.
func (p *Provider) Name() string { return "ns1" }

// Capabilities declares the least privilege the provider needs: reach the NS1 API
// host over the network. No filesystem, no exec, no other host (S5.5 lineage).
func (p *Provider) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, p.host)
}

// recordURL is the NS1 records endpoint for the (zone, name) TXT record:
// {endpoint}/zones/{zone}/{name}/TXT.
func (p *Provider) recordURL(name string) string {
	domain := strings.TrimSuffix(name, ".")
	return p.endpoint + "/zones/" + p.zone + "/" + domain + "/TXT"
}

// PresentTXT adds value to the TXT record of name and keeps the answers that are
// there already. NS1 creates a record with PUT and changes one with POST.
// Presenting a value twice changes nothing (AN-5).
func (p *Provider) PresentTXT(ctx context.Context, name, value string) error {
	var blind bool // the credential may not read, so there is nothing to check afterwards
	return recordset.Settle(func() error { return p.add(ctx, name, value, &blind) }, p.holds(ctx, name, value, true, &blind))
}

// holds says whether value is in the record, or is not, as present asks.
func (p *Provider) holds(ctx context.Context, name, value string, present bool, blind *bool) func() (bool, error) {
	return func() (bool, error) {
		if *blind {
			return true, nil
		}
		record, _, err := p.read(ctx, name)
		if mayNotRead(err) {
			return true, nil
		}
		return (record.index(value) >= 0) == present, err
	}
}

func (p *Provider) add(ctx context.Context, name, value string, blind *bool) error {
	record, found, err := p.read(ctx, name)
	*blind = mayNotRead(err)
	if err != nil && !mayNotRead(err) {
		return fmt.Errorf("ns1: present %s: %w", name, err)
	}
	if record.index(value) >= 0 {
		return nil
	}
	method := http.MethodPut
	if found {
		method = http.MethodPost
	}
	record.Answers = append(record.Answers, answer{Answer: []string{value}})
	if err := p.write(ctx, method, name, record); err != nil {
		return fmt.Errorf("ns1: present %s: %w", name, err)
	}
	return nil
}

// CleanupTXT removes the answer that holds value and deletes the record only when
// no other answer is left. A value that is already gone is a no-op, so a retried
// cleanup never errors (AN-5).
func (p *Provider) CleanupTXT(ctx context.Context, name, value string) error {
	var blind bool // the credential may not read, so there is nothing to check afterwards
	return recordset.Settle(func() error { return p.drop(ctx, name, value, &blind) }, p.holds(ctx, name, value, false, &blind))
}

func (p *Provider) drop(ctx context.Context, name, value string, blind *bool) error {
	record, found, err := p.read(ctx, name)
	*blind = mayNotRead(err)
	if mayNotRead(err) {
		record.Answers, found, err = []answer{{Answer: []string{value}}}, true, nil
	}
	if err != nil {
		return fmt.Errorf("ns1: cleanup %s: %w", name, err)
	}
	at := record.index(value)
	if !found || at < 0 {
		return nil
	}
	record.Answers = slices.Delete(record.Answers, at, at+1)
	if len(record.Answers) != 0 {
		err = p.write(ctx, http.MethodPost, name, record)
	} else {
		err = p.remove(ctx, name)
	}
	if err != nil {
		return fmt.Errorf("ns1: cleanup %s: %w", name, err)
	}
	return nil
}

func (r recordBody) index(value string) int {
	return slices.IndexFunc(r.Answers, func(a answer) bool { return strings.Join(a.Answer, "") == value })
}

func (p *Provider) write(ctx context.Context, method, name string, record recordBody) error {
	body, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("ns1: encode record: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.recordURL(name), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return p.do(req, nil)
}

func (p *Provider) remove(ctx context.Context, name string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, p.recordURL(name), nil)
	if err != nil {
		return err
	}
	if err := p.do(req, nil); err != nil && !isStatus(err, http.StatusNotFound) {
		return err
	}
	return nil
}

// mayNotRead reports that the credential may write the zone and not read it. Such a
// credential sets and removes its own value alone, as it always did.
func mayNotRead(err error) bool {
	return isStatus(err, http.StatusForbidden)
}

// read returns the TXT record of name; a 404 means there is none.
func (p *Provider) read(ctx context.Context, name string) (recordBody, bool, error) {
	var record recordBody
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.recordURL(name), nil)
	if err != nil {
		return record, false, err
	}
	if err := p.do(req, &record); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return recordBody{}, false, nil
		}
		return record, false, err
	}
	return record, true, nil
}

func isStatus(err error, status int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == status
}

// do sets the NS1 auth header on req and runs it through the shared cloudhttp
// round-trip (bounded read, non-2xx normalization, drain; CODE-006). A non-2xx
// response is translated into a status-only *apiError so CleanupTXT's 404-is-a-no-op
// predicate works without retaining attacker-controlled response bytes (AN-8). The
// NS1 records API returns no body the provider reads, so out is nil.
func (p *Provider) do(req *http.Request, out any) error {
	req.Header.Set(apiKeyHeader, secrettext.String(p.creds.APIKey))
	if err := cloudhttp.JSON(p.doer, req, out); err != nil {
		var se *cloudhttp.StatusError
		if errors.As(err, &se) {
			return &apiError{status: se.StatusCode}
		}
		return err
	}
	return nil
}

// recordBody is the NS1 records-API request body for a TXT record. Only the answers
// are sent; NS1 infers zone/domain/type from the request path.
type recordBody struct {
	Answers []answer `json:"answers"`
	TTL     int      `json:"ttl,omitempty"`
}

type answer struct {
	Answer []string        `json:"answer"`
	Meta   json.RawMessage `json:"meta,omitempty"`
}

// apiError is a non-2xx NS1 response. It deliberately retains only the status; an
// upstream body is attacker-controlled and may echo submitted material (AN-8).
type apiError struct {
	status int
}

func (e *apiError) Error() string { return fmt.Sprintf("ns1: status %d", e.status) }
