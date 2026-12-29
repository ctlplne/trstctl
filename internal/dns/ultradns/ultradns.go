// SPDX-License-Identifier: BUSL-1.1

// Package ultradns is the Neustar/Vercara UltraDNS DNS-01 provider (S8b.10), built
// from the DNS-provider plugin template — the acme.DNSProvider interface plus the
// acme.ConformDNSProvider harness. It publishes and retracts the _acme-challenge TXT
// records the DNS-01 solver needs by calling UltraDNS's REST API over HTTPS, using a
// PUT upsert of the TXT rrset to present and a DELETE to clean up.
//
// Authentication is a caller-supplied OAuth2 bearer token, carried opaquely in an
// Authorization header. The token is never logged and is sealed at rest by the
// caller via the platform secret store (AN-8); error values built here never embed
// it. A provider does exactly two things — present and clean up a TXT record in one
// zone — and makes no other outbound calls; its capability grant is net.dial to the
// UltraDNS host only (the least-privilege pattern of the connector SDK, S5.5).
//
// Idempotency (AN-5): PresentTXT is a PUT upsert of the whole rrset, so re-presenting
// the same record is a no-op; CleanupTXT treats a 404 ("rrset not found") as success,
// so a retried cleanup never errors and never orphans records. When the solver runs
// inside the issuance path, that path provides the outbox delivery (AN-6).
//
// This package imports no crypto/* (AN-3): UltraDNS authenticates with a bearer token
// over TLS, so there is no client-side request signing to perform.
package ultradns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

const txtTTL = 60

// Provider satisfies the DNS-01 plugin template.
var _ acme.DNSProvider = (*Provider)(nil)

// Credentials carry the OAuth2 bearer token UltraDNS authenticates with. The token
// is opaque to this package, never logged, and sealed at rest by the caller (AN-8).
type Credentials struct {
	BearerToken []byte
}

// HTTPDoer is the minimal HTTP client seam: production uses http.DefaultClient,
// tests inject the in-memory double's client.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Provider is an UltraDNS DNS-01 provider bound to a single zone.
type Provider struct {
	zone     string
	endpoint string // base URL, no trailing slash
	host     string // host[:port] of endpoint, for the net.dial grant
	creds    Credentials
	doer     HTTPDoer
}

// Option configures a Provider.
type Option func(*Provider)

// WithEndpoint overrides the UltraDNS API endpoint (for tests or alternate
// regions/partitions).
func WithEndpoint(endpoint string) Option {
	return func(p *Provider) { p.setEndpoint(endpoint) }
}

// WithHTTPClient injects the HTTP doer (tests pass the double's client).
func WithHTTPClient(d HTTPDoer) Option {
	return func(p *Provider) { p.doer = d }
}

// New returns an UltraDNS provider that manages TXT records in zone, authenticating
// with creds. The endpoint defaults to the public UltraDNS API host.
func New(zone string, creds Credentials, opts ...Option) *Provider {
	creds.BearerToken = secrettext.Clone(creds.BearerToken)
	p := &Provider{
		zone:  zone,
		creds: creds,
		doer:  netsec.SafeClient(30 * time.Second),
	}
	p.setEndpoint("https://api.ultradns.com")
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
func (p *Provider) Name() string { return "ultradns" }

// Capabilities declares the least privilege the provider needs: reach the UltraDNS
// endpoint over the network. No filesystem, no exec, no other host (S5.5 lineage).
func (p *Provider) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, p.host)
}

// PresentTXT adds value to the TXT rrset of name and keeps the values that are
// there already: a PUT replaces the whole rrset. Presenting a value twice changes
// nothing (AN-5).
func (p *Provider) PresentTXT(ctx context.Context, name, value string) error {
	var blind bool // the credential may not read, so there is nothing to check afterwards
	return recordset.Settle(func() error { return p.add(ctx, name, value, &blind) }, p.holds(ctx, name, value, true, &blind))
}

// holds says whether value is in the set, or is not, as present asks.
func (p *Provider) holds(ctx context.Context, name, value string, present bool, blind *bool) func() (bool, error) {
	return func() (bool, error) {
		if *blind {
			return true, nil
		}
		set, _, err := p.read(ctx, name)
		if mayNotRead(err) {
			return true, nil
		}
		return slices.Contains(set.RData, quote(value)) == present, err
	}
}

func (p *Provider) add(ctx context.Context, name, value string, blind *bool) error {
	set, found, err := p.read(ctx, name)
	*blind = mayNotRead(err)
	if err != nil && !mayNotRead(err) {
		return err
	}
	if slices.Contains(set.RData, quote(value)) {
		return nil
	}
	if !found {
		set.TTL = txtTTL
	}
	set.RData = append(set.RData, quote(value))
	return p.write(ctx, "present", name, set)
}

// CleanupTXT removes value from the TXT rrset of name and deletes the rrset only
// when nothing else is in it. A value that is already gone is a no-op, so a
// retried cleanup never errors (AN-5).
func (p *Provider) CleanupTXT(ctx context.Context, name, value string) error {
	var blind bool // the credential may not read, so there is nothing to check afterwards
	return recordset.Settle(func() error { return p.remove(ctx, name, value, &blind) }, p.holds(ctx, name, value, false, &blind))
}

func (p *Provider) remove(ctx context.Context, name, value string, blind *bool) error {
	set, found, err := p.read(ctx, name)
	*blind = mayNotRead(err)
	if mayNotRead(err) {
		set.RData, found, err = []string{quote(value)}, true, nil
	}
	if err != nil || !found || !slices.Contains(set.RData, quote(value)) {
		return err
	}
	set.RData = slices.DeleteFunc(set.RData, func(v string) bool { return v == quote(value) })
	if len(set.RData) != 0 {
		return p.write(ctx, "cleanup", name, set)
	}
	req, err := p.newRequest(ctx, http.MethodDelete, name, nil)
	if err != nil {
		return err
	}
	if err := p.do(req, nil, "cleanup", name); err != nil && !isStatus(err, http.StatusNotFound) {
		return err
	}
	return nil
}

func (p *Provider) write(ctx context.Context, action, name string, set rrset) error {
	body, err := json.Marshal(set)
	if err != nil {
		return fmt.Errorf("ultradns: encode rrset: %w", err)
	}
	req, err := p.newRequest(ctx, http.MethodPut, name, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return p.do(req, nil, action, name)
}

// mayNotRead reports that the credential may write the zone and not read it. Such a
// credential sets and removes its own value alone, as it always did.
func mayNotRead(err error) bool {
	return isStatus(err, http.StatusForbidden)
}

// read returns the TXT rrset of name; a 404 means there is none.
func (p *Provider) read(ctx context.Context, name string) (rrset, bool, error) {
	req, err := p.newRequest(ctx, http.MethodGet, name, nil)
	if err != nil {
		return rrset{}, false, err
	}
	var listed struct {
		RRSets []rrset `json:"rrSets"`
	}
	if err := p.do(req, &listed, "read", name); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return rrset{}, false, nil
		}
		return rrset{}, false, err
	}
	if len(listed.RRSets) == 0 {
		return rrset{}, false, nil
	}
	return listed.RRSets[0], true, nil
}

func isStatus(err error, status int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == status
}

// newRequest builds an authenticated request to the TXT rrset path for name.
func (p *Provider) newRequest(ctx context.Context, method, name string, body io.Reader) (*http.Request, error) {
	path := "/zones/" + p.zone + "/rrsets/TXT/" + name
	req, err := http.NewRequestWithContext(ctx, method, p.endpoint+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", p.creds.BearerToken))
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// do runs req through the shared cloudhttp round-trip (bounded read, non-2xx
// normalization, drain; CODE-006) and maps a non-2xx response to an *apiError so
// CleanupTXT's 404-is-a-no-op predicate can inspect the retained status without
// retaining attacker-controlled response bytes (AN-8). UltraDNS returns no body the
// provider reads, so out is nil.
func (p *Provider) do(req *http.Request, out any, action, name string) error {
	if err := cloudhttp.JSON(p.doer, req, out); err != nil {
		var se *cloudhttp.StatusError
		if errors.As(err, &se) {
			return &apiError{status: se.StatusCode}
		}
		return fmt.Errorf("ultradns: %s %s: %w", action, name, err)
	}
	return nil
}

// quote wraps a TXT value in the double quotes UltraDNS stores its TXT rdata under.
func quote(v string) string { return "\"" + v + "\"" }

// rrset is the UltraDNS TXT rrset upsert body.
type rrset struct {
	TTL   int      `json:"ttl"`
	RData []string `json:"rdata"`
}

// apiError is a non-2xx UltraDNS response. It deliberately retains only the status;
// an upstream body is attacker-controlled and may echo submitted material (AN-8).
type apiError struct {
	status int
}

func (e *apiError) Error() string { return fmt.Sprintf("ultradns: status %d", e.status) }
