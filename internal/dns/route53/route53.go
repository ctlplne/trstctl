// SPDX-License-Identifier: BUSL-1.1

// Package route53 is the AWS Route 53 reference DNS-01 provider (S8b.1), the first
// provider built from the DNS-provider plugin template — the acme.DNSProvider
// interface plus the acme.ConformDNSProvider harness. It publishes and retracts the
// _acme-challenge TXT records the DNS-01 solver needs by calling Route 53's
// ChangeResourceRecordSets API (UPSERT to present, DELETE to clean up) over HTTPS,
// signed with AWS Signature Version 4.
//
// Like the ACM deployment connector (internal/connector/acm), the keyed MAC and
// digests route through the crypto boundary (internal/crypto; AN-3) and the package
// imports no crypto/*. API credentials are carried as opaque strings, are never
// logged, and are sealed at rest by the caller via the platform secret store
// (AN-8). A provider does exactly two things — present and clean up a TXT record in
// one hosted zone — and makes no other outbound calls; its capability grant is
// net.dial to the Route 53 host only (the least-privilege pattern of the connector
// SDK, S5.5).
//
// Idempotency (AN-5): PresentTXT is an UPSERT, so re-presenting the same record is a
// no-op; CleanupTXT treats "record not found" as success, so a retried cleanup never
// errors and never orphans records. When the solver runs inside the issuance path,
// that path provides the outbox delivery (AN-6).
package route53

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/cloudhttp"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dns/egress"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/secrettext"
)

const (
	service     = "route53"
	sigV4Region = "us-east-1" // Route 53 is a global service; SigV4 always uses us-east-1.
	apiVersion  = "2013-04-01"
	xmlns       = "https://route53.amazonaws.com/doc/2013-04-01/"
	txtTTL      = 60
)

var errRecordNotFound = errors.New("route53: record not found")

// Provider satisfies the DNS-01 plugin template.
var _ acme.DNSProvider = (*Provider)(nil)

// Credentials are the AWS access credentials used to sign Route 53 requests.
// SessionToken is set for temporary (STS/role) credentials. They are opaque to this
// package, never logged, and sealed at rest by the caller (AN-8).
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey []byte
	SessionToken    []byte
}

// HTTPDoer is the minimal HTTP client seam: production uses http.DefaultClient,
// tests inject the r53test double's client.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Provider is a Route 53 DNS-01 provider bound to a single hosted zone.
type Provider struct {
	zoneID   string
	endpoint string // base URL, no trailing slash
	host     string // host[:port] of endpoint, for the net.dial grant and signing
	creds    Credentials
	doer     HTTPDoer
	now      func() time.Time
}

// Option configures a Provider.
type Option func(*Provider)

// WithEndpoint overrides the Route 53 endpoint (for tests, VPC endpoints, or the
// GovCloud/China partitions).
func WithEndpoint(endpoint string) Option {
	return func(p *Provider) { p.setEndpoint(endpoint) }
}

// WithHTTPClient injects the HTTP doer (tests pass the r53test double's client).
func WithHTTPClient(d HTTPDoer) Option {
	return func(p *Provider) { p.doer = d }
}

// New returns a Route 53 provider that manages TXT records in hostedZoneID, signing
// with creds. The endpoint defaults to the global Route 53 service host.
func New(hostedZoneID string, creds Credentials, opts ...Option) *Provider {
	creds.SecretAccessKey = secrettext.Clone(creds.SecretAccessKey)
	creds.SessionToken = secrettext.Clone(creds.SessionToken)
	p := &Provider{
		zoneID: normalizeZoneID(hostedZoneID),
		creds:  creds,
		doer:   netsec.SafeClient(30 * time.Second),
		now:    time.Now,
	}
	p.setEndpoint("https://route53.amazonaws.com")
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

// normalizeZoneID strips a leading "/hostedzone/" so callers may pass either the
// bare ID ("Z123") or the path form Route 53 returns ("/hostedzone/Z123").
func normalizeZoneID(id string) string {
	id = strings.TrimPrefix(id, "/hostedzone/")
	id = strings.TrimPrefix(id, "hostedzone/")
	return id
}

// Name identifies the provider.
func (p *Provider) Name() string { return "aws-route53" }

// Capabilities declares the least privilege the provider needs: reach the Route 53
// endpoint over the network. No filesystem, no exec, no other host (S5.5 lineage).
func (p *Provider) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, p.host)
}

// PresentTXT adds value to the TXT record set of name and keeps the values that
// are there already: an UPSERT replaces the whole set. Presenting a value twice
// changes nothing (AN-5).
func (p *Provider) PresentTXT(ctx context.Context, name, value string) error {
	return again(func() error { return p.present(ctx, name, value) })
}

// again repeats a change that Route 53 refused because the set was no longer the one
// that was read; the next attempt reads it anew.
func again(change func() error) error {
	err := change()
	for range 2 {
		if !errors.Is(err, errSetChanged) {
			break
		}
		err = change()
	}
	return err
}

func (p *Provider) present(ctx context.Context, name, value string) error {
	set, found, err := p.read(ctx, name)
	if err != nil && !mayNotRead(err) {
		return err
	}
	if err != nil {
		// Nothing was read, so there is nothing to name as a condition.
		return p.change(ctx, name, txtChange{"UPSERT", txtTTL, []string{quote(value)}})
	}
	if found && slices.Contains(set.values(), quote(value)) {
		return nil
	}
	if !found {
		return p.replace(ctx, name, nil, txtChange{"CREATE", txtTTL, []string{quote(value)}})
	}
	return p.replace(ctx, name, &txtChange{"DELETE", set.TTL, set.values()},
		txtChange{"CREATE", set.TTL, append(set.values(), quote(value))})
}

// CleanupTXT removes value from the TXT record set of name and leaves every other
// value. A value that is already gone is a no-op, so a retried cleanup never
// errors (AN-5).
func (p *Provider) CleanupTXT(ctx context.Context, name, value string) error {
	return again(func() error { return p.cleanup(ctx, name, value) })
}

func (p *Provider) cleanup(ctx context.Context, name, value string) error {
	set, found, err := p.read(ctx, name)
	if mayNotRead(err) {
		return p.deleteSet(ctx, name, txtTTL, []string{quote(value)})
	}
	if err != nil || !found || !slices.Contains(set.values(), quote(value)) {
		return err
	}
	rest := slices.DeleteFunc(set.values(), func(v string) bool { return v == quote(value) })
	if len(rest) != 0 {
		return p.replace(ctx, name, &txtChange{"DELETE", set.TTL, set.values()}, txtChange{"CREATE", set.TTL, rest})
	}
	return p.deleteSet(ctx, name, set.TTL, set.values())
}

// deleteSet removes a whole set. Route 53 does that only when the request names
// exactly what the set holds.
func (p *Provider) deleteSet(ctx context.Context, name string, ttl int, values []string) error {
	err := p.change(ctx, name, txtChange{"DELETE", ttl, values})
	if isNotFound(err) {
		return nil
	}
	return asSetChanged(err)
}

// errSetChanged means that Route 53 refused a change that named the content the set
// had when it was read.
var errSetChanged = errors.New("route53: the record set changed since it was read")

func asSetChanged(err error) error {
	var refused *apiError
	if errors.As(err, &refused) && refused.status == http.StatusBadRequest {
		return fmt.Errorf("%w: %w", errSetChanged, err)
	}
	return err
}

// replace writes a set on the condition that it is still what was read: one batch
// deletes exactly the old set and creates the new one, and Route 53 refuses the whole
// batch if the old set differs or, without one, if a set is there already. A policy
// that admits UPSERT and DELETE only gets the unconditional write.
func (p *Provider) replace(ctx context.Context, name string, old *txtChange, next txtChange) error {
	changes := []txtChange{next}
	if old != nil {
		changes = []txtChange{*old, next}
	}
	err := p.change(ctx, name, changes...)
	if mayNotRead(err) {
		next.action = "UPSERT"
		return p.change(ctx, name, next)
	}
	if isNotFound(err) {
		return fmt.Errorf("%w: %w", errSetChanged, err)
	}
	return asSetChanged(err)
}

// mayNotRead reports that the credential may write the zone and not read it. Such a
// credential sets and removes its own value alone, as it always did.
func mayNotRead(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == http.StatusForbidden
}

func (s resourceRecordSet) values() []string {
	values := make([]string, 0, len(s.ResourceRecords))
	for _, record := range s.ResourceRecords {
		values = append(values, record.Value)
	}
	return values
}

// read returns the TXT record set of name. The listing starts at the name and may
// begin with a later one, so the answer is matched by name and type.
func (p *Provider) read(ctx context.Context, name string) (resourceRecordSet, bool, error) {
	query := url.Values{"name": {name}, "type": {"TXT"}, "maxitems": {"1"}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint+"/"+apiVersion+"/hostedzone/"+p.zoneID+"/rrset?"+query, nil)
	if err != nil {
		return resourceRecordSet{}, false, err
	}
	raw, err := cloudhttp.Bytes(p.doer, req, cloudhttp.WithSigner(p.sigV4Signer()), cloudhttp.WithStatusMapper(mapRoute53Status))
	if err != nil {
		return resourceRecordSet{}, false, fmt.Errorf("route53: read %s: %w", name, err)
	}
	var listed struct {
		Sets []resourceRecordSet `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	if err := xml.Unmarshal(raw, &listed); err != nil {
		return resourceRecordSet{}, false, fmt.Errorf("route53: read %s: the answer is not a record set list: %w", name, err)
	}
	for _, set := range listed.Sets {
		if set.Type == "TXT" && strings.EqualFold(strings.TrimSuffix(set.Name, "."), strings.TrimSuffix(name, ".")) {
			return set, true, nil
		}
	}
	return resourceRecordSet{}, false, nil
}

// txtChange is one change of the TXT record set of a name.
type txtChange struct {
	action string
	ttl    int
	values []string
}

// change sends changes as one batch, which Route 53 applies completely or not at all.
func (p *Provider) change(ctx context.Context, name string, changes ...txtChange) error {
	batch := make([]change, 0, len(changes))
	for _, next := range changes {
		records := make([]resourceRecord, 0, len(next.values))
		for _, value := range next.values {
			records = append(records, resourceRecord{Value: value})
		}
		batch = append(batch, change{Action: next.action, ResourceRecordSet: resourceRecordSet{
			Name: name, Type: "TXT", TTL: next.ttl, ResourceRecords: records,
		}})
	}
	body, err := xml.Marshal(changeRequest{Xmlns: xmlns, ChangeBatch: changeBatch{Changes: batch}})
	if err != nil {
		return fmt.Errorf("route53: encode change: %w", err)
	}
	body = append([]byte(xml.Header), body...)

	path := "/" + apiVersion + "/hostedzone/" + p.zoneID + "/rrset"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/xml")
	// Record the XML body so the SigV4 signer hashes exactly the bytes sent, then run
	// the shared cloudhttp round-trip (bounded read, non-2xx normalization, drain;
	// CODE-006). SigV4 stays here — supplied as a cloudhttp request-signer so its keyed
	// MAC remains in this package behind the crypto boundary (AN-3). The non-2xx
	// Route 53's idempotent-delete response is classified while cloudhttp still owns
	// the bounded mutable response bytes. Only a closed sentinel or status survives;
	// cloudhttp wipes the body before returning (AN-8). Route 53 returns an XML body
	// the provider otherwise does not read, so out is nil.
	req = cloudhttp.SetBody(req, body)
	if err := cloudhttp.JSON(p.doer, req, nil,
		cloudhttp.WithSigner(p.sigV4Signer()),
		cloudhttp.WithStatusMapper(mapRoute53Status)); err != nil {
		return fmt.Errorf("route53: %s %s: %w", changes[len(changes)-1].action, name, err)
	}
	return nil
}

// sigV4Signer returns the cloudhttp request-signer that stamps SigV4 onto a request
// just before it is sent. The keyed MAC it computes routes through internal/crypto
// (AN-3); the signing key never leaves this package.
func (p *Provider) sigV4Signer() cloudhttp.Signer {
	return func(req *http.Request, body []byte) error {
		p.signV4(req, body, p.now().UTC())
		return nil
	}
}

// signV4 adds AWS Signature Version 4 headers to req over body. Digests and the
// keyed MAC route through the crypto boundary (AN-3); identical algorithm to the ACM
// connector, with service="route53" and the global us-east-1 signing region.
func (p *Provider) signV4(req *http.Request, body []byte, t time.Time) {
	amzDate := t.Format("20060102T150405Z")
	dateStamp := t.Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	if len(p.creds.SessionToken) > 0 {
		req.Header.Set("X-Amz-Security-Token", secrettext.String(p.creds.SessionToken))
	}

	signed := []string{"host", "x-amz-date"}
	// A signed header must be on the request: a read has no body and no type.
	if req.Header.Get("Content-Type") != "" {
		signed = append(signed, "content-type")
	}
	if len(p.creds.SessionToken) > 0 {
		signed = append(signed, "x-amz-security-token")
	}
	sort.Strings(signed)

	var canonHeaders strings.Builder
	for _, h := range signed {
		v := strings.TrimSpace(req.Header.Get(h))
		if h == "host" {
			v = p.host
		}
		canonHeaders.WriteString(h + ":" + v + "\n")
	}
	signedHeaders := strings.Join(signed, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.Query().Encode(),
		canonHeaders.String(),
		signedHeaders,
		crypto.SHA256Hex(body),
	}, "\n")

	credScope := dateStamp + "/" + sigV4Region + "/" + service + "/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credScope,
		crypto.SHA256Hex([]byte(canonicalRequest)),
	}, "\n")

	kSigning := sigV4SigningKey(p.creds.SecretAccessKey, dateStamp, sigV4Region, service, nil)
	defer secret.Wipe(kSigning)
	signature := hex.EncodeToString(crypto.HMACSHA256(kSigning, []byte(stringToSign)))

	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 "+
		"Credential="+p.creds.AccessKeyID+"/"+credScope+", "+
		"SignedHeaders="+signedHeaders+", "+
		"Signature="+signature)
}

func sigV4SigningKey(secretAccessKey []byte, dateStamp, region, service string, observe func(string, []byte)) []byte {
	seed := make([]byte, 0, len("AWS4")+len(secretAccessKey))
	seed = append(seed, "AWS4"...)
	seed = append(seed, secretAccessKey...)
	if observe != nil {
		observe("seed", seed)
	}
	kDate := crypto.HMACSHA256(seed, []byte(dateStamp))
	secret.Wipe(seed)
	if observe != nil {
		observe("date", kDate)
	}
	kRegion := crypto.HMACSHA256(kDate, []byte(region))
	secret.Wipe(kDate)
	if observe != nil {
		observe("region", kRegion)
	}
	kService := crypto.HMACSHA256(kRegion, []byte(service))
	secret.Wipe(kRegion)
	if observe != nil {
		observe("service", kService)
	}
	kSigning := crypto.HMACSHA256(kService, []byte("aws4_request"))
	secret.Wipe(kService)
	return kSigning
}

// quote wraps a TXT value in the double quotes Route 53 stores it under.
func quote(v string) string { return "\"" + v + "\"" }

// changeRequest is the Route 53 ChangeResourceRecordSets request body.
type changeRequest struct {
	XMLName     xml.Name    `xml:"ChangeResourceRecordSetsRequest"`
	Xmlns       string      `xml:"xmlns,attr"`
	ChangeBatch changeBatch `xml:"ChangeBatch"`
}

type changeBatch struct {
	Changes []change `xml:"Changes>Change"`
}

type change struct {
	Action            string            `xml:"Action"`
	ResourceRecordSet resourceRecordSet `xml:"ResourceRecordSet"`
}

type resourceRecordSet struct {
	Name            string           `xml:"Name"`
	Type            string           `xml:"Type"`
	TTL             int              `xml:"TTL"`
	ResourceRecords []resourceRecord `xml:"ResourceRecords>ResourceRecord"`
}

type resourceRecord struct {
	Value string `xml:"Value"`
}

// apiError is a non-2xx Route 53 response. It deliberately retains only the status;
// an upstream body is attacker-controlled and may echo submitted material (AN-8).
type apiError struct {
	status int
}

func (e *apiError) Error() string { return fmt.Sprintf("route53: status %d", e.status) }

func mapRoute53Status(status int, body []byte) error {
	if status/100 == 4 && (containsASCIIFold(body, []byte("not found")) ||
		containsASCIIFold(body, []byte("notfound"))) {
		return errRecordNotFound
	}
	return &apiError{status: status}
}

// containsASCIIFold classifies a bounded response without converting secret-bearing
// bytes into an immutable string or allocating a lowercase copy.
func containsASCIIFold(body, needle []byte) bool {
	for i := 0; i+len(needle) <= len(body); i++ {
		if bytes.EqualFold(body[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

// isNotFound reports whether err is Route 53's InvalidChangeBatch "not found",
// returned when DELETEing a record that is already gone — a no-op for cleanup.
func isNotFound(err error) bool {
	return errors.Is(err, errRecordNotFound)
}
