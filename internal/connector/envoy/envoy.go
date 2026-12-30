// SPDX-License-Identifier: BUSL-1.1

// Package envoy is the Envoy SDS push deployment connector. It sends a renewed
// certificate/key pair to an explicit SDS-management endpoint; it does not
// implement or call the SPIFFE Workload API pull path.
//
// Delivery is outbox-driven through connector.Registry (AN-6). PEM material is
// carried as []byte (AN-8), idempotency uses Deployment.Fingerprint from the
// crypto boundary (AN-3), and every network call is capability-gated.
package envoy

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/pluginhost"
	"trstctl.com/trstctl/internal/secretjson"
	"trstctl.com/trstctl/internal/secrettext"
)

const (
	metricName = "trstctl_envoy_deployments_total"
	secretType = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret"
)

// Connector pushes TLS secrets into an Envoy SDS-management endpoint.
type Connector struct {
	baseURL    string
	host       string
	secretName string
	token      []byte
	metrics    *observ.CounterVec
}

var _ connector.Connector = (*Connector)(nil)
var _ connector.TLSPostureConnector = (*Connector)(nil)

// Option configures a Connector.
type Option func(*Connector)

// WithMetrics records per-target deployment counters in registry.
func WithMetrics(reg *observ.Registry) Option {
	return func(c *Connector) {
		if reg != nil {
			c.metrics = reg.CounterVec(metricName, "Envoy SDS connector deployments by target and result.", []string{"target", "result"})
		}
	}
}

// WithBearerToken sends token as "Authorization: Bearer" on every SDS and
// TLS-posture call. The connector keeps its own copy as wipeable bytes (AN-8);
// Close zeroizes it.
func WithBearerToken(token []byte) Option {
	return func(c *Connector) {
		secret.Wipe(c.token)
		c.token = append([]byte(nil), token...)
	}
}

// Close zeroizes the bearer token.
func (c *Connector) Close() {
	secret.Wipe(c.token)
	c.token = nil
}

// New returns an Envoy SDS push connector for baseURL and secretName.
func New(baseURL, secretName string, opts ...Option) *Connector {
	c := &Connector{baseURL: strings.TrimRight(baseURL, "/"), secretName: secretName}
	if u, err := url.Parse(baseURL); err == nil {
		c.host = u.Host
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Name identifies the connector.
func (c *Connector) Name() string { return "envoy" }

// Capabilities declares least privilege: the connector only reaches its SDS
// management endpoint. It does not read/write local files or execute commands.
func (c *Connector) Capabilities() pluginhost.Grant {
	return pluginhost.NewGrant(pluginhost.CapNetDial).
		WithPathPrefix(pluginhost.CapNetDial, c.host)
}

// Preview reads the existing SDS resource using the configured transport.
// A missing secret cannot prove that a future write would be accepted.
func (c *Connector) Preview(ctx context.Context, sb connector.Sandbox, _ string) (connector.Preview, error) {
	if err := c.validate(); err != nil {
		return connector.Preview{}, err
	}
	_, found, err := c.current(ctx, sb)
	if err != nil {
		return connector.Preview{}, err
	}
	if !found {
		return connector.Preview{}, errors.New("envoy: the configured SDS resource was not found")
	}
	return connector.Preview{Endpoint: c.secretURL(), Detail: "Read the named certificate from the management service. Write permission and listener activation are unverified.", WouldMutate: []string{"update the SDS resource " + c.secretName + " if its certificate differs"}}, nil
}

// Deploy sends the desired certificate and key to the management service.
// GET never retrieves the prior key. After a lost reply a retry reads the
// certificate again and skips the PUT if the service already applied it.
func (c *Connector) Deploy(ctx context.Context, sb connector.Sandbox, dep connector.Deployment) error {
	if err := c.validate(); err != nil {
		c.observe(dep.Target, "invalid_config")
		return err
	}
	current, hadCurrent, err := c.current(ctx, sb)
	if err != nil {
		c.observe(dep.Target, "error")
		return fmt.Errorf("envoy: read current SDS secret: %w", err)
	}
	desired := resourceFromDeployment(c.secretName, dep)
	if hadCurrent && sameCertificate(current, desired) {
		c.observe(dep.Target, "noop")
		return nil
	}
	if err := c.put(ctx, sb, desired); err != nil {
		// The connector never reads the serving private key back, so it holds no
		// predecessor key to push on a failed update. The deploy is replay-safe:
		// a retry converges the endpoint on this certificate.
		c.observe(dep.Target, "error")
		return fmt.Errorf("envoy: SDS update failed (the previous secret is not restored because its key is never read back; retry converges the endpoint): %w", err)
	}
	c.observe(dep.Target, "deployed")
	return nil
}

// ReadTLSPosture observes the native listener policy from the Envoy management
// plane. A missing resource is an error: migration cannot produce a truthful
// rollback receipt without knowing the exact prior state.
func (c *Connector) ReadTLSPosture(ctx context.Context, sb connector.Sandbox, target string) (connector.TLSPosture, error) {
	if err := c.validate(); err != nil {
		return connector.TLSPosture{}, err
	}
	if strings.TrimSpace(target) == "" {
		return connector.TLSPosture{}, fmt.Errorf("envoy: TLS posture target is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.postureURL(target), nil)
	if err != nil {
		return connector.TLSPosture{}, err
	}
	c.authorize(req)
	resp, err := sb.Request(req)
	if err != nil {
		return connector.TLSPosture{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return connector.TLSPosture{}, responseError(resp)
	}
	data, err := secret.ReadBounded(resp.Body, 64<<10)
	if err != nil {
		return connector.TLSPosture{}, fmt.Errorf("envoy: read TLS posture (details redacted)")
	}
	defer secret.Wipe(data)
	var posture connector.TLSPosture
	if err := json.Unmarshal(data, &posture); err != nil {
		return connector.TLSPosture{}, fmt.Errorf("envoy: decode TLS posture failed (details redacted)")
	}
	if err := connector.ValidateObservedTLSPosture(posture); err != nil {
		return connector.TLSPosture{}, fmt.Errorf("envoy: invalid TLS posture response: %w", err)
	}
	return posture, nil
}

// ApplyTLSPosture writes one native listener policy. Desired-state safety is
// checked by Registry; this method accepts structurally valid legacy state too
// so Registry can restore an exact weak/old posture during rollback.
func (c *Connector) ApplyTLSPosture(ctx context.Context, sb connector.Sandbox, target string, posture connector.TLSPosture) error {
	if err := c.validate(); err != nil {
		return err
	}
	if strings.TrimSpace(target) == "" {
		return fmt.Errorf("envoy: TLS posture target is required")
	}
	if err := connector.ValidateObservedTLSPosture(posture); err != nil {
		return fmt.Errorf("envoy: invalid TLS posture request: %w", err)
	}
	body, err := json.Marshal(posture)
	if err != nil {
		return fmt.Errorf("envoy: encode TLS posture: %w", err)
	}
	defer secret.Wipe(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.postureURL(target), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.authorize(req)
	resp, err := sb.Request(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return responseError(resp)
	}
	_ = secret.DrainBounded(resp.Body, 64<<10)
	return nil
}

func (c *Connector) validate() error {
	if c.baseURL == "" {
		return fmt.Errorf("envoy: SDS endpoint URL is required")
	}
	if c.host == "" {
		return fmt.Errorf("envoy: SDS endpoint URL must include a host")
	}
	if err := ValidateEndpointScheme(c.baseURL); err != nil {
		return err
	}
	if c.secretName == "" {
		return fmt.Errorf("envoy: SDS secret name is required")
	}
	if strings.ContainsAny(c.secretName, "/\\\x00\r\n") {
		return fmt.Errorf("envoy: SDS secret name %q must not contain path separators or control bytes", c.secretName)
	}
	return nil
}

// current fetches the endpoint's certificate for the secret. It decodes only the
// fingerprint and certificate chain: the response type has no private-key
// field, so key bytes an endpoint volunteers are never decoded, kept or logged,
// and an endpoint that declines to return key material is not an error.
func (c *Connector) current(ctx context.Context, sb connector.Sandbox) (sdsVerifyResource, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.secretURL(), nil)
	if err != nil {
		return sdsVerifyResource{}, false, err
	}
	c.authorize(req)
	resp, err := sb.Request(req)
	if err != nil {
		return sdsVerifyResource{}, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		_ = secret.DrainBounded(resp.Body, 4<<10)
		return sdsVerifyResource{}, false, nil
	}
	if resp.StatusCode/100 != 2 {
		return sdsVerifyResource{}, false, responseError(resp)
	}
	data, err := secret.ReadBounded(resp.Body, 1<<20)
	if err != nil {
		return sdsVerifyResource{}, false, fmt.Errorf("read SDS secret (details redacted)")
	}
	defer secret.Wipe(data)
	var res sdsVerifyResource
	if err := json.Unmarshal(data, &res); err != nil {
		return sdsVerifyResource{}, false, fmt.Errorf("decode SDS secret failed (details redacted)")
	}
	// A reachable health handler or a different resource does not establish
	// read access to this destination. Only a 404 represents a missing Secret.
	if len(res.Resources) != 1 {
		return sdsVerifyResource{}, false, fmt.Errorf("expected one SDS resource")
	}
	current := &res.Resources[0]
	if current.Type != secretType || current.Name != c.secretName {
		return sdsVerifyResource{}, false, fmt.Errorf("SDS resource type or name differs from the target")
	}
	if len(current.Fingerprint) != 64 {
		return sdsVerifyResource{}, false, fmt.Errorf("expected a SHA-256 certificate fingerprint")
	}
	if _, err := hex.DecodeString(current.Fingerprint); err != nil {
		return sdsVerifyResource{}, false, fmt.Errorf("expected a hexadecimal certificate fingerprint")
	}
	current.Fingerprint = strings.ToLower(current.Fingerprint)
	return res, true, nil
}

// authorize sends the bearer credential, when one is configured.
func (c *Connector) authorize(req *http.Request) {
	if len(c.token) > 0 {
		req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", c.token))
	}
}

// ValidateEndpointScheme requires https for any non-loopback SDS-management
// endpoint. Plain http is allowed only for loopback (127.0.0.0/8, ::1,
// localhost), the co-resident emulator case.
func ValidateEndpointScheme(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("envoy: SDS endpoint must be an absolute URL without userinfo")
	}
	if strings.EqualFold(u.Scheme, "https") || (strings.EqualFold(u.Scheme, "http") && IsLoopbackHost(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("envoy: SDS endpoint must use https (plain http is allowed only for a loopback endpoint)")
}

// IsLoopbackHost reports whether host is localhost or a loopback address.
func IsLoopbackHost(host string) bool {
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Connector) put(ctx context.Context, sb connector.Sandbox, res sdsResource) error {
	body, err := json.Marshal(res)
	if err != nil {
		return fmt.Errorf("encode SDS secret: %w", err)
	}
	defer secret.Wipe(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.secretURL(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.authorize(req)
	resp, err := sb.Request(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		return responseError(resp)
	}
	_ = secret.DrainBounded(resp.Body, 1<<20)
	return nil
}

func (c *Connector) secretURL() string {
	return c.baseURL + "/v1/sds/secrets/" + url.PathEscape(c.secretName)
}

func (c *Connector) postureURL(target string) string {
	return c.baseURL + "/v1/tls-posture/" + url.PathEscape(target)
}

func responseError(resp *http.Response) error {
	_ = secret.DrainBounded(resp.Body, 4<<10)
	return fmt.Errorf("status %d (response body redacted)", resp.StatusCode)
}

// sameCertificate compares certificates only: type, name, fingerprint and, when
// the endpoint returns one, the certificate chain. Private keys are never
// compared.
func sameCertificate(a sdsVerifyResource, b sdsResource) bool {
	if len(a.Resources) != 1 || len(b.Resources) != 1 {
		return false
	}
	as := a.Resources[0]
	bs := b.Resources[0]
	if as.Type != bs.Type || as.Name != bs.Name || as.Fingerprint == "" || as.Fingerprint != bs.Fingerprint {
		return false
	}
	chain := as.TLSCertificate.CertificateChain.InlineBytes
	return len(chain) == 0 || bytes.Equal(chain, bs.TLSCertificate.CertificateChain.InlineBytes)
}

func (c *Connector) observe(target, result string) {
	if c.metrics != nil {
		c.metrics.WithLabelValues(target, result).Inc()
	}
}

func resourceFromDeployment(name string, dep connector.Deployment) sdsResource {
	return sdsResource{Resources: []sdsSecret{{
		Type:        secretType,
		Name:        name,
		Fingerprint: dep.Fingerprint,
		TLSCertificate: tlsCertificate{
			CertificateChain: dataSource{InlineBytes: secretjson.Base64Bytes(dep.CertPEM)},
			PrivateKey:       dataSource{InlineBytes: secretjson.Base64Bytes(dep.KeyPEM)},
		},
	}}}
}

type sdsResource struct {
	Resources []sdsSecret `json:"resources"`
}

type sdsSecret struct {
	Type           string         `json:"@type"`
	Name           string         `json:"name"`
	Fingerprint    string         `json:"fingerprint"`
	TLSCertificate tlsCertificate `json:"tls_certificate"`
}

type tlsCertificate struct {
	CertificateChain dataSource `json:"certificate_chain"`
	PrivateKey       dataSource `json:"private_key"`
}

type dataSource struct {
	InlineBytes secretjson.Base64Bytes `json:"inline_bytes"`
}

// sdsVerifyResource is what the connector decodes from a GET: no private key.
type sdsVerifyResource struct {
	Resources []sdsVerifySecret `json:"resources"`
}

type sdsVerifySecret struct {
	Type           string  `json:"@type"`
	Name           string  `json:"name"`
	Fingerprint    string  `json:"fingerprint"`
	TLSCertificate verifyC `json:"tls_certificate"`
}

type verifyC struct {
	CertificateChain dataSource `json:"certificate_chain"`
}
