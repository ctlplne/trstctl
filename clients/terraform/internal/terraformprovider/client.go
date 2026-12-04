// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	endpoint string
	token    string
	tenant   string
	http     *http.Client
}

type ClientConfig struct {
	Endpoint string
	Token    string
	Tenant   string
	CAFile   string
	// HTTPClient is an injected transport override. It cannot be combined with
	// CAFile because the provider cannot enforce trust on an arbitrary transport.
	HTTPClient *http.Client
	// AllowInsecureHTTP permits a cleartext http:// endpoint on a non-loopback
	// host (C0393). TRSTCTL_ALLOW_INSECURE_HTTP=1 is the same opt-in.
	AllowInsecureHTTP bool
}

type Error struct {
	StatusCode int
	Detail     string
}

func (e *Error) Error() string {
	return fmt.Sprintf("trstctl API returned %d: %s", e.StatusCode, e.Detail)
}

type Profile struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Version   int64           `json:"version"`
	Active    bool            `json:"active"`
	CreatedBy string          `json:"created_by"`
	Spec      json.RawMessage `json:"spec"`
}

type SecretMeta struct {
	Name      string    `json:"name"`
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type SecretValue struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Version int64  `json:"version"`
}

type PKISecret struct {
	Serial      string `json:"serial"`
	CommonName  string `json:"common_name"`
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
}

func NewClient(cfg ClientConfig) (*Client, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if endpoint == "" {
		return nil, fmt.Errorf("endpoint is required")
	}
	parsedEndpoint, err := url.ParseRequestURI(endpoint)
	if err != nil {
		return nil, fmt.Errorf("endpoint must be an absolute URL: %w", err)
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.CAFile != "" {
		if cfg.HTTPClient != nil {
			return nil, fmt.Errorf("CA file cannot be combined with an injected HTTPClient")
		}
		if !strings.EqualFold(parsedEndpoint.Scheme, "https") || parsedEndpoint.Host == "" {
			return nil, fmt.Errorf("CA file requires an HTTPS endpoint")
		}
		caPEM, err := os.ReadFile(cfg.CAFile) // #nosec G304 -- operator-selected public trust bundle (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}
		transport, err := httpTransport(caPEM)
		if err != nil {
			return nil, fmt.Errorf("CA file: %w", err)
		}
		// Keep the default client's operator-configured proxy routing when
		// replacing its TLS trust roots.
		transport.Proxy = http.ProxyFromEnvironment
		httpClient.Transport = transport
		httpClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("CA file requires HTTPS redirects")
			}
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		}
	}
	if err := requireSecureBaseURL(endpoint, cfg.AllowInsecureHTTP); err != nil {
		return nil, err
	}
	return &Client{
		endpoint: endpoint,
		token:    strings.TrimSpace(cfg.Token),
		tenant:   strings.TrimSpace(cfg.Tenant),
		http:     httpClient,
	}, nil
}

func (c *Client) CreateProfile(ctx context.Context, name string, spec json.RawMessage, idempotencyKey string) (Profile, error) {
	var out Profile
	err := c.do(ctx, routeCreateProfileMethod, routeCreateProfilePath, map[string]any{
		"name": name,
		"spec": spec,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) GetProfileVersion(ctx context.Context, name string, version int64) (Profile, error) {
	var out Profile
	err := c.do(ctx, routeGetProfileVersionMethod, profileVersionPath(name, version), nil, "", &out)
	return out, err
}

func (c *Client) IssuePKISecret(ctx context.Context, commonName string, ttlSeconds int64, idempotencyKey string) (PKISecret, error) {
	var out PKISecret
	err := c.do(ctx, routeIssuePKISecretMethod, routeIssuePKISecretPath, map[string]any{
		"common_name": commonName,
		"ttl_seconds": ttlSeconds,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) CreateSecret(ctx context.Context, name, value, idempotencyKey string) (SecretMeta, error) {
	var out SecretMeta
	err := c.do(ctx, routeCreateSecretMethod, routeCreateSecretPath, map[string]any{
		"name":  name,
		"value": value,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) GetSecret(ctx context.Context, name string) (SecretValue, error) {
	var out SecretValue
	err := c.do(ctx, routeGetSecretMethod, secretPath(routeGetSecretPath, name), nil, "", &out)
	return out, err
}

func (c *Client) RotateSecret(ctx context.Context, name, value, idempotencyKey string) (SecretMeta, error) {
	var out SecretMeta
	err := c.do(ctx, routeRotateSecretMethod, secretPath(routeRotateSecretPath, name), map[string]any{
		"value": value,
	}, idempotencyKey, &out)
	return out, err
}

func (c *Client) DeleteSecret(ctx context.Context, name, idempotencyKey string) error {
	return c.do(ctx, routeDeleteSecretMethod, secretPath(routeDeleteSecretPath, name), nil, idempotencyKey, nil)
}

func (c *Client) do(ctx context.Context, method, path string, body any, idempotencyKey string, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.tenant != "" {
		req.Header.Set("X-Tenant-ID", c.tenant)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &Error{StatusCode: resp.StatusCode, Detail: problemDetail(raw)}
	}
	if out == nil || resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode trstctl response: %w", err)
	}
	return nil
}

func profileVersionPath(name string, version int64) string {
	p := strings.Replace(routeGetProfileVersionPath, "{name}", url.PathEscape(name), 1)
	return strings.Replace(p, "{version}", strconv.FormatInt(version, 10), 1)
}

func secretPath(template, name string) string {
	return strings.Replace(template, "{name}", escapePathSegments(name), 1)
}

func escapePathSegments(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

func problemDetail(raw []byte) string {
	var p struct {
		Detail string `json:"detail"`
		Title  string `json:"title"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(raw, &p); err == nil {
		switch {
		case p.Detail != "":
			return p.Detail
		case p.Title != "":
			return p.Title
		case p.Error != "":
			return p.Error
		}
	}
	return strings.TrimSpace(string(raw))
}

func stableIdempotencyKey(parts ...string) string {
	return "tf-" + sha256Hex([]byte(strings.Join(parts, "\x00")))[:32]
}

// requireSecureBaseURL refuses a cleartext http:// base URL on a host that is
// not loopback, because the bearer token would cross the network unprotected
// (C0393). allow is the explicit, named opt-in; the same rule the CLI applies.
func requireSecureBaseURL(raw string, allow bool) error {
	if allow || os.Getenv("TRSTCTL_ALLOW_INSECURE_HTTP") == "1" {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing http://%s: the API token would be sent in clear text; use https, or opt in with allow-insecure-http (env TRSTCTL_ALLOW_INSECURE_HTTP=1)", u.Host)
}
