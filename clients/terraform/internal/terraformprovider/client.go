// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	endpoint string
	token    string
	tenant   string
	http     *http.Client
	// approvalWait is how long a change that needs a second approver waits for
	// the decision before it fails. Zero fails at once.
	approvalWait time.Duration
	// approvalPoll is the pause between checks while waiting.
	approvalPoll time.Duration
	// retryBase is the first pause before a repeated call.
	retryBase time.Duration
}

type ClientConfig struct {
	Endpoint string
	Token    string
	Tenant   string
	CAFile   string
	// HTTPClient is an injected transport override. It cannot be combined with
	// CAFile because the provider cannot enforce trust on an arbitrary transport.
	HTTPClient *http.Client
	// ApprovalWait makes a change that needs approval wait this long for the
	// decision and then continue with the same idempotency key.
	ApprovalWait time.Duration
	// AllowInsecureHTTP permits a cleartext http:// endpoint on a non-loopback
	// host (C0393). TRSTCTL_ALLOW_INSECURE_HTTP=1 is the same opt-in.
	AllowInsecureHTTP bool
}

type Error struct {
	StatusCode int
	Detail     string
	// RouteMissing is true when the server has no such route at all, which a
	// server older than the provider answers; it is no sign that an object is gone.
	RouteMissing bool
	// Code names the reason of a refusal, and OpenIdentities is, for an owner that cannot be
	// deleted, how many of its identities nobody closed.
	Code           string
	OpenIdentities *int
}

func (e *Error) Error() string {
	if id := e.approvalRequestID(); id != "" {
		return fmt.Sprintf("This change waits for a second person to approve request %s; once it is approved, run apply again (or set approval_wait on the provider to wait for the decision).", id)
	}
	return fmt.Sprintf("trstctl API returned %d: %s", e.StatusCode, e.Detail)
}

var approvalRequestIDPattern = regexp.MustCompile(`approval_required:\S* request_id=([0-9A-Za-z-]+)`)

// approvalRequestID is the request that holds this change, or empty when the
// refusal is not a wait for approval.
func (e *Error) approvalRequestID() string {
	if e.StatusCode != http.StatusForbidden {
		return ""
	}
	if m := approvalRequestIDPattern.FindStringSubmatch(e.Detail); m != nil {
		return m[1]
	}
	return ""
}

type Profile struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Version   int64           `json:"version"`
	Active    bool            `json:"active"`
	CreatedBy string          `json:"created_by"`
	Spec      json.RawMessage `json:"spec"`
}

// ProfilePending is the answer to a profile change that waits for approval.
type ProfilePending struct {
	ApprovalID string `json:"approval_id"`
	State      string `json:"state"`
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
	ID          string `json:"certificate_id"`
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

		approvalWait: cfg.ApprovalWait,
		approvalPoll: 2 * time.Second,
		retryBase:    500 * time.Millisecond,
	}, nil
}

// CreateProfile saves a new profile version. expectedActive, when positive,
// is the version the caller edits; the server refuses the change if another
// version became active meanwhile. A change that waits for approval returns
// a non-nil pending value and no profile.
func (c *Client) CreateProfile(ctx context.Context, name string, spec json.RawMessage, expectedActive int64, idempotencyKey string) (Profile, *ProfilePending, error) {
	body := map[string]any{"name": name, "spec": spec}
	if expectedActive > 0 {
		body["expected_active_version"] = expectedActive
	}
	var raw json.RawMessage
	status, err := c.doStatus(ctx, routeCreateProfileMethod, routeCreateProfilePath, body, idempotencyKey, &raw)
	if err != nil {
		return Profile{}, nil, err
	}
	if status == http.StatusAccepted {
		var pending ProfilePending
		if err := json.Unmarshal(raw, &pending); err != nil {
			return Profile{}, nil, fmt.Errorf("decode trstctl response: %w", err)
		}
		return Profile{}, &pending, nil
	}
	var out Profile
	if err := json.Unmarshal(raw, &out); err != nil {
		return Profile{}, nil, fmt.Errorf("decode trstctl response: %w", err)
	}
	return out, nil, nil
}

// GetActiveProfile returns the active version of the named profile, or a 404
// error when no version is active.
func (c *Client) GetActiveProfile(ctx context.Context, name string) (Profile, error) {
	var list struct {
		Items []Profile `json:"items"`
	}
	if err := c.do(ctx, routeListProfilesMethod, routeListProfilesPath, nil, "", &list); err != nil {
		return Profile{}, err
	}
	for _, p := range list.Items {
		if p.Name == name {
			return p, nil
		}
	}
	return Profile{}, &Error{StatusCode: http.StatusNotFound, Detail: "no active profile named " + name}
}

// WaitProfileApproval blocks until the held profile change is decided or the
// approval wait ends. It returns nil when the change was issued.
func (c *Client) WaitProfileApproval(ctx context.Context, approvalID string) error {
	deadline := time.Now().Add(c.approvalWait)
	path := strings.Replace(routeGetProfileEditApprovalPath, "{id}", url.PathEscape(approvalID), 1)
	for {
		var rec struct {
			State string `json:"state"`
		}
		if err := c.do(ctx, routeGetProfileEditApprovalMethod, path, nil, "", &rec); err != nil {
			return err
		}
		switch rec.State {
		case "issued":
			return nil
		case "awaiting_approval", "approved":
		default:
			return fmt.Errorf("the profile change was %s; nothing was applied", rec.State)
		}
		if err := c.pause(ctx, deadline); err != nil {
			return err
		}
	}
}

// pause sleeps one poll interval, or fails when the wait deadline has passed.
func (c *Client) pause(ctx context.Context, deadline time.Time) error {
	if !time.Now().Before(deadline) {
		return fmt.Errorf("still waiting for approval after %s; approve it, then run apply again", c.approvalWait)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(c.approvalPoll):
		return nil
	}
}

func (c *Client) GetProfileVersion(ctx context.Context, name string, version int64) (Profile, error) {
	var out Profile
	err := c.do(ctx, routeGetProfileVersionMethod, profileVersionPath(name, version), nil, "", &out)
	return out, err
}

// PKIRequest asks for one certificate. With CSRPEM the key stays with the
// caller; without it the control plane makes and returns the key.
type PKIRequest struct {
	CommonName, CSRPEM, Role string
	TTLSeconds               int64
}

func (c *Client) IssuePKISecret(ctx context.Context, req PKIRequest, idempotencyKey string) (PKISecret, error) {
	body := map[string]any{"ttl_seconds": req.TTLSeconds}
	if req.CSRPEM != "" {
		body["csr_pem"] = req.CSRPEM
	} else {
		body["common_name"] = req.CommonName
	}
	if req.Role != "" {
		body["role"] = req.Role
	}
	var out PKISecret
	err := c.do(ctx, routeIssuePKISecretMethod, routeIssuePKISecretPath, body, idempotencyKey, &out)
	return out, err
}

// CertificateState is what a refresh needs to know of an issued certificate.
type CertificateState struct {
	Status   string     `json:"status"`
	NotAfter *time.Time `json:"not_after"`
}

func (c *Client) GetCertificateState(ctx context.Context, id string) (CertificateState, error) {
	var out CertificateState
	err := c.do(ctx, routeGetCertificateMethod, strings.ReplaceAll(routeGetCertificatePath, "{id}", url.PathEscape(id)), nil, "", &out)
	return out, err
}

// AssignCertificateOwner makes one owner answer for one certificate.
func (c *Client) AssignCertificateOwner(ctx context.Context, certificateID, ownerID, idempotencyKey string) error {
	return c.do(ctx, routeAssignOwnershipMethod, routeAssignOwnershipPath, map[string]any{
		"owner_id": ownerID, "inventory_ids": []string{"certificate/" + certificateID},
		"reason": "issued by Terraform", "certificate_only": true,
	}, idempotencyKey, nil)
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

// do sends one command. When the server holds it for a second approver and the
// provider is set to wait, it waits for the decision and sends the same command
// again with the same idempotency key.
func (c *Client) do(ctx context.Context, method, path string, body any, idempotencyKey string, out any) error {
	_, err := c.doStatus(ctx, method, path, body, idempotencyKey, out)
	return err
}

func (c *Client) doStatus(ctx context.Context, method, path string, body any, idempotencyKey string, out any) (int, error) {
	deadline := time.Now().Add(c.approvalWait)
	waited := ""
	for {
		status, err := c.send(ctx, method, path, body, idempotencyKey, out)
		var apiErr *Error
		if !errors.As(err, &apiErr) || apiErr.approvalRequestID() == "" || c.approvalWait <= 0 {
			return status, err
		}
		id := apiErr.approvalRequestID()
		if id == waited {
			return status, fmt.Errorf("approval request %s was decided without approving this change; nothing was applied", id)
		}
		if waitErr := c.waitApprovalRequest(ctx, id, deadline); waitErr != nil {
			return status, fmt.Errorf("approval request %s was not decided: %w", id, waitErr)
		}
		waited = id
	}
}

// waitApprovalRequest returns once the request is no longer pending.
func (c *Client) waitApprovalRequest(ctx context.Context, id string, deadline time.Time) error {
	for {
		pending, err := c.approvalPending(ctx, id)
		if err != nil {
			return err
		}
		if !pending {
			return nil
		}
		if err := c.pause(ctx, deadline); err != nil {
			return err
		}
	}
}

func (c *Client) approvalPending(ctx context.Context, id string) (bool, error) {
	cursor := ""
	for {
		path := routeListApprovalRequestsPath + "?status=pending&limit=100"
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			NextCursor string `json:"next_cursor"`
		}
		if _, err := c.send(ctx, routeListApprovalRequestsMethod, path, nil, "", &page); err != nil {
			return false, err
		}
		for _, it := range page.Items {
			if it.ID == id {
				return true, nil
			}
		}
		if page.NextCursor == "" {
			return false, nil
		}
		cursor = page.NextCursor
	}
}

// send makes one call, repeating it with the same idempotency key when the
// server asks for a pause (429, 502, 503, 504). Terraform applies resources in
// parallel, so a busy control plane answers 429 to some of them.
func (c *Client) send(ctx context.Context, method, path string, body any, idempotencyKey string, out any) (int, error) {
	for attempt := 1; ; attempt++ {
		status, retryAfter, err := c.sendOnce(ctx, method, path, body, idempotencyKey, out)
		if !retryableStatus(status) || attempt >= maxSendAttempts {
			return status, err
		}
		delay := retryAfter
		if delay <= 0 {
			delay = c.retryBase << (attempt - 1)
		}
		select {
		case <-ctx.Done():
			return status, err
		case <-time.After(min(delay, 10*time.Second)):
		}
	}
}

const maxSendAttempts = 4

func retryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

func (c *Client) sendOnce(ctx context.Context, method, path string, body any, idempotencyKey string, out any) (int, time.Duration, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, 0, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, reader)
	if err != nil {
		return 0, 0, err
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
		return 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, 0, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &Error{StatusCode: resp.StatusCode, Detail: problemDetail(raw)}
		var reason struct {
			Code string `json:"code"`
			Open *int   `json:"open_identities"`
		}
		if json.Unmarshal(raw, &reason) == nil {
			apiErr.Code, apiErr.OpenIdentities = reason.Code, reason.Open
		}
		if routeMissing(resp.StatusCode, apiErr.Detail) {
			apiErr.RouteMissing = true
			apiErr.Detail = fmt.Sprintf("this trstctl server has no %s %s, so it is older than this provider. Upgrade the server, or leave out the resources that need it.", method, path)
		}
		return resp.StatusCode, retryAfterDelay(resp.Header.Get("Retry-After")), apiErr
	}
	if out == nil || resp.StatusCode == http.StatusNoContent || len(bytes.TrimSpace(raw)) == 0 {
		return resp.StatusCode, 0, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return resp.StatusCode, 0, fmt.Errorf("decode trstctl response: %w", err)
	}
	return resp.StatusCode, 0, nil
}

// unknownRouteDetail is what the control plane says for a path that it does not serve.
const unknownRouteDetail = "This API path is unavailable."

func routeMissing(status int, detail string) bool {
	return (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) && strings.HasPrefix(detail, unknownRouteDetail)
}

// retryAfterDelay reads a Retry-After header given in seconds.
func retryAfterDelay(v string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || secs < 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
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
