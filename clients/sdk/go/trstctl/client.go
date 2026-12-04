// SPDX-License-Identifier: MPL-2.0

// Package trstctl is the official Go client SDK for the trstctl control-plane
// REST API. It is generated/blessed against the SERVED OpenAPI 3.1 contract
// (clients/sdk/openapi.json, which is pinned byte-for-byte to the live spec by
// the Go test internal/api.TestSDKSpecPinnedToGolden), so the request/response
// shapes here cannot silently drift from the API.
//
// What the SDK gives an integrator out of the box (so every language team does
// not re-implement them):
//
//   - Auth: an Authorization: Bearer <token> header is injected on every call
//     (Client.Token); an optional X-Tenant-ID hint can be set for header/dev
//     auth (Client.Tenant).
//   - Idempotency (AN-5): every mutation (POST/PUT/DELETE) carries an
//     Idempotency-Key. If the caller does not supply one, a fresh key is
//     generated, so a transparently retried mutation cannot execute twice.
//   - problem+json errors (RFC 7807): any non-2xx response with an
//     application/problem+json body is parsed into a typed *Problem (also an
//     error), exposing Status/Title/Detail/Type/Instance and extension members.
//   - Retries with backoff: idempotent failures (429/502/503/504) are retried
//     with exponential backoff, honoring a Retry-After header when present.
//   - Cursor pagination: List* methods return an (items, next_cursor) page, and
//     a generic Iterator follows next_cursor so callers can range over every
//     item without juggling cursors by hand.
//   - Workload proof custody: broker, attested-SVID, and ephemeral requests take
//     caller-owned []byte proof/task inputs. SDK-owned JSON and per-attempt body
//     copies are wiped, and proof-bearing calls refuse redirects.
//   - Strict workload outcomes: each typed workload method accepts only its
//     pinned success status and a non-empty JSON result. Contract mismatches
//     return *ResponseContractError instead of guessing whether issuance ran.
//
// The zero dependencies (standard library only) keep the SDK's supply chain
// minimal — appropriate for a client that handles credential lifecycle.
package trstctl

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultUserAgent identifies the SDK in the User-Agent header so operators can
// see which client made a call in server logs.
const DefaultUserAgent = "trstctl-go-sdk/1"

// Client talks to a trstctl control plane. The zero value is not usable; build
// one with New. A Client is safe for concurrent use by multiple goroutines once
// constructed (it holds no per-call mutable state).
type Client struct {
	// BaseURL is the control-plane base URL, e.g. "https://localhost:8443".
	// A trailing slash is tolerated. Resource paths are appended to it.
	BaseURL string

	// Token is the trstctl API token, sent as "Authorization: Bearer <token>".
	// A trstctl token carries its own tenant and scopes, so Tenant is usually
	// unnecessary when Token is set.
	Token string

	// Tenant, when non-empty, is sent as the X-Tenant-ID header. It is only a
	// lookup hint for header/dev auth and machine-login flows; an authenticated
	// Bearer token is authoritative for the tenant.
	Tenant string

	// HTTPClient performs the requests. If nil, a client with a 30s timeout is
	// used. Provide your own to control TLS (e.g. a custom CA bundle), proxies,
	// or timeouts.
	HTTPClient *http.Client

	// UserAgent overrides DefaultUserAgent when set.
	UserAgent string

	// AllowInsecureHTTP permits a cleartext http:// BaseURL on a host that is
	// not loopback (C0393); the bearer token then crosses the network in clear
	// text. TRSTCTL_ALLOW_INSECURE_HTTP=1 is the same opt-in.
	AllowInsecureHTTP bool

	// Retry controls automatic retries of idempotent failures. The zero value
	// (DefaultRetry) retries 429/502/503/504 a few times with backoff.
	Retry RetryPolicy
}

// RetryPolicy configures automatic retries. Retries apply to requests the SDK
// can safely repeat: GETs, explicitly effect-free previews, and mutations
// (which always carry a stable Idempotency-Key, so a repeat is exactly-once on
// the server, AN-5).
type RetryPolicy struct {
	// MaxAttempts is the total number of attempts (1 = no retry). Values < 1
	// fall back to DefaultRetry.MaxAttempts.
	MaxAttempts int
	// BaseDelay is the first backoff delay; it doubles each attempt up to
	// MaxDelay. A server Retry-After header overrides the computed delay.
	BaseDelay time.Duration
	// MaxDelay caps the per-attempt backoff.
	MaxDelay time.Duration
}

// DefaultRetry is the retry policy used when Client.Retry is the zero value.
var DefaultRetry = RetryPolicy{MaxAttempts: 4, BaseDelay: 200 * time.Millisecond, MaxDelay: 5 * time.Second}

func (r RetryPolicy) withDefaults() RetryPolicy {
	if r.MaxAttempts < 1 {
		r.MaxAttempts = DefaultRetry.MaxAttempts
	}
	if r.BaseDelay <= 0 {
		r.BaseDelay = DefaultRetry.BaseDelay
	}
	if r.MaxDelay <= 0 {
		r.MaxDelay = DefaultRetry.MaxDelay
	}
	return r
}

// New constructs a Client for baseURL with the given API token. Pass functional
// options to set a tenant hint, a custom *http.Client, or a retry policy.
func New(baseURL, token string, opts ...Option) *Client {
	c := &Client{BaseURL: baseURL, Token: token}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Option configures a Client built with New.
type Option func(*Client)

// WithTenant sets the X-Tenant-ID hint header.
func WithTenant(tenant string) Option { return func(c *Client) { c.Tenant = tenant } }

// WithHTTPClient sets the underlying *http.Client (for custom TLS, proxy, or
// timeout configuration).
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.HTTPClient = h } }

// WithUserAgent overrides the User-Agent header.
func WithUserAgent(ua string) Option { return func(c *Client) { c.UserAgent = ua } }

// WithAllowInsecureHTTP permits a cleartext http:// BaseURL on a non-loopback host.
func WithAllowInsecureHTTP() Option { return func(c *Client) { c.AllowInsecureHTTP = true } }

// WithRetry sets the retry policy.
func WithRetry(p RetryPolicy) Option { return func(c *Client) { c.Retry = p } }

// Problem is an RFC 7807 problem+json error returned by the API on a non-2xx
// response. It implements error, so callers can both `errors.As` it for the
// structured fields and treat it as a plain error. Standard members are typed;
// any extension members (e.g. a rate-limit hint) are kept in Extensions.
type Problem struct {
	Type       string         `json:"type,omitempty"`
	Title      string         `json:"title,omitempty"`
	Status     int            `json:"status,omitempty"`
	Detail     string         `json:"detail,omitempty"`
	Instance   string         `json:"instance,omitempty"`
	Extensions map[string]any `json:"-"`

	// HTTPStatus is the actual HTTP status code of the response, which is
	// authoritative even if the body omits or mismatches the "status" member.
	HTTPStatus int `json:"-"`
	// RetryAfter is the parsed Retry-After header (seconds), if the server sent
	// one (typically on 429). Zero means absent/unparseable.
	RetryAfter time.Duration `json:"-"`
}

// Error implements error.
func (p *Problem) Error() string {
	status := p.HTTPStatus
	if status == 0 {
		status = p.Status
	}
	title := p.Title
	if title == "" {
		title = http.StatusText(status)
	}
	if p.Detail != "" {
		return fmt.Sprintf("trstctl: %d %s: %s", status, title, p.Detail)
	}
	return fmt.Sprintf("trstctl: %d %s", status, title)
}

// IsRateLimited reports whether this problem is a 429 Too Many Requests.
func (p *Problem) IsRateLimited() bool { return p.HTTPStatus == http.StatusTooManyRequests }

// UnmarshalJSON parses an RFC 7807 object, routing unknown members into
// Extensions so a value round-trips (matching internal/api/problem).
func (p *Problem) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*p = Problem{}
	getString(raw, "type", &p.Type)
	getString(raw, "title", &p.Title)
	if v, ok := raw["status"]; ok {
		_ = json.Unmarshal(v, &p.Status)
		delete(raw, "status")
	}
	getString(raw, "detail", &p.Detail)
	getString(raw, "instance", &p.Instance)
	if len(raw) > 0 {
		p.Extensions = make(map[string]any, len(raw))
		for k, v := range raw {
			var val any
			if err := json.Unmarshal(v, &val); err != nil {
				return err
			}
			p.Extensions[k] = val
		}
	}
	return nil
}

func getString(raw map[string]json.RawMessage, key string, dst *string) {
	if v, ok := raw[key]; ok {
		_ = json.Unmarshal(v, dst)
		delete(raw, key)
	}
}

// AsProblem extracts a *Problem from an error returned by the SDK, or nil/false
// if the error is not an API problem (e.g. a transport error). Convenience over
// errors.As for the common case.
func AsProblem(err error) (*Problem, bool) {
	var p *Problem
	if errors.As(err, &p) {
		return p, true
	}
	return nil, false
}

// ResponseContractError means the server returned a nominally successful HTTP
// response that does not match the SDK's pinned OpenAPI contract. It is kept
// separate from Problem: a Problem is an intentional API refusal, while this
// error means automation must stop rather than guess whether an operation ran.
type ResponseContractError struct {
	Method           string
	Path             string
	Status           int
	ExpectedStatuses []int
	Detail           string
}

// Error implements error without copying a response body (which may contain a
// credential) into logs.
func (e *ResponseContractError) Error() string {
	expected := make([]string, 0, len(e.ExpectedStatuses))
	for _, status := range e.ExpectedStatuses {
		expected = append(expected, strconv.Itoa(status))
	}
	detail := e.Detail
	if detail == "" {
		detail = "response did not match the pinned API contract"
	}
	if len(expected) == 0 {
		return fmt.Sprintf("trstctl: %s %s returned HTTP %d: %s", e.Method, e.Path, e.Status, detail)
	}
	return fmt.Sprintf("trstctl: %s %s returned HTTP %d, expected %s: %s",
		e.Method, e.Path, e.Status, strings.Join(expected, " or "), detail)
}

// AsResponseContractError extracts a response-contract failure. Automation can
// use it to stop an ambiguous workflow without treating the response as an API
// policy refusal or retrying under a new idempotency key.
func AsResponseContractError(err error) (*ResponseContractError, bool) {
	var contractErr *ResponseContractError
	if errors.As(err, &contractErr) {
		return contractErr, true
	}
	return nil, false
}

// httpClient returns the configured client or a sane default.
func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *Client) userAgent() string {
	if c.UserAgent != "" {
		return c.UserAgent
	}
	return DefaultUserAgent
}

// NewIdempotencyKey returns a fresh random Idempotency-Key. It is exported so
// callers can mint a key once and reuse it across their own retries of a single
// logical operation if they bypass the SDK's automatic retry.
func NewIdempotencyKey() string {
	// An Idempotency-Key is a uniqueness/dedup token (AN-5), not a security secret,
	// so a well-seeded non-cryptographic PRNG (math/rand/v2, auto-seeded and
	// goroutine-safe) gives ample 128-bit uniqueness while keeping this client SDK
	// free of any crypto/* import — the control plane centralizes all real
	// cryptography behind internal/crypto (AN-3), and a consumer SDK must not need
	// that boundary to mint a dedup key.
	// The server binds every key to the authenticated caller and canonical
	// request, so a key nobody else can present is all it must be (A250-L1).
	var b [16]byte
	binary.LittleEndian.PutUint64(b[0:8], rand.Uint64())  // #nosec G404 -- dedup token bound server-side to the caller's request, not a secret; the SDK stays outside the crypto boundary by design (CRYPTO-101) (CWE-338)
	binary.LittleEndian.PutUint64(b[8:16], rand.Uint64()) // #nosec G404 -- dedup token bound server-side to the caller's request, not a secret; the SDK stays outside the crypto boundary by design (CRYPTO-101) (CWE-338)
	return "idem-" + hex.EncodeToString(b[:])
}

// requestOptions carry per-call knobs internal to the SDK.
type requestOptions struct {
	query            url.Values
	body             any
	idempotencyKey   string // explicit key; empty means auto-generate for mutations
	omitIdempotency  bool   // effect-free POST-shaped reads must not reserve mutation keys
	effectFree       bool   // safe to retry without an idempotency key
	expectedStatuses []int  // empty preserves the legacy any-2xx behavior
	requireBody      bool   // a typed success must contain one JSON value
	sensitive        bool   // use wipeable SDK-owned request buffers
	noRedirect       bool   // never replay the request at a Location target
}

// wipingReadCloser owns one per-attempt request-body copy. Close destroys that
// copy even when the transport returns early; the caller's []byte fields are
// never borrowed or modified.
type wipingReadCloser struct {
	mu     sync.Mutex
	data   []byte
	offset int
	closed bool
}

func newWipingReadCloser(data []byte) *wipingReadCloser {
	return &wipingReadCloser{data: data}
}

func (r *wipingReadCloser) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.offset >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	return n, nil
}

func (r *wipingReadCloser) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		wipeBytes(r.data)
		r.closed = true
	}
	return nil
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// isMutation reports whether method changes server state (and so needs an
// Idempotency-Key per AN-5).
func isMutation(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// do executes a request with auth, idempotency, problem+json decoding, and
// retry/backoff, then decodes a 2xx JSON body into out (out may be nil for 204
// or when the caller ignores the body).
func (c *Client) do(ctx context.Context, method, path string, opts requestOptions, out any) error {
	_, err := c.doStatus(ctx, method, path, opts, out)
	return err
}

// doStatus is do plus the authoritative HTTP status. Workload issuance uses it
// to distinguish a completed 201 from an approval-pending 202 without inferring
// execution from an optional response field.
func (c *Client) doStatus(ctx context.Context, method, path string, opts requestOptions, out any) (int, error) {
	if c.BaseURL == "" {
		return 0, errors.New("trstctl: Client.BaseURL is empty")
	}
	if err := requireSecureBaseURL(c.BaseURL, c.AllowInsecureHTTP); err != nil {
		return 0, err
	}
	u := strings.TrimRight(c.BaseURL, "/") + path
	if len(opts.query) > 0 {
		u += "?" + opts.query.Encode()
	}

	var rawBody []byte
	if opts.body != nil {
		b, err := json.Marshal(opts.body)
		if err != nil {
			return 0, fmt.Errorf("trstctl: marshal request body: %w", err)
		}
		rawBody = b
		if opts.sensitive {
			defer wipeBytes(rawBody)
		}
	}

	// A mutation gets a stable Idempotency-Key for the WHOLE operation (held
	// constant across retries) so a retried POST is exactly-once on the server.
	idemKey := opts.idempotencyKey
	if idemKey == "" && isMutation(method) && !opts.omitIdempotency {
		idemKey = NewIdempotencyKey()
	}
	retrySafe := !isMutation(method) || idemKey != "" || opts.effectFree

	policy := c.Retry.withDefaults()
	var lastErr error
	for attempt := 1; attempt <= policy.MaxAttempts; attempt++ {
		var bodyReader io.Reader
		var ownedBody *wipingReadCloser
		if rawBody != nil {
			attemptBody := append([]byte(nil), rawBody...)
			ownedBody = newWipingReadCloser(attemptBody)
			bodyReader = ownedBody
		}
		req, err := http.NewRequestWithContext(ctx, method, u, bodyReader)
		if err != nil {
			if ownedBody != nil {
				_ = ownedBody.Close()
			}
			return 0, fmt.Errorf("trstctl: build request: %w", err)
		}
		req.Header.Set("Accept", "application/json, application/problem+json")
		req.Header.Set("User-Agent", c.userAgent())
		if c.Token != "" {
			req.Header.Set("Authorization", "Bearer "+c.Token)
		}
		if c.Tenant != "" {
			req.Header.Set("X-Tenant-ID", c.Tenant)
		}
		if rawBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}

		httpClient := c.httpClient()
		if opts.sensitive || opts.noRedirect {
			clone := *httpClient
			clone.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}
			httpClient = &clone
		}
		resp, err := httpClient.Do(req)
		if ownedBody != nil {
			_ = ownedBody.Close()
		}
		if err != nil {
			// Transport error: retry if attempts remain and ctx is alive.
			lastErr = fmt.Errorf("trstctl: %s %s: %w", method, path, err)
			if retrySafe && attempt < policy.MaxAttempts && ctx.Err() == nil {
				if waitErr := sleepCtx(ctx, backoff(policy, attempt, 0)); waitErr != nil {
					return 0, waitErr
				}
				continue
			}
			return 0, lastErr
		}

		status := resp.StatusCode
		if status >= 200 && status < 300 {
			if !statusAllowed(status, opts.expectedStatuses) {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return status, responseContractError(method, path, status, opts.expectedStatuses,
					"unexpected success status; execution outcome is ambiguous")
			}
			if out == nil || status == http.StatusNoContent {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return status, nil
			}
			dec := json.NewDecoder(resp.Body)
			decodeErr := dec.Decode(out)
			_ = resp.Body.Close()
			if errors.Is(decodeErr, io.EOF) && opts.requireBody {
				return status, responseContractError(method, path, status, opts.expectedStatuses,
					"empty success body; execution outcome is ambiguous")
			}
			if decodeErr != nil && !errors.Is(decodeErr, io.EOF) {
				return status, fmt.Errorf("trstctl: decode %s %s response: %w", method, path, decodeErr)
			}
			return status, nil
		}

		// Non-2xx: build a typed Problem from the (problem+json) body.
		prob := decodeProblem(resp)
		_ = resp.Body.Close()
		lastErr = prob

		if retrySafe && isRetryableStatus(status) && attempt < policy.MaxAttempts && ctx.Err() == nil {
			delay := backoff(policy, attempt, prob.RetryAfter)
			if waitErr := sleepCtx(ctx, delay); waitErr != nil {
				return status, waitErr
			}
			continue
		}
		return status, lastErr
	}
	return 0, lastErr
}

func statusAllowed(status int, expected []int) bool {
	if len(expected) == 0 {
		return true
	}
	for _, candidate := range expected {
		if status == candidate {
			return true
		}
	}
	return false
}

func responseContractError(method, path string, status int, expected []int, detail string) *ResponseContractError {
	return &ResponseContractError{
		Method: method, Path: path, Status: status,
		ExpectedStatuses: append([]int(nil), expected...), Detail: detail,
	}
}

// decodeProblem reads a non-2xx response into a *Problem, always returning a
// non-nil value so callers get a usable error even if the body is empty or not
// problem+json.
func decodeProblem(resp *http.Response) *Problem {
	p := &Problem{HTTPStatus: resp.StatusCode}
	p.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if len(bytes.TrimSpace(body)) > 0 {
		// Tolerate either application/problem+json or a plain JSON object.
		_ = json.Unmarshal(body, p)
		// Re-assert the authoritative transport status/Retry-After, which
		// Unmarshal reset on the fresh struct it parsed into.
		p.HTTPStatus = resp.StatusCode
		p.RetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
		if p.Title == "" && p.Detail == "" && p.Type == "" {
			// Body was not problem-shaped; keep it as the detail so the error
			// is not empty.
			p.Detail = strings.TrimSpace(string(body))
		}
	}
	if p.Title == "" {
		p.Title = http.StatusText(resp.StatusCode)
	}
	return p
}

// isRetryableStatus reports whether an HTTP status warrants an automatic retry.
// 429 (rate limited) and 502/503/504 (transient upstream/availability) are the
// safe-to-retry statuses; 4xx client errors (other than 429) are not.
func isRetryableStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, // 429
		http.StatusBadGateway,         // 502
		http.StatusServiceUnavailable, // 503
		http.StatusGatewayTimeout:     // 504
		return true
	default:
		return false
	}
}

// backoff computes the delay before the next attempt: a server-provided
// Retry-After wins; otherwise exponential backoff (BaseDelay * 2^(attempt-1))
// capped at MaxDelay.
func backoff(p RetryPolicy, attempt int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter > p.MaxDelay {
			return p.MaxDelay
		}
		return retryAfter
	}
	d := p.BaseDelay
	for i := 1; i < attempt; i++ {
		d *= 2
		if d >= p.MaxDelay {
			return p.MaxDelay
		}
	}
	return d
}

// sleepCtx waits for d or until ctx is done, returning ctx.Err() if canceled.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// parseRetryAfter reads a Retry-After header (RFC 7231: delta-seconds or an
// HTTP-date) into a duration, or 0 when absent/unparseable.
func parseRetryAfter(h string) time.Duration {
	if h == "" {
		return 0
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(h)); err == nil {
		if secs < 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if when, err := http.ParseTime(h); err == nil {
		d := time.Until(when)
		if d < 0 {
			return 0
		}
		return d
	}
	return 0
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
	return fmt.Errorf("trstctl: refusing http://%s: the API token would be sent in clear text; use https, or opt in with WithAllowInsecureHTTP (env TRSTCTL_ALLOW_INSECURE_HTTP=1)", u.Host)
}
