// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/netsec"
)

const signerResponseLimit = 1 << 20

// HTTPSigner is a Signer that forwards CSRs to a trstctl control-plane issuance
// endpoint over HTTP and returns the issued certificate chain. It posts
// {"csr_pem": "<PEM CSR>"} and accepts either {"certificate": "..."} or
// {"certificate_pem": "..."} in response. Only a CSR crosses the wire — never a
// private key.
type HTTPSigner struct {
	url         string
	client      *http.Client
	bearerToken []byte
	tokenFile   string
	tokenEnds   func(time.Time)
}

var _ Signer = (*HTTPSigner)(nil)

// HTTPSignerOption configures an HTTPSigner.
type HTTPSignerOption func(*HTTPSigner)

// WithBearerToken adds the API-token credential the served trstctl issuance
// routes require. The caller owns wiping token when the signer stops.
func WithBearerToken(token []byte) HTTPSignerOption {
	return func(s *HTTPSigner) {
		s.bearerToken = token
	}
}

// WithBearerTokenFile reads the credential from path for each request, so a new token in
// a mounted Secret needs no restart.
func WithBearerTokenFile(path string) HTTPSignerOption {
	return func(s *HTTPSigner) { s.tokenFile = path }
}

// WithTokenEnd calls ends whenever the control plane says that the credential should be
// replaced, with the time from which it is refused.
func WithTokenEnd(ends func(time.Time)) HTTPSignerOption {
	return func(s *HTTPSigner) { s.tokenEnds = ends }
}

// send authorizes and sends a request to the control plane.
func (s *HTTPSigner) send(req *http.Request) (*http.Response, error) {
	token := s.bearerToken
	if s.tokenFile != "" {
		raw, err := os.ReadFile(s.tokenFile) // #nosec G304 -- operator-configured credential file (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("read the token: %w", err)
		}
		defer secret.Wipe(raw)
		token = bytes.TrimSpace(raw)
	}
	if len(token) > 0 {
		req.Header.Set("Authorization", "Bearer "+string(token))
	}
	resp, err := s.client.Do(req)
	if err != nil || s.tokenEnds == nil {
		return resp, err
	}
	if end, err := time.Parse(time.RFC3339, resp.Header.Get("Trstctl-Token-Expires")); err == nil {
		s.tokenEnds(end)
	}
	return resp, nil
}

// NewHTTPSigner returns a signer posting to url (using client, or a default
// client when nil).
func NewHTTPSigner(url string, client *http.Client, opts ...HTTPSignerOption) *HTTPSigner {
	if client == nil {
		client = netsec.HardenedClient(30 * time.Second)
	}
	s := &HTTPSigner{url: url, client: client}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// SignerStatusError is a non-2xx answer from the control plane's signer route.
type SignerStatusError struct {
	Status int
	Detail string
}

func (e *SignerStatusError) Error() string {
	return fmt.Sprintf("k8s: signer status %d: %s", e.Status, e.Detail)
}

// Permanent reports a refusal retrying cannot change: a 4xx other than
// timeout, conflict and rate limiting.
func (e *SignerStatusError) Permanent() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != 408 && e.Status != 409 && e.Status != 425 && e.Status != 429
}

// Sign forwards the CSR to the control plane and returns the issued chain.
func (s *HTTPSigner) Sign(ctx context.Context, csrDER []byte, ttl time.Duration) ([]byte, error) {
	if ttl < time.Second || ttl%time.Second != 0 {
		return nil, fmt.Errorf("k8s: requested certificate lifetime must be positive whole seconds")
	}
	body, err := json.Marshal(withProfileName(ctx, withUsages(ctx, map[string]any{
		"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		"ttl_seconds": int64(ttl / time.Second),
	})))
	if err != nil {
		return nil, err
	}
	endpoint, err := signerEndpoint(ctx, s.url)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", signerIdempotencyKey(endpoint, csrDER, ttl, csrUsagesFromContext(ctx), profileNameFromContext(ctx)))
	resp, err := s.send(req)
	if err != nil {
		return nil, fmt.Errorf("k8s: signer request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, signerResponseLimit))
	if err != nil {
		return nil, fmt.Errorf("k8s: read signer response: %w", err)
	}
	var out struct {
		Certificate    string `json:"certificate"`
		CertificatePEM string `json:"certificate_pem"`
		Error          string `json:"error"`
	}
	if resp.StatusCode/100 != 2 {
		if err := json.Unmarshal(data, &out); err != nil {
			out.Error = ""
		}
		return nil, &SignerStatusError{Status: resp.StatusCode, Detail: signerErrorContext(data, out.Error)}
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("k8s: decode signer response: %w", err)
	}
	cert := out.Certificate
	if strings.TrimSpace(cert) == "" {
		cert = out.CertificatePEM
	}
	if strings.TrimSpace(cert) == "" {
		return nil, fmt.Errorf("k8s: signer response missing certificate")
	}
	return []byte(cert), nil
}

// Evaluate asks the CA whether it would issue the request (A195): it posts the
// same body to the signer URL's /evaluate, which decides by the checks issuance
// makes without signing anything. It makes HTTPSigner an Approver.
func (s *HTTPSigner) Evaluate(ctx context.Context, csrDER []byte, ttl time.Duration) (ApprovalDecision, error) {
	if ttl < time.Second || ttl%time.Second != 0 {
		return ApprovalDecision{}, fmt.Errorf("k8s: requested certificate lifetime must be positive whole seconds")
	}
	body, err := json.Marshal(withProfileName(ctx, withUsages(ctx, map[string]any{
		"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})),
		"ttl_seconds": int64(ttl / time.Second),
	})))
	if err != nil {
		return ApprovalDecision{}, err
	}
	endpoint, err := signerEndpoint(ctx, strings.TrimSuffix(s.url, "/")+"/evaluate")
	if err != nil {
		return ApprovalDecision{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return ApprovalDecision{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.send(req)
	if err != nil {
		return ApprovalDecision{}, fmt.Errorf("k8s: evaluation request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, signerResponseLimit))
	if err != nil {
		return ApprovalDecision{}, fmt.Errorf("k8s: read evaluation response: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		return ApprovalDecision{}, &SignerStatusError{Status: resp.StatusCode, Detail: signerErrorContext(data, "")}
	}
	var out struct {
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return ApprovalDecision{}, fmt.Errorf("k8s: decode evaluation response: %w", err)
	}
	if !out.Allowed && strings.TrimSpace(out.Reason) == "" {
		out.Reason = "the issuing CA refused the request without a reason"
	}
	return ApprovalDecision{Allowed: out.Allowed, Reason: out.Reason}, nil
}

type csrUsagesKey struct{}

// withCSRUsages carries a request's spec.usages to the signer calls made with
// the returned context, so the CA can issue only the extended key usages the
// requester asked for (C0048).
func withCSRUsages(ctx context.Context, usages []string) context.Context {
	if len(usages) == 0 {
		return ctx
	}
	return context.WithValue(ctx, csrUsagesKey{}, append([]string(nil), usages...))
}

func csrUsagesFromContext(ctx context.Context) []string {
	u, _ := ctx.Value(csrUsagesKey{}).([]string)
	return u
}

// withUsages adds the context's usages to a request body.
func withUsages(ctx context.Context, body map[string]any) map[string]any {
	if u := csrUsagesFromContext(ctx); len(u) > 0 {
		body["usages"] = u
	}
	return body
}

type profileNameKey struct{}

// withIssuerProfile carries the certificate rule that an issuer names (spec.profileName) to
// the signer calls made with the returned context. An empty name leaves the context as it is.
func withIssuerProfile(ctx context.Context, name string) context.Context {
	if name == "" {
		return ctx
	}
	return context.WithValue(ctx, profileNameKey{}, name)
}

func profileNameFromContext(ctx context.Context) string {
	name, _ := ctx.Value(profileNameKey{}).(string)
	return name
}

// withProfileName adds the context's rule to a request body as profile_name.
func withProfileName(ctx context.Context, body map[string]any) map[string]any {
	if name := profileNameFromContext(ctx); name != "" {
		body["profile_name"] = name
	}
	return body
}

// permanentSignerRefusal marks a refusal that asking again soon cannot change, such as a rule
// that does not permit the names: the controller then waits for a change of the object, or for
// the next pass over every object, instead of asking again with a growing delay. A refused token
// is not marked: it is about the token, which somebody can repair at any moment.
func permanentSignerRefusal(err error) error {
	if _, _, token := isTokenRefusal(err); token {
		return err
	}
	var refused *SignerStatusError
	if errors.As(err, &refused) && refused.Permanent() {
		return permanent(err)
	}
	return err
}

// specUsages reads spec.usages as strings.
func specUsages(spec map[string]any) []string {
	raw, _ := spec["usages"].([]any)
	var out []string
	for _, u := range raw {
		if name, _ := u.(string); name != "" {
			out = append(out, name)
		}
	}
	return out
}

func signerIdempotencyKey(endpoint string, csrDER []byte, ttl time.Duration, usages []string, profileName string) string {
	// Idempotency is scoped by tenant, not by CA endpoint. Bind the selected
	// authority as well as the CSR and lifetime to prevent a retry against a
	// different CA from receiving the original authority's certificate.
	identity := endpoint + "\x00" + crypto.SHA256Hex(csrDER) + "\x00" + strconv.FormatInt(int64(ttl/time.Second), 10)
	if len(usages) > 0 {
		identity += "\x00" + strings.Join(usages, ",")
	}
	if profileName != "" {
		identity += "\x00profile=" + profileName
	}
	return "k8s-cert-manager-" + crypto.SHA256Hex([]byte(identity))
}

func signerErrorContext(data []byte, apiError string) string {
	if strings.TrimSpace(apiError) != "" {
		return apiError
	}
	var problem struct {
		Detail string `json:"detail"`
	}
	msg := strings.TrimSpace(string(data))
	if json.Unmarshal(data, &problem) == nil && strings.TrimSpace(problem.Detail) != "" {
		msg = strings.TrimSpace(problem.Detail) // the sentence for people in an API error
	}
	if msg == "" {
		return "empty response body"
	}
	const max = 512
	if len(msg) > max {
		msg = msg[:max] + "...(truncated)"
	}
	return msg
}
