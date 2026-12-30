// SPDX-License-Identifier: BUSL-1.1

package acmekey

import (
	"bytes"
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// The bundled ACME client supports directory-listed profiles. A private
// EAB pin need not be listed, and a badNonce retry needs the nonce returned
// with the refusal. Handle those requirements on the profiled newOrder only.
// Authorizations, finalization and certificate retrieval stay in the library.

// WithProfile asks the authority to issue every order under the named
// draft-ietf-acme-profiles profile. Empty clears the request.
func (d *Driver) WithProfile(name string) *Driver {
	if d != nil {
		d.profile = strings.TrimSpace(name)
	}
	return d
}

// Profile reports the requested profile name.
func (d *Driver) Profile() string {
	if d == nil {
		return ""
	}
	return d.profile
}

// OfferedProfiles lists the profile names the authority's directory advertises,
// sorted by name. It also checks that the configured selection can be
// requested. A private pin is only confirmed by the authenticated order.
func (d *Driver) OfferedProfiles(ctx context.Context) ([]string, error) {
	metadata, err := d.directoryProfileMetadata(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(metadata.Meta.Profiles))
	for name := range metadata.Meta.Profiles {
		out = append(out, name)
	}
	slices.Sort(out)
	return out, d.checkProfile(metadata)
}

func (d *Driver) checkProfile(metadata directoryProfiles) error {
	if _, public := metadata.Meta.Profiles[d.profile]; d.profile == "" || public || metadata.Meta.CredentialProfileSelection && d.eab != nil {
		return nil
	}
	return fmt.Errorf("%w: %q", ErrProfileNotOffered, d.profile)
}

// ErrProfileNotOffered means the directory authorizes neither public nor
// private selection of this request. No order is created.
var ErrProfileNotOffered = errors.New("acmekey: the authority does not offer the requested certificate profile")

// ErrProfileNotConfirmed stops the order before signing when an explicit
// selection is absent or changed in the authority's reply.
var ErrProfileNotConfirmed = errors.New("acmekey: the authority did not confirm the requested certificate profile")

type directoryProfiles struct {
	Meta struct {
		Profiles                   map[string]string `json:"profiles"`
		CredentialProfileSelection bool              `json:"credentialProfileSelection"`
	} `json:"meta"`
}

func (d *Driver) directoryProfileMetadata(ctx context.Context) (directoryProfiles, error) {
	var dir directoryProfiles
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.client.DirectoryURL, nil)
	if err != nil {
		return dir, err
	}
	client, err := d.httpClient()
	if err != nil {
		return dir, err
	}
	res, err := client.Do(req)
	if err != nil {
		return dir, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return dir, acmeProblem(res)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&dir); err != nil {
		return dir, fmt.Errorf("acmekey: decode directory: %w", err)
	}
	return dir, nil
}

// httpClient is the client the authority was constructed with. A driver built
// without one cannot place a profile order: the production constructor always
// supplies the external-CA egress client, and a nil here is a wiring error,
// not a reason to reach for a process-wide default.
func (d *Driver) httpClient() (*http.Client, error) {
	if d.client == nil || d.client.HTTPClient == nil {
		return nil, errors.New("acmekey: the authority client has no HTTP client for profile orders")
	}
	return d.client.HTTPClient, nil
}

// authorizeOrder creates the order, with the requested profile when one is
// set. The returned Order carries the URLs the rest of the flow needs.
func (d *Driver) authorizeOrder(ctx context.Context, dnsNames []string) (*acme.Order, error) {
	ctx, cancel := context.WithTimeout(ctx, authorityWait)
	defer cancel()
	if d.profile == "" {
		return d.client.AuthorizeOrder(ctx, acme.DomainIDs(dnsNames...))
	}
	metadata, err := d.directoryProfileMetadata(ctx)
	if err != nil {
		return nil, err
	}
	if err := d.checkProfile(metadata); err != nil {
		return nil, err
	}
	dir, err := d.client.Discover(ctx)
	if err != nil {
		return nil, err
	}
	type wireID struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	ids := make([]wireID, 0, len(dnsNames))
	for _, name := range dnsNames {
		ids = append(ids, wireID{Type: "dns", Value: name})
	}
	payload, err := json.Marshal(struct {
		Identifiers []wireID `json:"identifiers"`
		Profile     string   `json:"profile"`
	}{ids, d.profile})
	if err != nil {
		return nil, err
	}
	res, err := d.postJWS(ctx, dir, dir.OrderURL, payload)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	var wire struct {
		Profile        string   `json:"profile"`
		Status         string   `json:"status"`
		Expires        string   `json:"expires"`
		Identifiers    []wireID `json:"identifiers"`
		Authorizations []string `json:"authorizations"`
		Finalize       string   `json:"finalize"`
		Certificate    string   `json:"certificate"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&wire); err != nil {
		return nil, fmt.Errorf("acmekey: decode order: %w", err)
	}
	if wire.Profile != d.profile {
		return nil, ErrProfileNotConfirmed
	}
	order := &acme.Order{URI: res.Header.Get("Location"), Status: wire.Status, Profile: acme.ProfileName(wire.Profile),
		AuthzURLs: wire.Authorizations, FinalizeURL: wire.Finalize, CertURL: wire.Certificate}
	if wire.Expires != "" {
		if expires, err := time.Parse(time.RFC3339, wire.Expires); err == nil {
			order.Expires = expires
		}
	}
	for _, id := range wire.Identifiers {
		order.Identifiers = append(order.Identifiers, acme.AuthzID{Type: id.Type, Value: id.Value})
	}
	if order.URI == "" || order.FinalizeURL == "" {
		return nil, errors.New("acmekey: order response carries no location or finalize URL")
	}
	return order, nil
}

// Preserve the actual HTTP status and Retry-After even when a rate limiter
// or proxy returns a non-JSON body. A partial problem must never trigger a retry.
func acmeProblem(res *http.Response) *acme.Error {
	failure := &acme.Error{StatusCode: res.StatusCode, Header: make(http.Header)}
	if wait := res.Header.Get("Retry-After"); wait != "" {
		failure.Header.Set("Retry-After", wait)
	}
	var problem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	const limit = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err == nil && len(raw) <= limit && json.Unmarshal(raw, &problem) == nil {
		failure.ProblemType = problem.Type
		failure.Detail = problem.Detail
	}
	return failure
}

// RFC 8555 section 6.5. Retry only an explicit nonce refusal. Re-sign the
// same request with the supplied fresh nonce. Never replay a lost response.
func (d *Driver) postJWS(ctx context.Context, dir acme.Directory, url string, payload []byte) (*http.Response, error) {
	if d.client.KID == "" {
		return nil, errors.New("acmekey: the account is not registered")
	}
	nonce, err := d.freshNonce(ctx, dir.NonceURL)
	if err != nil {
		return nil, err
	}
	const maxNonceRetries = 3
	used := make(map[string]bool)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		used[nonce] = true
		res, err := d.postProfileOrder(ctx, url, nonce, payload)
		if err != nil {
			return nil, err
		}
		if res.StatusCode == http.StatusCreated {
			return res, nil
		}
		problem := acmeProblem(res)
		_ = res.Body.Close()
		next := replayNonce(res.Header)
		if res.StatusCode != http.StatusBadRequest || problem.ProblemType != "urn:ietf:params:acme:error:badNonce" || len(used) > maxNonceRetries || used[next] || next == "" {
			return nil, problem
		}
		nonce = next
	}
}

func (d *Driver) postProfileOrder(ctx context.Context, url, nonce string, payload []byte) (*http.Response, error) {
	kid := string(d.client.KID)
	alg, err := jwsAlgorithm(d.client.Key)
	if err != nil {
		return nil, err
	}
	protected, err := json.Marshal(struct {
		Alg   string `json:"alg"`
		Kid   string `json:"kid"`
		Nonce string `json:"nonce"`
		URL   string `json:"url"`
	}{alg, kid, nonce, url})
	if err != nil {
		return nil, err
	}
	protectedB64 := base64.RawURLEncoding.EncodeToString(protected)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(protectedB64 + "." + payloadB64))
	signature, err := d.client.Key.Sign(rand.Reader, digest[:], stdcrypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("acmekey: sign newOrder: %w", err)
	}
	if alg == "ES256" {
		signature, err = ecdsaDERToRaw(signature, 32)
		if err != nil {
			return nil, err
		}
	}
	body, err := json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{protectedB64, payloadB64, base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/jose+json")
	if d.client.UserAgent != "" {
		req.Header.Set("User-Agent", d.client.UserAgent)
	}
	client, err := d.httpClient()
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

// RFC 8555 section 6.5.1 requires one unpadded base64url value. Ignore
// invalid values on both the initial request and a badNonce response.
func replayNonce(header http.Header) string {
	values := header.Values("Replay-Nonce")
	if len(values) != 1 || strings.ContainsAny(values[0], "\r\n") {
		return ""
	}
	if _, err := base64.RawURLEncoding.Strict().DecodeString(values[0]); err != nil {
		return ""
	}
	return values[0]
}

func (d *Driver) freshNonce(ctx context.Context, nonceURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, nonceURL, nil)
	if err != nil {
		return "", err
	}
	client, err := d.httpClient()
	if err != nil {
		return "", err
	}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		return "", acmeProblem(res)
	}
	nonce := replayNonce(res.Header)
	if nonce == "" {
		return "", errors.New("acmekey: the authority returned no usable replay nonce")
	}
	return nonce, nil
}

// jwsAlgorithm names the JWS algorithm for the account key: ES256 for a P-256
// ECDSA key (the isolated signer's account key) and RS256 for an RSA key, both
// signed over a SHA-256 digest.
func jwsAlgorithm(key stdcrypto.Signer) (string, error) {
	if key == nil {
		return "", errors.New("acmekey: the client has no account key")
	}
	switch pub := key.Public().(type) {
	case *ecdsa.PublicKey:
		if pub.Curve.Params().BitSize != 256 {
			return "", fmt.Errorf("acmekey: profile orders support P-256 account keys, not %s", pub.Curve.Params().Name)
		}
		return "ES256", nil
	case *rsa.PublicKey:
		return "RS256", nil
	default:
		return "", errors.New("acmekey: unsupported account key type for a profile order")
	}
}

// ecdsaDERToRaw converts an ASN.1 DER ECDSA signature to the fixed-width
// R||S form JWS requires.
func ecdsaDERToRaw(der []byte, size int) ([]byte, error) {
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		return nil, fmt.Errorf("acmekey: decode ECDSA signature: %w", err)
	}
	out := make([]byte, 2*size)
	sig.R.FillBytes(out[:size])
	sig.S.FillBytes(out[size:])
	return out, nil
}
