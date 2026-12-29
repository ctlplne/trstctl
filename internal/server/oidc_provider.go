// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/netsec"
)

// oidcProvider is the identity provider of browser sign-in. What the configuration
// leaves out, endpoints and signing keys, comes from the provider's own documents.
// They are read at the first sign-in, so a provider that is down does not stop the
// control plane from starting.
type oidcProvider struct {
	configured oidcEndpoints
	pinned     *crypto.JWKS
	discovery  *followed[oidcEndpoints]
	keys       *followed[crypto.JWKS]
}

type oidcEndpoints struct {
	authorization, token, keys string
	// issParameter: the provider names itself in the callback (RFC 9207).
	issParameter bool
	// userinfo and introspection answer for a session without a refresh token.
	userinfo, introspection string
	// backchannel: the provider says it sends back-channel logouts.
	backchannel bool
}

func newOIDCProvider(o config.OIDC, client *http.Client) (*oidcProvider, error) {
	p := &oidcProvider{configured: oidcEndpoints{
		authorization: strings.TrimSpace(o.AuthEndpoint), token: strings.TrimSpace(o.TokenEndpoint),
		keys: strings.TrimSpace(o.JWKSURL), issParameter: o.AuthorizationResponseIssParamSupported,
	}}
	document := []byte(o.JWKSJSON)
	if path := strings.TrimSpace(o.JWKSFile); path != "" && len(document) == 0 {
		read, err := os.ReadFile(path) // #nosec G304 -- the operator's configured key file (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("server: read auth.oidc.jwks_file %q: %w", path, err)
		}
		document = read
	}
	if len(document) > 0 {
		pinned, err := crypto.ParseJWKS(document)
		if err != nil {
			return nil, fmt.Errorf("server: auth.oidc signing keys: %w", err)
		}
		p.pinned = &pinned
	}
	p.discovery = &followed[oidcEndpoints]{what: "discovery document", now: time.Now,
		fetch: func(ctx context.Context) (oidcEndpoints, error) { return discoverOIDC(ctx, client, o.Issuer) }}
	p.keys = &followed[crypto.JWKS]{what: "signing keys", now: time.Now, fetch: func(ctx context.Context) (crypto.JWKS, error) {
		endpoints, err := p.endpoints(ctx)
		if err != nil {
			return crypto.JWKS{}, err
		}
		published, err := getProviderDocument(ctx, client, endpoints.keys)
		if err != nil {
			return crypto.JWKS{}, err
		}
		return crypto.ParseJWKS(published)
	}}
	return p, nil
}

func (p *oidcProvider) endpoints(ctx context.Context) (oidcEndpoints, error) {
	e := p.configured
	if e.authorization != "" && e.token != "" && (e.keys != "" || p.pinned != nil) {
		return e, nil
	}
	published, err := p.discovery.get(ctx)
	if err != nil {
		return oidcEndpoints{}, err
	}
	for _, blank := range []struct {
		to   *string
		from string
	}{{&e.authorization, published.authorization}, {&e.token, published.token}, {&e.keys, published.keys}} {
		if *blank.to == "" {
			*blank.to = blank.from
		}
	}
	e.issParameter = e.issParameter || published.issParameter
	return e, nil
}

// Verify checks a token against the provider's keys. Providers replace those on
// their own schedule: a token no current key verifies is a reason to read them again.
func (p *oidcProvider) Verify(token string) ([]byte, error) {
	if p.pinned != nil {
		return crypto.VerifyJWT(token, *p.pinned)
	}
	ctx := context.Background()
	keys, err := p.keys.get(ctx)
	if err != nil {
		return nil, err
	}
	payload, err := crypto.VerifyJWT(token, keys)
	if err == nil {
		return payload, nil
	}
	newer, readErr := p.keys.again(ctx)
	if readErr != nil {
		return nil, err
	}
	return crypto.VerifyJWT(token, newer)
}

const (
	// providerFresh is how long a document is used before it is read again, so a key
	// the provider withdrew stops counting.
	providerFresh = time.Hour
	// providerUsable is how long a document counts while the provider cannot be read.
	providerUsable = 24 * time.Hour
	// providerRetry spaces the requests that a stream of bad tokens can cause, and
	// providerFirstRetry those made while sign-in has no document at all.
	providerRetry            = 30 * time.Second
	providerFirstRetry       = time.Second
	maxProviderDocumentBytes = 1 << 20
)

// followed is one document the provider publishes.
type followed[T any] struct {
	what  string
	fetch func(context.Context) (T, error)
	now   func() time.Time

	mu    sync.Mutex
	value T
	read  time.Time // when value was read; zero before the first success
	asked time.Time
}

// get returns the document, reading it when there is none or it is old.
func (f *followed[T]) get(ctx context.Context) (T, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := f.now()
	var err error
	if f.read.IsZero() || now.Sub(f.read) >= providerFresh {
		err = f.refresh(ctx, now)
	}
	if f.read.IsZero() || now.Sub(f.read) >= providerUsable {
		var none T
		return none, fmt.Errorf("the identity provider's %s could not be read: %w", f.what, err)
	}
	return f.value, nil
}

// again reads the document although it is not old.
func (f *followed[T]) again(ctx context.Context) (T, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.refresh(ctx, f.now())
	return f.value, err
}

func (f *followed[T]) refresh(ctx context.Context, now time.Time) error {
	retry := providerRetry
	if f.read.IsZero() {
		retry = providerFirstRetry
	}
	if !f.asked.IsZero() && now.Sub(f.asked) < retry {
		return errors.New("the provider was asked a moment ago")
	}
	f.asked = now
	value, err := f.fetch(ctx)
	if err != nil {
		slog.Warn("the identity provider's "+f.what+" could not be read", slog.Any("error", err))
		return err
	}
	f.value, f.read = value, now
	return nil
}

// discoverOIDC reads the provider's discovery document (OpenID Connect Discovery 1.0).
func discoverOIDC(ctx context.Context, client *http.Client, issuer string) (oidcEndpoints, error) {
	raw, err := getProviderDocument(ctx, client, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return oidcEndpoints{}, err
	}
	var document struct {
		Issuer        string `json:"issuer"`
		Authorization string `json:"authorization_endpoint"`
		Token         string `json:"token_endpoint"`
		Keys          string `json:"jwks_uri"`
		IssParameter  bool   `json:"authorization_response_iss_parameter_supported"`
		Userinfo      string `json:"userinfo_endpoint"`
		Introspection string `json:"introspection_endpoint"`
		Backchannel   bool   `json:"backchannel_logout_supported"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return oidcEndpoints{}, fmt.Errorf("the discovery document is not valid JSON: %w", err)
	}
	if document.Issuer != issuer {
		return oidcEndpoints{}, fmt.Errorf("the provider calls itself %.200q; set auth.oidc.issuer to exactly that", document.Issuer)
	}
	for name, endpoint := range map[string]string{
		"authorization_endpoint": document.Authorization, "token_endpoint": document.Token, "jwks_uri": document.Keys,
	} {
		if !providerAddressAllowed(endpoint) {
			return oidcEndpoints{}, fmt.Errorf("the discovery document's %s %.200q is not an https URL", name, endpoint)
		}
	}
	out := oidcEndpoints{authorization: document.Authorization, token: document.Token, keys: document.Keys,
		issParameter: document.IssParameter, backchannel: document.Backchannel}
	// Without these two, sign-in still works; only asking again is narrower.
	if providerAddressAllowed(document.Userinfo) {
		out.userinfo = document.Userinfo
	}
	if providerAddressAllowed(document.Introspection) {
		out.introspection = document.Introspection
	}
	return out, nil
}

// providerAddressAllowed: an address of the provider uses https, or http on this host.
func providerAddressAllowed(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Host != "" && (u.Scheme == "https" || (u.Scheme == "http" && netsec.IsLoopbackHost(u.Hostname())))
}

func getProviderDocument(ctx context.Context, client *http.Client, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req) // #nosec G704 -- the operator's configured issuer and the addresses it publishes over https (CWE-918)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered HTTP %d", address, resp.StatusCode)
	}
	document, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderDocumentBytes+1))
	if err != nil {
		return nil, err
	}
	if len(document) > maxProviderDocumentBytes {
		return nil, fmt.Errorf("%s answered with more than 1 MiB", address)
	}
	return document, nil
}

// oidcHTTPClient reaches the identity provider. With auth.oidc.ca_file it trusts
// exactly the CA certificates in that file.
func oidcHTTPClient(o config.OIDC) (*http.Client, error) {
	const timeout = 10 * time.Second
	path := strings.TrimSpace(o.CAFile)
	if path == "" {
		return netsec.HardenedClient(timeout), nil
	}
	roots, err := os.ReadFile(path) // #nosec G304 -- the operator's configured CA file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("server: read auth.oidc.ca_file: %w", err)
	}
	transport, err := mtls.HTTPTransport(roots)
	if err != nil {
		return nil, fmt.Errorf("server: auth.oidc.ca_file: %w", err)
	}
	return netsec.ClientFor(transport, timeout, nil), nil
}
