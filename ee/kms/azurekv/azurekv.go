// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package azurekv is the Azure Key Vault (keys) key-management backend (S9.4), built from
// the S9.1 backend template behind the AN-3 crypto boundary. GenerateKey creates an
// asymmetric key in the vault and returns a crypto.Signer that signs via the Key Vault
// /sign API — the private key never leaves the vault. Digests route through internal/crypto
// (no crypto/*); requests authenticate with an AAD bearer token supplied by the caller.
//
// It speaks the Key Vault REST wire protocol directly over an injectable HTTP
// doer. Real Azure JWK public material is converted to SPKI by internal/crypto,
// and SignerForKey binds an operator-provisioned key version without creating or
// exporting private material.
package azurekv

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/cloudhttp"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/secrettext"
)

// apiVersion is the Key Vault data-plane REST API version exercised here.
const apiVersion = "7.4"

// defaultOpTimeout bounds a single Key Vault network operation when the caller
// does not supply its own deadline, so an interface-forced context.Background()
// cannot hang a worker on a wedged vault (CODE-002).
const defaultOpTimeout = 30 * time.Second

// Credentials carry the AAD access (bearer) token used to authenticate requests. The token
// is supplied by the caller (no OAuth flow is performed here); it is opaque and never logged.
// TokenSource replaces the static token with one that is minted per request from a workload
// identity and refreshed before it expires (A169); exactly one of the two is set.
type Credentials struct {
	BearerToken []byte
	TokenSource TokenSource
}

// TokenSource yields the Entra access token for one request. The bytes are valid until
// wipe is called, which the backend does once the request is authorized.
type TokenSource interface {
	Token(ctx context.Context) (token []byte, wipe func(), err error)
}

// HTTPDoer is the minimal HTTP client seam (tests inject the double's client).
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Backend is an Azure Key Vault (keys) crypto.Backend.
type Backend struct {
	vaultURL  string
	endpoint  string
	token     *secret.Buffer
	tokens    TokenSource
	doer      HTTPDoer
	n         int
	opTimeout time.Duration
	initErr   error
}

var (
	_ crypto.Backend             = (*Backend)(nil)
	_ crypto.ContextKeyGenerator = (*Backend)(nil)
	_ crypto.ContextSigner       = (*kvSigner)(nil)
	_ crypto.DigestSigner        = (*kvSigner)(nil)
)

// Option configures a Backend.
type Option func(*Backend)

// WithEndpoint overrides the vault endpoint requests are sent to (tests, sovereign clouds).
// The default is the vault URL passed to New.
func WithEndpoint(endpoint string) Option {
	return func(b *Backend) { b.endpoint = strings.TrimRight(endpoint, "/") }
}

// WithHTTPClient injects the HTTP doer (tests pass the double's client).
func WithHTTPClient(d HTTPDoer) Option { return func(b *Backend) { b.doer = d } }

// WithOpTimeout sets the per-operation timeout applied when a Sign/GenerateKey is
// reached through the context-less crypto interface (CODE-002). A non-positive
// value disables the floor; it does not affect calls made through the
// ContextSigner path, where the caller's deadline governs.
func WithOpTimeout(d time.Duration) Option { return func(b *Backend) { b.opTimeout = d } }

// New returns an Azure Key Vault backend for vaultURL (e.g. https://my-vault.vault.azure.net),
// authenticating with creds.
func New(vaultURL string, creds Credentials, opts ...Option) *Backend {
	b, err := NewSecure(vaultURL, creds, opts...)
	if err == nil {
		return b
	}
	b = &Backend{
		vaultURL:  strings.TrimRight(vaultURL, "/"),
		doer:      netsec.SafeClient(defaultOpTimeout),
		opTimeout: defaultOpTimeout,
		initErr:   err,
	}
	b.endpoint = b.vaultURL
	for _, o := range opts {
		o(b)
	}
	return b
}

// NewSecure retains the Entra bearer only in locked, non-dumpable memory.
// Production signer composition uses this constructor and propagates failures.
func NewSecure(vaultURL string, creds Credentials, opts ...Option) (*Backend, error) {
	if (len(creds.BearerToken) == 0) == (creds.TokenSource == nil) {
		return nil, fmt.Errorf("azure-key-vault: exactly one of a bearer token or a workload identity token source is required")
	}
	b := &Backend{
		vaultURL: strings.TrimRight(vaultURL, "/"), tokens: creds.TokenSource,
		doer: netsec.SafeClient(defaultOpTimeout), opTimeout: defaultOpTimeout,
	}
	if creds.TokenSource == nil {
		token, err := secret.NewFrom(creds.BearerToken)
		if err != nil {
			return nil, fmt.Errorf("azure-key-vault: protect bearer token: %w", err)
		}
		b.token = token
	}
	b.endpoint = b.vaultURL
	for _, o := range opts {
		o(b)
	}
	return b, nil
}

// Destroy erases the short-lived Entra bearer and drops idle sockets.
func (b *Backend) Destroy() {
	if b == nil {
		return
	}
	if b.token != nil {
		b.token.Destroy()
		b.token = nil
	}
	if client, ok := b.doer.(*http.Client); ok {
		client.CloseIdleConnections()
	}
}

// opContext derives the context a single network operation runs under when the
// caller did not provide a deadline (the interface-forced background path); a
// caller-supplied deadline (the ContextSigner path) is left untouched.
func (b *Backend) opContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if b.opTimeout <= 0 {
		return ctx, func() {}
	}
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, b.opTimeout)
}

// Name identifies the backend.
func (b *Backend) Name() string { return "azure-key-vault" }

// GenerateKey creates an asymmetric signing key in the vault and returns a Signer for it.
// It is the context-less entry point; it applies the backend's per-operation timeout
// floor so a wedged vault cannot hang the caller (CODE-002). Callers holding a context
// should prefer GenerateKeyContext.
func (b *Backend) GenerateKey(alg crypto.Algorithm) (crypto.Signer, error) {
	return b.GenerateKeyContext(context.Background(), alg)
}

// GenerateKeyContext is the context-bearing key generation (crypto.ContextKeyGenerator):
// the caller's context bounds and can cancel every vault round-trip the generation makes.
func (b *Backend) GenerateKeyContext(ctx context.Context, alg crypto.Algorithm) (crypto.Signer, error) {
	body, err := b.createBody(alg)
	if err != nil {
		return nil, err
	}
	b.n++
	name := fmt.Sprintf("trstctl-key-%d", b.n)
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	var created keyResponse
	path := fmt.Sprintf("/keys/%s/create", name)
	if err := b.call(ctx, http.MethodPost, path, body, &created); err != nil {
		return nil, fmt.Errorf("azure-key-vault: create key: %w", err)
	}
	keyName, version, err := b.keyIdentity(created.Key.Kid, name, "")
	if err != nil {
		return nil, err
	}
	pub, err := b.publicKey(ctx, keyName, version, alg, created, "")
	if err != nil {
		return nil, err
	}
	return &kvSigner{b: b, name: keyName, version: version, alg: alg, pub: pub}, nil
}

// SignerForKey binds an existing Key Vault/Managed-HSM key version. It fetches
// the real public JWK, requires the sign operation, and returns a DigestSigner
// whose private-key operations go only to /keys/{name}/{version}/sign.
func (b *Backend) SignerForKey(ctx context.Context, name, version string) (crypto.DigestSigner, error) {
	if !validKeyComponent(name) || (version != "" && !validKeyComponent(version)) {
		return nil, fmt.Errorf("azure-key-vault: invalid key name or version")
	}
	var resource keyResponse
	if err := b.call(ctx, http.MethodGet, keyPath(name, version), nil, &resource); err != nil {
		return nil, fmt.Errorf("azure-key-vault: get existing key: %w", err)
	}
	if !containsString(resource.Key.KeyOps, "sign") {
		return nil, fmt.Errorf("azure-key-vault: key %q does not permit sign", name)
	}
	resolvedName, resolvedVersion, err := b.keyIdentity(resource.Key.Kid, name, version)
	if err != nil {
		return nil, err
	}
	pub, err := b.publicKey(ctx, resolvedName, resolvedVersion, "", resource, "")
	if err != nil {
		return nil, err
	}
	return &kvSigner{b: b, name: resolvedName, version: resolvedVersion, alg: pub.Algorithm, pub: pub}, nil
}

type keyResponse struct {
	Key keyJWK `json:"key"`
	// Tags are the key's resource tags; the lifecycle reads the tenant tag
	// back when it adopts a key it found by name (M0016).
	Tags map[string]string `json:"tags,omitempty"`
	// DER preserves compatibility with older private emulators. Real Azure
	// responses use the JWK fields above.
	DER string `json:"der,omitempty"`
}

type keyJWK struct {
	Kid    string   `json:"kid"`
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv,omitempty"`
	N      string   `json:"n,omitempty"`
	E      string   `json:"e,omitempty"`
	X      string   `json:"x,omitempty"`
	Y      string   `json:"y,omitempty"`
	KeyOps []string `json:"key_ops,omitempty"`
}

// publicKey resolves the real JWK (or the compatibility DER field). If a create
// response omitted public material, it fetches the key resource once.
func (b *Backend) publicKey(ctx context.Context, name, version string, expected crypto.Algorithm, resource keyResponse, tenant string) (crypto.PublicKey, error) {
	// Azure may omit tags. An explicit conflict on the original response
	// or the exact-version readback must stop the first custody challenge.
	checkTenant := func(r keyResponse) error {
		if tag, present := r.Tags[tenantTagKey]; tenant != "" && present && tag != tenant {
			return fmt.Errorf("azure-key-vault: key response carries a conflicting tenant tag")
		}
		return nil
	}
	if err := checkTenant(resource); err != nil {
		return crypto.PublicKey{}, err
	}
	managed, err := b.managedHSM()
	if err != nil {
		return crypto.PublicKey{}, err
	}
	if resource.Key.Kty == "" && (managed || resource.DER == "") {
		// Do not retain the create response's ID if the GET omits its own.
		resource = keyResponse{}
		if err := b.call(ctx, http.MethodGet, keyPath(name, version), nil, &resource); err != nil {
			return crypto.PublicKey{}, fmt.Errorf("azure-key-vault: get public key: %w", err)
		}
		if _, _, err := b.keyIdentity(resource.Key.Kid, name, version); err != nil {
			return crypto.PublicKey{}, err
		}
		if err := checkTenant(resource); err != nil {
			return crypto.PublicKey{}, err
		}
	}
	// A signature proves possession, not where a key is stored. Require
	// Azure's protected key type on a Managed HSM and use that same JWK
	// for the public key. A compatibility DER field cannot establish this.
	if managed {
		switch strings.ToUpper(resource.Key.Kty) {
		case "RSA-HSM", "EC-HSM":
		default:
			return crypto.PublicKey{}, fmt.Errorf("azure-key-vault: Managed HSM requires an RSA-HSM or EC-HSM public key")
		}
	} else if resource.DER != "" {
		der, err := base64.StdEncoding.DecodeString(resource.DER)
		if err != nil {
			return crypto.PublicKey{}, fmt.Errorf("azure-key-vault: decode compatibility public key: %w", err)
		}
		return crypto.PublicKey{Algorithm: expected, DER: der}, nil
	}
	decode := func(label, value string) ([]byte, error) {
		if value == "" {
			return nil, nil
		}
		decoded, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("azure-key-vault: decode JWK %s: %w", label, err)
		}
		return decoded, nil
	}
	n, err := decode("n", resource.Key.N)
	if err != nil {
		return crypto.PublicKey{}, err
	}
	e, err := decode("e", resource.Key.E)
	if err != nil {
		return crypto.PublicKey{}, err
	}
	x, err := decode("x", resource.Key.X)
	if err != nil {
		return crypto.PublicKey{}, err
	}
	y, err := decode("y", resource.Key.Y)
	if err != nil {
		return crypto.PublicKey{}, err
	}
	pub, err := crypto.PublicKeyFromJWK(crypto.JSONWebKey{
		KeyType: resource.Key.Kty, Curve: resource.Key.Crv, N: n, E: e, X: x, Y: y,
	})
	if err != nil {
		return crypto.PublicKey{}, fmt.Errorf("azure-key-vault: public JWK: %w", err)
	}
	if expected != "" && pub.Algorithm != expected {
		return crypto.PublicKey{}, fmt.Errorf("azure-key-vault: created key algorithm %q differs from requested %q", pub.Algorithm, expected)
	}
	return pub, nil
}

// kvSigner signs a digest via the Key Vault /sign API; the key never leaves the vault.
type kvSigner struct {
	b       *Backend
	name    string
	version string
	alg     crypto.Algorithm
	pub     crypto.PublicKey
}

func (s *kvSigner) Public() crypto.PublicKey    { return s.pub }
func (s *kvSigner) Algorithm() crypto.Algorithm { return s.alg }

// Sign is the context-less entry point; it applies the backend's per-operation
// timeout floor so a wedged vault cannot hang the caller (CODE-002). Callers
// holding a context should prefer SignContext.
func (s *kvSigner) Sign(message []byte, opts crypto.SignOptions) ([]byte, error) {
	return s.SignContext(context.Background(), message, opts)
}

// SignContext is the context-bearing signing operation (crypto.ContextSigner): the
// caller's context bounds and can cancel the remote Key Vault /sign call.
func (s *kvSigner) SignContext(ctx context.Context, message []byte, opts crypto.SignOptions) ([]byte, error) {
	digest, err := crypto.Digest(hashOf(opts), message)
	if err != nil {
		return nil, err
	}
	return s.signDigestContext(ctx, digest, opts)
}

// SignDigest implements the canonical X.509/HSM signing contract without
// hashing the digest a second time.
func (s *kvSigner) SignDigest(digest []byte, opts crypto.SignOptions) ([]byte, error) {
	return s.signDigestContext(context.Background(), digest, opts)
}

func (s *kvSigner) signDigestContext(ctx context.Context, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	joseAlg, err := signingAlgorithm(s.alg, opts)
	if err != nil {
		return nil, err
	}
	// Key Vault uses base64url (no padding) for both the digest value and the signature.
	body, err := json.Marshal(map[string]string{
		"alg":   joseAlg,
		"value": base64.RawURLEncoding.EncodeToString(digest),
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := s.b.opContext(ctx)
	defer cancel()
	var out struct {
		Kid   string `json:"kid"`
		Value string `json:"value"`
	}
	path := keyPath(s.name, s.version) + "/sign"
	if err := s.b.call(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, fmt.Errorf("azure-key-vault: sign: %w", err)
	}
	if _, _, err := s.b.keyIdentity(out.Kid, s.name, s.version); err != nil {
		return nil, fmt.Errorf("azure-key-vault: signature answered for another key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(out.Value)
	if err != nil {
		return nil, fmt.Errorf("azure-key-vault: decode signature: %w", err)
	}
	switch s.alg {
	case crypto.ECDSAP256, crypto.ECDSAP384, crypto.ECDSAP521:
		return crypto.NormalizeECDSASignature(s.alg, sig)
	default:
		return sig, nil
	}
}

// call performs a bearer-authenticated Key Vault REST request and decodes the JSON response.
// The api-version query parameter is appended to every request. The provider-specific
// parts (URL + api-version, the Bearer/Accept headers) stay here; the shared round-trip —
// bounded read, non-2xx normalization, JSON decode — is internal/cloudhttp (CODE-006). The
// per-op timeout is already applied by the caller via withTimeout(ctx) (CODE-002).
func (b *Backend) call(ctx context.Context, method, path string, body []byte, out any) error {
	if b.initErr != nil || (b.token == nil && b.tokens == nil) {
		return fmt.Errorf("azure-key-vault: credentials unavailable: %w", b.initErr)
	}
	u := b.endpoint + path + "?api-version=" + apiVersion
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	// Bearer auth: the AAD access token authenticates every request. A workload identity
	// source mints (or reuses, until shortly before expiry) the token for this request.
	if b.tokens != nil {
		token, wipe, err := b.tokens.Token(ctx)
		if wipe == nil {
			wipe = func() {}
		}
		if err != nil {
			wipe()
			return fmt.Errorf("azure-key-vault: workload identity token: %w", err)
		}
		req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", token))
		wipe()
	} else {
		req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", b.token.Bytes()))
	}
	if err := cloudhttp.JSON(b.doer, req, out); err != nil {
		return fmt.Errorf("azure-key-vault: %w", err)
	}
	return nil
}

// keyPath returns the data-plane path for a specific key version, or the unversioned key path
// when version is empty.
func keyPath(name, version string) string {
	if version == "" {
		return "/keys/" + name
	}
	return "/keys/" + name + "/" + version
}

var keyComponentPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,127}$`)

func validKeyComponent(value string) bool { return keyComponentPattern.MatchString(value) }

func containsString(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), want) {
			return true
		}
	}
	return false
}

// Compare HTTPS object IDs with or without the default port. Keep
// every other port and the original path literal. Do not URL-decode
// path separators or normalize dot segments into a different resource.
func vaultObjectID(raw string) string {
	const https = "https://"
	if len(raw) < len(https) || !strings.EqualFold(raw[:len(https)], https) {
		return raw
	}
	authority, path, hasPath := strings.Cut(raw[len(https):], "/")
	if !strings.HasSuffix(authority, ":443") || strings.Contains(strings.TrimSuffix(authority, ":443"), ":") {
		return raw
	}
	canonical := https + strings.TrimSuffix(authority, ":443")
	if hasPath {
		canonical += "/" + path
	}
	return canonical
}

// A key ID includes its vault, name and immutable version. Azure compares
// identifiers case-insensitively. A proxy endpoint never changes the ID.
func (b *Backend) keyIdentity(kid, expectedName, expectedVersion string) (string, string, error) {
	// A versioned GET can omit its optional response ID. Creation and
	// unversioned resolution must return enough information to pin the key.
	if kid == "" && validKeyComponent(expectedName) && validKeyComponent(expectedVersion) {
		return expectedName, expectedVersion, nil
	}
	prefix := vaultObjectID(b.vaultURL) + "/keys/"
	kid = vaultObjectID(kid)
	if strings.ContainsAny(kid, "@?#%") || len(kid) <= len(prefix) || !strings.EqualFold(kid[:len(prefix)], prefix) {
		return "", "", fmt.Errorf("azure-key-vault: expected a key in the configured vault")
	}
	name, version, _ := strings.Cut(kid[len(prefix):], "/")
	if !validKeyComponent(name) || !validKeyComponent(version) ||
		(expectedName != "" && !strings.EqualFold(name, expectedName)) ||
		(expectedVersion != "" && !strings.EqualFold(version, expectedVersion)) {
		return "", "", fmt.Errorf("azure-key-vault: key identity does not match the expected vault, name and version")
	}
	return name, version, nil
}

// keyNameAndVersion extracts the key name and version from a Key Vault key identifier
// (https://<vault>/keys/<name>/<version>). It falls back to the requested name and an empty
// version when the identifier is absent or unparseable.
func keyNameAndVersion(kid, fallbackName string) (name, version string) {
	name, version = fallbackName, ""
	if kid == "" {
		return name, version
	}
	parts := strings.Split(strings.Trim(kid, "/"), "/")
	for i, p := range parts {
		if p == "keys" && i+1 < len(parts) {
			name = parts[i+1]
			if i+2 < len(parts) {
				version = parts[i+2]
			}
			break
		}
	}
	return name, version
}

func hashOf(opts crypto.SignOptions) crypto.Hash {
	if opts.Hash == "" {
		return crypto.SHA256
	}
	return opts.Hash
}

// The configured vault identifies the protection model even when an
// endpoint override routes traffic through a private gateway.
func (b *Backend) managedHSM() (bool, error) {
	vault, err := url.Parse(b.vaultURL)
	if err != nil {
		return false, fmt.Errorf("azure-key-vault: invalid vault URL")
	}
	return strings.Contains(strings.ToLower(vault.Hostname()), ".managedhsm."), nil
}

func (b *Backend) createBody(alg crypto.Algorithm) ([]byte, error) {
	managed, err := b.managedHSM()
	if err != nil {
		return nil, err
	}
	suffix := ""
	if managed {
		suffix = "-HSM"
	}
	switch alg {
	case crypto.RSA2048:
		return json.Marshal(map[string]any{"kty": "RSA" + suffix, "key_size": 2048})
	case crypto.RSA3072:
		return json.Marshal(map[string]any{"kty": "RSA" + suffix, "key_size": 3072})
	case crypto.RSA4096:
		return json.Marshal(map[string]any{"kty": "RSA" + suffix, "key_size": 4096})
	case crypto.ECDSAP256:
		return json.Marshal(map[string]any{"kty": "EC" + suffix, "crv": "P-256"})
	case crypto.ECDSAP384:
		return json.Marshal(map[string]any{"kty": "EC" + suffix, "crv": "P-384"})
	case crypto.ECDSAP521:
		return json.Marshal(map[string]any{"kty": "EC" + suffix, "crv": "P-521"})
	default:
		return nil, fmt.Errorf("azure-key-vault: unsupported algorithm %q", alg)
	}
}

// signingAlgorithm maps a trstctl algorithm + options to the JOSE algorithm Key Vault names.
// Key Vault's RSA /sign uses PKCS#1 v1.5 (RSnnn) or PSS (PSnnn); ECDSA uses ESnnn.
func signingAlgorithm(alg crypto.Algorithm, opts crypto.SignOptions) (string, error) {
	suffix := map[crypto.Hash]string{crypto.SHA256: "256", crypto.SHA384: "384", crypto.SHA512: "512"}[hashOf(opts)]
	if suffix == "" {
		return "", fmt.Errorf("azure-key-vault: unsupported hash %q", opts.Hash)
	}
	switch alg {
	case crypto.RSA2048, crypto.RSA3072, crypto.RSA4096:
		if opts.RSAPadding == crypto.RSAPSS {
			return "PS" + suffix, nil
		}
		return "RS" + suffix, nil
	case crypto.ECDSAP256, crypto.ECDSAP384, crypto.ECDSAP521:
		return "ES" + suffix, nil
	default:
		return "", fmt.Errorf("azure-key-vault: unsupported algorithm %q", alg)
	}
}
