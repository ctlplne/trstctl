// SPDX-License-Identifier: BUSL-1.1

// Package acmekey builds ACME clients inside the AN-3 crypto boundary (a
// subpackage of internal/crypto). The shipped client adapts an isolated-process
// DigestSigner to the crypto.Signer contract required by x/crypto/acme, so the
// control plane sees only the account public key and signatures. Legacy local
// constructors remain for protocol tests and embedded ACME-server fixtures.
//
// It also wraps the golang.org/x/crypto/acme order-driving flow behind a Driver
// with neutral (non-acme.*) types, so the Let's Encrypt CA plugin can run an ACME
// order without importing golang.org/x/crypto/acme itself. AN-3 forbids stdlib
// crypto/* outside this boundary and — to keep the contract whole — third-party
// crypto modules (golang.org/x/crypto, github.com/cloudflare/circl) too; routing
// the ACME client and its order flow through here keeps the only third-party-crypto
// import for issuance inside the boundary (CRYPTO-002).
package acmekey

import (
	"context"
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/acme"

	boundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// NewClient returns an ACME client for the directory at directoryURL, with a
// freshly generated ECDSA P-256 account key. It exists only as an RFC 8555 test
// client for trstctl's own ACME server; a repository guard forbids production
// callers. Upstream-CA production code uses NewDriverWithDigestSigner.
func NewClient(directoryURL string) (*acme.Client, error) {
	return newLocalClientWithHTTPClient(directoryURL, nil)
}

func newLocalClientWithHTTPClient(directoryURL string, httpClient *http.Client) (*acme.Client, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &acme.Client{Key: key, HTTPClient: httpClient, DirectoryURL: directoryURL}, nil
}

// NewClientWithDigestSigner builds an ACME client whose account key is only a
// public-key plus remote digest-signing handle. The private key operation stays
// behind the AN-4 signing-service transport; this process never receives an
// ECDSA private scalar. The adapter itself lives in the crypto boundary because
// golang.org/x/crypto/acme requires the standard-library crypto.Signer shape.
func NewClientWithDigestSigner(directoryURL string, httpClient *http.Client, signer boundary.DigestSigner) (*acme.Client, error) {
	key, err := newDigestSignerAdapter(signer)
	if err != nil {
		return nil, err
	}
	return &acme.Client{Key: key, HTTPClient: httpClient, DirectoryURL: directoryURL}, nil
}

type digestSignerAdapter struct {
	signer boundary.DigestSigner
	public stdcrypto.PublicKey
}

var _ stdcrypto.Signer = (*digestSignerAdapter)(nil)

func newDigestSignerAdapter(signer boundary.DigestSigner) (*digestSignerAdapter, error) {
	if signer == nil {
		return nil, fmt.Errorf("acmekey: remote account signer is required")
	}
	if signer.Algorithm() != boundary.ECDSAP256 {
		return nil, fmt.Errorf("acmekey: remote account signer must use ECDSA-P256")
	}
	public, err := x509.ParsePKIXPublicKey(signer.Public().DER)
	if err != nil {
		return nil, fmt.Errorf("acmekey: parse remote account public key: %w", err)
	}
	ecdsaPublic, ok := public.(*ecdsa.PublicKey)
	if !ok || ecdsaPublic.Curve != elliptic.P256() {
		return nil, fmt.Errorf("acmekey: remote account public key is not ECDSA-P256")
	}
	return &digestSignerAdapter{signer: signer, public: ecdsaPublic}, nil
}

func (s *digestSignerAdapter) Public() stdcrypto.PublicKey { return s.public }

func (s *digestSignerAdapter) Sign(_ io.Reader, digest []byte, opts stdcrypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != stdcrypto.SHA256 || len(digest) != stdcrypto.SHA256.Size() {
		return nil, fmt.Errorf("acmekey: ACME account signing requires one SHA-256 digest")
	}
	return s.signer.SignDigest(digest, boundary.SignOptions{Hash: boundary.SHA256})
}

// NewRSAClient returns an RFC 8555 test client with a freshly generated RSA
// account key (RS256 JWS). A repository guard forbids production callers.
func NewRSAClient(directoryURL string) (*acme.Client, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &acme.Client{Key: key, DirectoryURL: directoryURL}, nil
}

// ChallengeSolver provisions and removes the response for an ACME HTTP-01
// challenge. It is a neutral seam (no acme.* types), so an ACME CA plugin can
// supply one without importing golang.org/x/crypto/acme.
// Challenge types this driver can be asked to solve. Strings rather than an
// enum so the seam carries no acme.* type in either direction (AN-3).
const (
	ChallengeHTTP01 = "http-01"
	ChallengeDNS01  = "dns-01"
)

// ChallengeRequest is one challenge to solve.
//
// Identifier keeps its leading "*." for a wildcard: the solver strips it when
// building the record name, and a solver that never saw the wildcard could not
// enforce a wildcard policy.
type ChallengeRequest struct {
	TenantID   string
	Type       string
	Identifier string
	Token      string
	// KeyAuth is the key authorization. RFC 8555 §8.1 makes it independent of
	// challenge type: HTTP-01 serves it verbatim, DNS-01 publishes its
	// SHA-256/base64url digest. The digest is computed and cross-checked inside
	// this boundary before the raw value crosses the seam.
	KeyAuth string
	// IssuerDomainNames and AccountURI are set for dns-persist-01 (P1): the
	// standing record names one of the authority's issuer domain names and
	// this ACME account.
	IssuerDomainNames []string
	AccountURI        string
	// AccountHashPrefix and AccountKeyThumbprint are set for dns-persist-01
	// when the authority's directory advertises accountHashPrefix
	// (draft-ietf-acme-dns-persist-02, P1-ACCOUNTURI): the record then names
	// the account by its hashed accounturi, which needs the account key's
	// RFC 7638 thumbprint.
	AccountHashPrefix    string
	AccountKeyThumbprint string
}

// ChallengeSolver satisfies challenges on behalf of the client.
//
// Solve returns a retract function rather than a separate Cleanup, so the
// caller cannot forget which challenge it is retracting and cannot retract one
// that was never presented. The previous shape — Present/Cleanup keyed by
// domain and token — allowed both.
type ChallengeSolver interface {
	// SolvableChallenges names the types this deployment can actually satisfy,
	// most preferred first. It is a census, not a wish: naming a type nothing
	// can solve makes the driver select it and then fail.
	SolvableChallenges() []string
	// Solve satisfies the challenge and returns a retract to undo it.
	Solve(ctx context.Context, req ChallengeRequest) (retract func(context.Context) error, err error)
}

// DVOutcome is one authorization's result, reported for observability.
type DVOutcome struct {
	Identifier    string
	ChallengeType string
	// Reused is true when the authority already considered the identifier
	// authorized and no challenge was solved. It is the number that matters as
	// validation-reuse windows compress: an install whose authorizations are
	// all reused has not proven it can still validate.
	Reused    bool
	ExpiresAt time.Time
}

// OrderRequest is one upstream order.
//
// A struct rather than positional arguments because the tenant had to be added
// and a positional parameter is exactly the kind of thing a caller drops — as
// the Let's Encrypt plugin did, discarding req.TenantID entirely before this.
type OrderRequest struct {
	TenantID string
	DNSNames []string
	CSR      []byte
	// BeforeFinalize, when set, runs right before the request that can create
	// the certificate. Its error stops the order there.
	BeforeFinalize func(context.Context) error
}

// DVObserver receives every authorization outcome, including reused ones.
type DVObserver interface {
	ObserveAuthorization(ctx context.Context, tenantID string, out DVOutcome)
}

// ErrSolverNotConfigured is returned when a challenge must be solved and no
// solver was supplied. It fails closed: the previous behavior substituted a
// no-op solver, which turned "this deployment cannot validate" into "validation
// silently did nothing".
var ErrSolverNotConfigured = errors.New("acmekey: no challenge solver is configured for this authority")

// ErrNoSolvableChallenge is returned when the authority offers no challenge
// type this deployment can satisfy.
var ErrNoSolvableChallenge = errors.New("acmekey: the authority offers no challenge this deployment can solve")

// ErrAuthorizationRefused is returned when the authority looked for the proof
// and ended the authorization as invalid. Public authorities limit how often
// that may happen.
var ErrAuthorizationRefused = errors.New("acmekey: the authority did not accept the proof")

// authorityWait bounds how long one authorization, or the end of an order, is
// waited for at the authority. The caller's own deadline may be hours, to give
// DNS time to show the record.
const authorityWait = 5 * time.Minute

// ProblemDetail returns the sentence of the authority's problem document in
// err and its HTTP status, or "" when err carries none. The text comes from the
// authority: clean it before it is kept or shown.
func ProblemDetail(err error) (int, string) {
	var problem *acme.Error
	if errors.As(err, &problem) {
		return problem.StatusCode, problem.Detail
	}
	var order *acme.OrderError
	if errors.As(err, &order) && order.Problem != nil {
		return order.Problem.StatusCode, order.Problem.Detail
	}
	return 0, ""
}

const (
	// longestInCallWait is the longest Retry-After a call sits out. A longer one
	// ends the attempt, which comes back when the authority asked.
	longestInCallWait = 10 * time.Second
	// comeBackUnsaid is used when a rate limit names no time, and longestComeBack
	// caps one that does.
	comeBackUnsaid  = 10 * time.Minute
	longestComeBack = 24 * time.Hour
)

// retryBackoff keeps the client's own retries short. The library's default
// sleeps for whatever Retry-After says, inside the call.
func retryBackoff(n int, _ *http.Request, resp *http.Response) time.Duration {
	if wait, ok := retryAfterOf(resp.Header); ok {
		if wait > longestInCallWait {
			return 0
		}
		return max(wait, time.Second)
	}
	// A refused nonce is asked again at once, a few times more than a server
	// fault is.
	limit := 3
	if resp.StatusCode == http.StatusBadRequest {
		limit = 10
	}
	if n > limit {
		return 0
	}
	return min(time.Duration(n)*200*time.Millisecond, time.Second)
}

func retryAfterOf(header http.Header) (time.Duration, bool) {
	value := strings.TrimSpace(header.Get("Retry-After"))
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(value); err == nil {
		return time.Duration(seconds) * time.Second, true
	}
	if at, err := http.ParseTime(value); err == nil {
		return time.Until(at), true
	}
	return 0, false
}

// ComeBackLater reports an authority's request to be asked again later: how
// long to wait, and what it said. The text comes from the authority: clean it
// before it is kept or shown.
func ComeBackLater(err error) (time.Duration, string, bool) {
	var problem *acme.Error
	if !errors.As(err, &problem) || problem.StatusCode != http.StatusTooManyRequests && problem.StatusCode != http.StatusServiceUnavailable {
		return 0, "", false
	}
	wait, named := retryAfterOf(problem.Header)
	if !named {
		if problem.StatusCode != http.StatusTooManyRequests {
			return 0, "", false
		}
		wait = comeBackUnsaid
	}
	return min(max(wait, longestInCallWait), longestComeBack), problem.Detail, true
}

// ValidationProblem returns what the authority said about a proof it looked for
// and did not accept, or "". The text comes from the authority: clean it before
// it is kept or shown.
func ValidationProblem(err error) string {
	var refused *acme.AuthorizationError
	if !errors.As(err, &refused) {
		return ""
	}
	for _, one := range refused.Errors {
		var problem *acme.Error
		if errors.As(one, &problem) && problem.Detail != "" {
			return problem.Detail
		}
	}
	return ""
}

// Check reads the directory and asks the authority for this account, without
// registering one or placing an order. registered is false for a key that the
// authority does not know yet; the first order registers it.
func (d *Driver) Check(ctx context.Context) (registered bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, authorityWait)
	defer cancel()
	if _, err := d.client.Discover(ctx); err != nil {
		return false, fmt.Errorf("acmekey: read directory: %w", err)
	}
	if _, err := d.client.GetReg(ctx, ""); err != nil {
		if errors.Is(err, acme.ErrNoAccount) {
			return false, nil
		}
		return false, fmt.Errorf("acmekey: look up account: %w", err)
	}
	return true, nil
}

// Driver runs an ACME (RFC 8555) order to completion behind the crypto boundary.
// It wraps golang.org/x/crypto/acme so that callers (the Let's Encrypt CA plugin)
// drive an order using only neutral types — keeping the third-party ACME/crypto
// import inside internal/crypto (AN-3, CRYPTO-002).
type Driver struct {
	client   *acme.Client
	solver   ChallengeSolver
	observer DVObserver
	// eab is the External Account Binding (RFC 8555 §7.3.4) presented at
	// registration when the authority pre-authorizes accounts out of band
	// (A177). The MAC key is this driver's own copy and is wiped on Destroy.
	eab *acme.ExternalAccountBinding
	// profile is the draft-ietf-acme-profiles profile requested on every
	// order (A56); empty lets the authority choose.
	profile string
	// persist reads the issuer domain names an authority names for
	// dns-persist-01 (P1).
	persist *persistCapture
}

// WithExternalAccountBinding attaches the external account binding the
// authority issued: the public key id and the HMAC key. The key is copied, so
// the caller may wipe its own buffer; the driver wipes the copy on Destroy and
// never logs or returns it.
func (d *Driver) WithExternalAccountBinding(keyID string, hmacKey []byte) *Driver {
	if d == nil {
		return nil
	}
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || len(hmacKey) == 0 {
		d.eab = nil
		return d
	}
	d.eab = &acme.ExternalAccountBinding{KID: keyID, Key: append([]byte(nil), hmacKey...)}
	return d
}

// ExternalAccountBound reports whether registration presents an external
// account binding. It exposes the key id only.
func (d *Driver) ExternalAccountBound() (string, bool) {
	if d == nil || d.eab == nil {
		return "", false
	}
	return d.eab.KID, true
}

func (d *Driver) registrationAccount() *acme.Account {
	acct := &acme.Account{}
	if d.eab != nil {
		acct.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: d.eab.KID, Key: d.eab.Key}
	}
	return acct
}

// WithObserver attaches a DV observer. Separate from construction because the
// observer needs the store, which is assembled after the CA factories.
func (d *Driver) WithObserver(o DVObserver) *Driver {
	if d != nil {
		d.observer = o
	}
	return d
}

// newLocalDriverWithHTTPClient is a package-private protocol-test fixture. The
// shipped upstream-CA path cannot call it.
func newLocalDriverWithHTTPClient(directoryURL string, solver ChallengeSolver, httpClient *http.Client) (*Driver, error) {
	client, err := newLocalClientWithHTTPClient(directoryURL, httpClient)
	if err != nil {
		return nil, err
	}
	// A nil solver is STORED as nil and fails closed at the point of use. The
	// previous code substituted a no-op here, which is why an authority
	// offering a real challenge appeared to validate: nothing was presented,
	// the challenge was accepted, and the wait succeeded only because the
	// fixture pre-authorized the order.
	capture := &persistCapture{names: map[string][]string{}}
	client.HTTPClient = capture.wrap(watchingFinalize(client.HTTPClient))
	client.RetryBackoff = retryBackoff
	return &Driver{client: client, solver: solver, persist: capture}, nil
}

// NewDriverWithDigestSigner is the production AN-4 constructor. It drives the
// same x/crypto/acme state machine and exact JWS encoding as NewDriver, but every
// account signature crosses a boundary.DigestSigner instead of using a private
// key in this process.
func NewDriverWithDigestSigner(directoryURL string, solver ChallengeSolver, httpClient *http.Client, signer boundary.DigestSigner) (*Driver, error) {
	client, err := NewClientWithDigestSigner(directoryURL, httpClient, signer)
	if err != nil {
		return nil, err
	}
	// A nil solver is STORED as nil and fails closed at the point of use. The
	// previous code substituted a no-op here, which is why an authority
	// offering a real challenge appeared to validate: nothing was presented,
	// the challenge was accepted, and the wait succeeded only because the
	// fixture pre-authorized the order.
	capture := &persistCapture{names: map[string][]string{}}
	client.HTTPClient = capture.wrap(watchingFinalize(client.HTTPClient))
	client.RetryBackoff = retryBackoff
	return &Driver{client: client, solver: solver, persist: capture}, nil
}

// Destroy makes the driver fail closed and drops its account-key adapter. A
// locally generated test key is explicitly zeroed; a remote adapter contains no
// private scalar and is simply released while the signer retains account custody.
func (d *Driver) Destroy() {
	if d == nil || d.client == nil {
		return
	}
	key, _ := d.client.Key.(*ecdsa.PrivateKey)
	d.client.Key = nil
	d.client = nil
	boundary.WipeECDSAPrivateKey(key)
	if d.eab != nil {
		secret.Wipe(d.eab.Key)
		d.eab = nil
	}
}

// ErrIssuanceNotSubmitted proves this invocation stopped before calling the
// ACME finalize operation. Account/order/DNS preparation may have performed I/O,
// but no CSR was submitted for certificate signing. Never infer this from a
// timeout or an upstream error string after entering finalization (RFC8555 7.4).
var ErrIssuanceNotSubmitted = errors.New("acmekey: certificate finalization was not submitted")

// IssueChain registers the account, authorizes an order for dnsNames (solving any
// pending HTTP-01 challenges via the solver), finalizes it with csr, and returns
// the issued certificate chain as DER blocks (leaf first). The caller PEM-encodes
// the result; no acme.* type crosses this boundary.
func (d *Driver) IssueChain(ctx context.Context, req OrderRequest) (chain [][]byte, resultErr error) {
	finalizationStarted := false
	defer func() {
		if resultErr != nil && !finalizationStarted {
			resultErr = fmt.Errorf("%w: %w", ErrIssuanceNotSubmitted, resultErr)
		}
	}()
	if d == nil || d.client == nil {
		return nil, fmt.Errorf("acmekey: driver is destroyed")
	}
	// The tenant travels with the order because the solver needs it to select
	// a provider config under RLS (AN-1). It comes from the authenticated
	// principal upstream of here and is never a request field the caller
	// chooses; rejecting an empty one keeps a solver from ever running
	// unscoped.
	if strings.TrimSpace(req.TenantID) == "" {
		return nil, errors.New("acmekey: an order needs the tenant it is issued for")
	}
	dnsNames, csr := req.DNSNames, req.CSR
	// RFC 8555 returns the existing account when this key is already known and
	// x/crypto/acme surfaces that successful lookup as ErrAccountAlreadyExists.
	// Reusing one long-lived signer-backed account is the normal second-order and
	// retry path, not an issuance failure. Register still populates Client.KID
	// before returning this sentinel, so continuing is both safe and required.
	if err := d.register(ctx); err != nil {
		return nil, fmt.Errorf("acmekey: register: %w", err)
	}
	order, err := d.authorizeOrder(ctx, dnsNames)
	if err != nil {
		return nil, fmt.Errorf("acmekey: authorize order: %w", err)
	}
	// Keep the URL from the create-order Location header. Poll responses are
	// not required to repeat Location, and x/crypto therefore returns a fresh
	// Order with an empty URI after WaitOrder. This stable handle is also what
	// lets us reconcile an ambiguous finalize without creating another order.
	orderURL := order.URI
	if order.Status != acme.StatusReady && order.Status != acme.StatusPending {
		return nil, errors.New("acmekey: no pending or ready order for issuance")
	}
	if order.Status != acme.StatusReady {
		if err := d.fulfill(ctx, req.TenantID, order, dnsNames); err != nil {
			return nil, err
		}
		waitCtx, cancel := context.WithTimeout(ctx, authorityWait)
		defer cancel()
		if order, err = d.client.WaitOrder(waitCtx, orderURL); err != nil {
			return nil, fmt.Errorf("acmekey: wait order: %w", err)
		}
	} else {
		// A ready order means the authority reused EVERY authorization: no
		// challenge will be solved, and fulfill — which is where reuse used to
		// be recorded — never runs.
		//
		// That left the staleness surface blind in exactly the population it
		// exists for. An install whose validation path broke months ago keeps
		// getting ready orders and issuing happily; it is the one that finds
		// out for every identifier at once when the window closes. Recording
		// nothing for it meant the console showed an empty panel, which reads
		// as "no problems" and is the opposite of the truth.
		d.observeReusedOrder(ctx, req.TenantID, order, dnsNames)
	}
	if d.profile != "" && string(order.Profile) != d.profile {
		return nil, ErrProfileNotConfirmed
	}
	if req.BeforeFinalize != nil {
		if err := req.BeforeFinalize(ctx); err != nil {
			return nil, fmt.Errorf("acmekey: finalize: %w", err)
		}
	}
	finalizationStarted = true
	ctx, cancel := context.WithTimeout(ctx, authorityWait)
	defer cancel()
	ctx, finalize := watchFinalize(ctx, order.FinalizeURL)
	der, _, err := d.client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err == nil {
		return der, nil
	}

	// Finalize is a mutation: an error after sending it is ambiguous. In
	// particular, some ACME authorities answer an accepted asynchronous
	// finalize without a Location header. x/crypto/acme then cannot poll the
	// response order, even though the authority may already have minted the
	// certificate. Never create or finalize a replacement here. Reconcile the
	// original order URL returned by AuthorizeOrder and fetch its certificate
	// if the authority says that exact order is valid.
	finalizeErr := err
	reconciled, reconcileErr := d.client.WaitOrder(ctx, orderURL)
	if reconcileErr != nil || reconciled == nil || reconciled.Status != acme.StatusValid || reconciled.CertURL == "" {
		// The authority's own refusal of every finalize request says that no
		// certificate was made; anything else leaves it open.
		issuing := reconciled != nil && (reconciled.Status == acme.StatusProcessing || reconciled.Status == acme.StatusValid)
		if finalize.refused() && !issuing {
			finalizationStarted = false
		}
		return nil, fmt.Errorf("acmekey: finalize: %w", finalizeErr)
	}
	der, fetchErr := d.client.FetchCert(ctx, reconciled.CertURL, true)
	if fetchErr != nil {
		return nil, fmt.Errorf("acmekey: finalize: reconciled order certificate fetch failed: %w", fetchErr)
	}
	return der, nil
}

// register returns this account at the authority, creating it the first time.
func (d *Driver) register(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, authorityWait)
	defer cancel()
	_, err := d.client.Register(ctx, d.registrationAccount(), acme.AcceptTOS)
	if errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil
	}
	return err
}

// authorization reads one authorization of an order.
func (d *Driver) authorization(ctx context.Context, authzURL string) (*acme.Authorization, error) {
	ctx, cancel := context.WithTimeout(ctx, authorityWait)
	defer cancel()
	return d.client.GetAuthorization(ctx, authzURL)
}

// IsUnauthorized reports the authority's RFC 8555 unauthorized problem, such
// as a revocation it does not accept from this account.
func IsUnauthorized(err error) bool {
	var problem *acme.Error
	return errors.As(err, &problem) && problem.ProblemType == "urn:ietf:params:acme:error:unauthorized"
}

// AuthorizeIdentifiers obtains valid authorizations for exactly these DNS
// names for this account, solving their challenges as an issuance would, and
// never finalizes the order (N10). RFC 8555 §7.6 lets an account that holds
// authorizations for every identifier in a certificate revoke it, whichever
// account requested it — which is how trstctl revokes a certificate it found
// in Certificate Transparency but never issued.
func (d *Driver) AuthorizeIdentifiers(ctx context.Context, tenantID string, dnsNames []string) error {
	if d == nil || d.client == nil {
		return errors.New("acmekey: driver is destroyed")
	}
	if strings.TrimSpace(tenantID) == "" {
		return errors.New("acmekey: authorizations need the tenant they are obtained for")
	}
	if len(dnsNames) == 0 {
		return errors.New("acmekey: no identifiers to authorize")
	}
	if err := d.register(ctx); err != nil {
		return fmt.Errorf("acmekey: register: %w", err)
	}
	order, err := d.authorizeOrder(ctx, dnsNames)
	if err != nil {
		return fmt.Errorf("acmekey: authorize order: %w", err)
	}
	orderURL := order.URI
	if order.Status == acme.StatusReady || order.Status == acme.StatusValid {
		d.observeReusedOrder(ctx, tenantID, order, dnsNames)
		return nil
	}
	if order.Status != acme.StatusPending {
		return errors.New("acmekey: no pending order for authorization")
	}
	if err := d.fulfill(ctx, tenantID, order, dnsNames); err != nil {
		return err
	}
	waitCtx, cancel := context.WithTimeout(ctx, authorityWait)
	defer cancel()
	ready, err := d.client.WaitOrder(waitCtx, orderURL)
	if err != nil {
		return fmt.Errorf("acmekey: wait order: %w", err)
	}
	if ready.Status != acme.StatusReady && ready.Status != acme.StatusValid {
		return fmt.Errorf("acmekey: authorize order: the order is %s, not authorized", ready.Status)
	}
	return nil
}

// observeReusedOrder records every authorization of an already-ready order.
//
// Best-effort by design: this is reporting, and failing an issuance the
// authority has already approved because a follow-up read failed would trade a
// working certificate for a log line. A fetch that fails records nothing, which
// is honest — absence of an observation, not a fabricated one.
func (d *Driver) observeReusedOrder(ctx context.Context, tenantID string, order *acme.Order, requested []string) {
	if d.observer == nil {
		return
	}
	// C0407: only authorizations for the names this order asked for are
	// recorded; the authority's own list does not name the identifiers.
	asked := make(map[string]struct{}, len(requested))
	for _, name := range requested {
		asked[canonicalIdentifier(name)] = struct{}{}
	}
	if len(order.AuthzURLs) > len(asked) {
		return
	}
	for _, authzURL := range order.AuthzURLs {
		authz, err := d.authorization(ctx, authzURL)
		if err != nil || authz.Identifier.Type != "dns" || authz.Status != acme.StatusValid {
			continue
		}
		if _, ok := asked[canonicalIdentifier(identifierOf(authz))]; !ok {
			continue
		}
		d.observe(ctx, tenantID, DVOutcome{
			Identifier: identifierOf(authz), Reused: true, ExpiresAt: authz.Expires,
		})
	}
}

// fulfill solves the pending authorizations of an order via the configured
// HTTP-01 solver, then accepts each challenge and waits for it to validate.
//
// requested is the set of DNS names this order asked for. The authority
// chooses which authorizations it lists, and a solver publishes DNS records
// for the name an authorization carries, so an authorization for any other
// name is refused before a solver sees it.
func (d *Driver) fulfill(ctx context.Context, tenantID string, order *acme.Order, requested []string) error {
	asked := make(map[string]struct{}, len(requested))
	for _, name := range requested {
		asked[canonicalIdentifier(name)] = struct{}{}
	}
	if len(order.AuthzURLs) > len(asked) {
		return fmt.Errorf("acmekey: the authority listed %d authorizations for an order of %d names", len(order.AuthzURLs), len(asked))
	}
	for _, authzURL := range order.AuthzURLs {
		authz, err := d.authorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("acmekey: get authorization: %w", err)
		}
		if authz.Identifier.Type != "dns" {
			return errors.New("acmekey: expected a DNS authorization")
		}
		if authz.Status != acme.StatusValid && authz.Status != acme.StatusPending {
			return errors.New("acmekey: the authorization is neither pending nor valid")
		}
		if _, ok := asked[canonicalIdentifier(identifierOf(authz))]; !ok {
			return fmt.Errorf("acmekey: the authority listed an authorization for %q, which this order did not ask for",
				truncateForError(identifierOf(authz)))
		}
		if authz.Status == acme.StatusValid {
			// Already authorized: the authority is reusing a previous
			// validation. Reported rather than skipped silently — as reuse
			// windows compress, an install whose authorizations are all reused
			// has not demonstrated it can still validate, and the day the
			// window closes it discovers that all at once.
			d.observe(ctx, tenantID, DVOutcome{
				Identifier: identifierOf(authz), Reused: true, ExpiresAt: authz.Expires,
			})
			continue
		}
		if d.solver == nil {
			return ErrSolverNotConfigured
		}
		chal := selectChallenge(authz, d.solver.SolvableChallenges())
		if chal == nil {
			return fmt.Errorf("%w: authorization %s offers [%s], this deployment can solve [%s]",
				ErrNoSolvableChallenge, identifierOf(authz),
				strings.Join(offeredTypes(authz), ", "),
				strings.Join(d.solver.SolvableChallenges(), ", "))
		}
		// The key authorization is challenge-type independent (RFC 8555 §8.1).
		// x/crypto/acme names this HTTP01ChallengeResponse, which is
		// misleading: DNS-01 publishes its digest rather than the value
		// itself, but the value is the same.
		keyAuth, err := d.client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return err
		}
		if chal.Type == ChallengeDNS01 {
			// Cross-check the digest the solver will publish against the one
			// this library computes, INSIDE the boundary. That is what licenses
			// passing the raw key authorization across the seam: the solver can
			// hash it with the platform's own helper and cannot disagree
			// without this failing first.
			want, derr := d.client.DNS01ChallengeRecord(chal.Token)
			if derr != nil {
				return fmt.Errorf("acmekey: dns-01 record: %w", derr)
			}
			if got := boundary.SHA256Base64URL([]byte(keyAuth)); got != want {
				return errors.New("acmekey: dns-01 digest disagreement; refusing to publish a record " +
					"the authority will not accept")
			}
		}

		var issuerNames []string
		var accountURI, hashPrefix, thumbprint string
		if chal.Type == ChallengeDNSPersist01 {
			issuerNames, accountURI = d.persist.issuerDomainNames(chal.URI), string(d.client.KID)
			if len(issuerNames) == 0 || accountURI == "" {
				return fmt.Errorf("acmekey: dns-persist-01 for %s: the authority named no issuer domain name, "+
					"or the account URL is unknown", identifierOf(authz))
			}
			// The account URL is the authority's own Location header and ends up
			// in a public, standing DNS record. Only a plain URL at the
			// directory's own origin goes there.
			if err := accountURLAtDirectory(accountURI, d.client.DirectoryURL); err != nil {
				return fmt.Errorf("acmekey: dns-persist-01 for %s: %w", identifierOf(authz), err)
			}
			if hashPrefix = d.persist.accountHashPrefix(); hashPrefix != "" {
				var terr error
				if thumbprint, terr = acme.JWKThumbprint(d.client.Key.Public()); terr != nil {
					return fmt.Errorf("acmekey: dns-persist-01 account key thumbprint: %w", terr)
				}
			}
		}
		retract, err := d.solver.Solve(ctx, ChallengeRequest{
			TenantID: tenantID, Type: chal.Type, Identifier: identifierOf(authz),
			Token: chal.Token, KeyAuth: keyAuth,
			IssuerDomainNames: issuerNames, AccountURI: accountURI,
			AccountHashPrefix: hashPrefix, AccountKeyThumbprint: thumbprint,
		})
		if err != nil {
			return fmt.Errorf("acmekey: present %s challenge for %s: %w", chal.Type, identifierOf(authz), err)
		}
		// Retract on EVERY exit path, not only the happy one. The previous code
		// returned early on Accept or WaitAuthorization failure without
		// cleaning up and discarded the cleanup error entirely. Harmless for an
		// in-memory HTTP-01 file; for DNS it leaves a live public TXT record
		// with a validation token in it, indefinitely.
		//
		// WithoutCancel because the retraction must still run when the order
		// failed because ctx expired — that is exactly when a record is most
		// likely to be left behind.
		err = func() (err error) {
			defer func() {
				if retract == nil {
					return
				}
				if rerr := retract(context.WithoutCancel(ctx)); rerr != nil {
					err = errors.Join(err, fmt.Errorf("acmekey: retract %s challenge: %w", chal.Type, rerr))
				}
			}()
			waitCtx, cancel := context.WithTimeout(ctx, authorityWait)
			defer cancel()
			if _, aerr := d.client.Accept(waitCtx, chal); aerr != nil {
				return fmt.Errorf("acmekey: accept challenge: %w", aerr)
			}
			final, werr := d.client.WaitAuthorization(waitCtx, authzURL)
			if werr != nil {
				var refused *acme.AuthorizationError
				if errors.As(werr, &refused) {
					return fmt.Errorf("acmekey: wait authorization: %w: %w", ErrAuthorizationRefused, werr)
				}
				return fmt.Errorf("acmekey: wait authorization: %w", werr)
			}
			d.observe(ctx, tenantID, DVOutcome{
				Identifier: identifierOf(authz), ChallengeType: chal.Type,
				Reused: false, ExpiresAt: final.Expires,
			})
			return nil
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// selectChallenge picks the first offered challenge whose type this deployment
// can solve, in the solver's own order of preference.
func selectChallenge(authz *acme.Authorization, prefer []string) *acme.Challenge {
	for _, want := range prefer {
		for _, c := range authz.Challenges {
			if c.Type == want && c.Status == acme.StatusPending {
				return c
			}
		}
	}
	return nil
}

func offeredTypes(authz *acme.Authorization) []string {
	out := make([]string, 0, len(authz.Challenges))
	for _, c := range authz.Challenges {
		out = append(out, c.Type)
	}
	return out
}

// identifierOf returns the authorization's identifier, restoring the "*."
// prefix for a wildcard. x/crypto/acme reports the base name plus a Wildcard
// flag; a solver enforcing a wildcard policy needs to see the wildcard.
func canonicalIdentifier(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func truncateForError(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// accountURLAtDirectory reports whether accountURL is a plain URL at the
// directory's own scheme, host and port: no user info, query or fragment, and
// none of the characters that would end or reshape a DNS record parameter.
func accountURLAtDirectory(accountURL, directoryURL string) error {
	if len(accountURL) > 512 {
		return errors.New("the account URL is longer than 512 bytes")
	}
	for _, r := range accountURL {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune(";\"'`\\<>", r) {
			return errors.New("the account URL holds a character that is not allowed in a standing DNS record")
		}
	}
	account, err := url.Parse(accountURL)
	if err != nil {
		return errors.New("the account URL does not parse")
	}
	directory, err := url.Parse(directoryURL)
	if err != nil || directory.Host == "" {
		return errors.New("the directory URL does not parse")
	}
	if account.User != nil || account.RawQuery != "" || account.Fragment != "" || account.Opaque != "" {
		return errors.New("the account URL carries user info, a query or a fragment")
	}
	if !strings.EqualFold(account.Scheme, directory.Scheme) || !strings.EqualFold(account.Host, directory.Host) {
		return fmt.Errorf("the account URL is at %s://%s, not at the directory's own %s://%s",
			truncateForError(account.Scheme), truncateForError(account.Host), directory.Scheme, directory.Host)
	}
	return nil
}

func identifierOf(authz *acme.Authorization) string {
	if authz.Wildcard {
		return "*." + authz.Identifier.Value
	}
	return authz.Identifier.Value
}

func (d *Driver) observe(ctx context.Context, tenantID string, out DVOutcome) {
	if d.observer == nil {
		return
	}
	d.observer.ObserveAuthorization(ctx, tenantID, out)
}

// RevokeChain revokes a certificate through the ACME authority (epic R2,
// RFC 8555 §7.6).
//
// It lives here rather than in the issuer package for the same reason
// IssueChain does: the request is JWS-signed with the account key, and account
// keys stay behind the AN-3 boundary. The issuer package hands over the
// certificate and a reason and never touches a key.
//
// ACME identifies the certificate by its DER, not by serial — the protocol has
// no serial-based revocation — so the caller must supply the certificate
// itself. That is a real constraint on the operation, not an implementation
// choice: trstctl cannot revoke an ACME certificate it does not hold a copy of.
func (d *Driver) RevokeChain(ctx context.Context, certDER []byte, reason int) error {
	if d == nil || d.client == nil {
		return errors.New("acmekey: driver is destroyed")
	}
	if len(certDER) == 0 {
		return errors.New("acmekey: ACME revocation identifies the certificate by its bytes; none supplied")
	}
	// The account key authorizes the revocation. acme.CRLReasonUnspecified is
	// the protocol default when a caller supplies no meaningful reason; passing
	// a reason the authority rejects would fail the whole call, so an
	// out-of-range value is normalized rather than sent.
	crlReason := acme.CRLReasonCode(reason)
	if reason < 0 || reason > 10 {
		crlReason = acme.CRLReasonUnspecified
	}
	ctx, cancel := context.WithTimeout(ctx, authorityWait)
	defer cancel()
	if err := d.client.RevokeCert(ctx, nil, certDER, crlReason); err != nil {
		// The outbox may retry after the CA accepted revocation but before local
		// completion committed. RFC 8555's exact alreadyRevoked problem confirms
		// the requested terminal state; other 4xx failures are not success.
		var problem *acme.Error
		if errors.As(err, &problem) && problem.ProblemType == "urn:ietf:params:acme:error:alreadyRevoked" {
			return nil
		}
		return fmt.Errorf("acmekey: revoke: %w", err)
	}
	return nil
}
