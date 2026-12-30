// SPDX-License-Identifier: BUSL-1.1

// Package letsencrypt is the first CA plugin: an ACME (RFC 8555) certificate
// authority — Let's Encrypt or any ACME CA — implementing the ca.CA interface.
// It drives the order through the crypto boundary's acmekey.Driver (which wraps
// golang.org/x/crypto/acme) and finalizes with the caller's CSR. The ACME account
// JWS adapter and the whole ACME/crypto dependency live behind the crypto
// boundary (internal/crypto/acmekey). The shipped constructor backs that adapter
// with the isolated signing process, so this package holds neither account-key
// private material nor crypto/* imports (AN-3/AN-4/AN-8, CRYPTO-002).
//
// On the platform it runs behind ca.IssuanceService, which gives it idempotency
// (AN-5, no double-mint on retry) and an outbox record (AN-6, observability); the
// signer custodies the ACME account key (AN-4), while the upstream CA signs the
// requested certificate.
package letsencrypt

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/protocols/acme"
)

// Plugin is an ACME CA plugin.
type Plugin struct {
	name   string
	driver *acmekey.Driver
}

var _ ca.CA = (*Plugin)(nil)

// NewPluginWithRemoteAccountSigner is the production constructor. The ACME
// protocol still runs through x/crypto/acme, but the account JWS key is an
// opaque digest signer backed by the isolated signing process (AN-4/AN-8).
func NewPluginWithRemoteAccountSigner(name, directoryURL string, client *http.Client, signer crypto.DigestSigner, opts ...Option) (*Plugin, error) {
	var cfg options
	for _, o := range opts {
		o(&cfg)
	}
	// A nil solver stays nil. The driver fails closed when an authority
	// actually requires validation, which is the honest behavior for a
	// deployment that has configured no DNS-01 provider — the previous no-op
	// substitution made that state indistinguishable from a working one.
	driver, err := acmekey.NewDriverWithDigestSigner(directoryURL, cfg.solver, client, signer)
	if err != nil {
		return nil, err
	}
	if cfg.observer != nil {
		driver = driver.WithObserver(cfg.observer)
	}
	if cfg.eabKeyID != "" {
		driver = driver.WithExternalAccountBinding(cfg.eabKeyID, cfg.eabHMACKey)
	}
	if cfg.profile != "" {
		driver = driver.WithProfile(cfg.profile)
	}
	return &Plugin{name: name, driver: driver}, nil
}

// Option configures the plugin. Variadic rather than a new constructor because
// internal/crypto/acmekey/production_guard_test.go bans a second constructor
// name in production code, and the guard is right: two constructors is how one
// of them quietly becomes the one nobody wires a solver into.
type Option func(*options)

type options struct {
	solver     acmekey.ChallengeSolver
	observer   acmekey.DVObserver
	eabKeyID   string
	eabHMACKey []byte
	profile    string
}

// WithProfile requests the named draft-ietf-acme-profiles profile on every
// order (A56). The driver refuses to order when the authority does not
// advertise it.
func WithProfile(name string) Option {
	return func(o *options) { o.profile = name }
}

// WithExternalAccountBinding presents an RFC 8555 §7.3.4 external account
// binding at registration (A177), for authorities such as CertiNext and
// HARICA that pre-authorize accounts out of band. The driver copies the key
// and wipes its copy on Destroy; the caller keeps custody of its own buffer.
func WithExternalAccountBinding(keyID string, hmacKey []byte) Option {
	return func(o *options) { o.eabKeyID, o.eabHMACKey = keyID, hmacKey }
}

// WithChallengeSolver supplies the domain-validation solver (epic B7). Without
// one this issuer can only obtain certificates for identifiers the authority
// has already authorized.
func WithChallengeSolver(s acmekey.ChallengeSolver) Option {
	return func(o *options) { o.solver = s }
}

// WithDVObserver receives every authorization outcome, including ones the
// authority reused without a challenge.
func WithDVObserver(o acmekey.DVObserver) Option {
	return func(opt *options) { opt.observer = o }
}

// Name identifies the authority.
func (p *Plugin) Name() string { return p.name }

var _ ca.Checker = (*Plugin)(nil)

// Check reads the directory and looks up the account. It registers nothing and
// orders nothing.
func (p *Plugin) Check(ctx context.Context) []ca.CheckStep {
	registered, err := p.driver.Check(ctx)
	if err != nil {
		detail := "The ACME directory or account could not be read. Check directory_url."
		if status, problem := acmekey.ProblemDetail(err); problem != "" {
			detail = ca.AnswerText(ca.Refusal(status, problem)) + ". Check the account and, if the CA needs one, the external account binding."
		}
		return []ca.CheckStep{{Name: "ACME account", Detail: detail}}
	}
	account := ca.CheckStep{Name: "ACME account", OK: true, Detail: "The directory answers and the CA knows the account."}
	if !registered {
		account.Detail = "The directory answers. The CA has no account for trstctl yet; the first order registers it."
	}
	return append([]ca.CheckStep{account}, p.profileStep(ctx)...)
}

// profileStep says which certificate profile orders get, when the CA offers
// profiles at all.
func (p *Plugin) profileStep(ctx context.Context) []ca.CheckStep {
	offered, err := p.driver.OfferedProfiles(ctx)
	if errors.Is(err, acmekey.ErrProfileNotOffered) {
		return []ca.CheckStep{{Name: "certificate profile", Detail: "This CA does not offer the configured profile to this account. Check acme_profile and the external account binding."}}
	}
	if err != nil {
		return []ca.CheckStep{{Name: "certificate profile", Detail: "The CA's profile list could not be read. Check the directory and retry."}}
	}
	chosen := p.driver.Profile()
	switch {
	case len(offered) == 0 && chosen == "":
		return nil
	case chosen == "":
		return []ca.CheckStep{{Name: "certificate profile", OK: true, Detail: "No profile is set, so the CA picks one itself for every order, and its choice can set a short lifetime. It offers: " +
			strings.Join(offered, ", ") + ". Set acme_profile to choose one."}}
	case slices.Contains(offered, chosen):
		return []ca.CheckStep{{Name: "certificate profile", OK: true, Detail: "Orders ask for the profile " + chosen + "."}}
	}
	return []ca.CheckStep{{Name: "certificate profile", OK: true, Detail: "The CA allows private profile requests. Only a new order can confirm whether the account may use the configured profile."}}
}

// Destroy releases the ACME client. Local/test constructors also zero their
// process-local account scalar; the shipped remote constructor only drops its
// public-key/transport adapter because signer custody remains out of process.
func (p *Plugin) Destroy() {
	if p != nil && p.driver != nil {
		p.driver.Destroy()
		p.driver = nil
	}
}

// Issue runs the ACME order for the request's domains and finalizes it with the
// request's CSR, returning the issued certificate chain.
func (p *Plugin) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	if len(req.DNSNames) == 0 {
		return ca.Certificate{}, fmt.Errorf("letsencrypt: at least one DNS name is required")
	}

	// req.TenantID travels with the order. It used to be dropped here, which
	// meant nothing downstream could scope a lookup to the tenant — fine while
	// no solver existed, and an AN-1 hole the moment one did.
	der, err := p.driver.IssueChain(ctx, acmekey.OrderRequest{
		TenantID: req.TenantID, DNSNames: req.DNSNames, CSR: req.CSR,
		// Everything before finalize only proves control of the names.
		BeforeFinalize: ca.BeginSigning,
	})
	if err != nil {
		notSubmitted := errors.Is(err, acmekey.ErrIssuanceNotSubmitted)
		resultErr := err
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			resultErr = explain(dvFailureOrGeneric(err), err, req.DNSNames)
		}
		if errors.Is(err, acmekey.ErrAuthorizationRefused) {
			resultErr = ca.ValidationRefused(resultErr)
		}
		if notSubmitted {
			resultErr = fmt.Errorf("%w: %w", ca.ErrIssuanceNotSubmitted, resultErr)
		}
		// ACME problem documents carry free-form detail and some gateways echo
		// account authorization, so the upstream error never reaches a caller.
		// But collapsing EVERY failure into one sentence left an operator with
		// no idea whether to fix DNS, fix CAA, or wait — so the classified
		// domain-validation failures are distinguished by a closed set of
		// phrases that name no provider, no record and no problem detail.
		return ca.Certificate{}, resultErr
	}

	chain := make([]byte, 0)
	for _, b := range der {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
	}
	info, err := certinfo.Inspect(chain)
	if err != nil {
		secret.Wipe(chain)
		return ca.Certificate{}, errors.New("letsencrypt: upstream returned an invalid certificate chain")
	}
	return ca.Certificate{
		CertificatePEM: chain,
		Serial:         info.SerialNumber,
		NotAfter:       info.NotAfter,
		Issuer:         p.name,
	}, nil
}

// MarksSigning says that Issue calls ca.BeginSigning before it finalizes.
func (p *Plugin) MarksSigning() {}

var (
	_ ca.Revoker       = (*Plugin)(nil)
	_ ca.SigningMarker = (*Plugin)(nil)
)

// Revoke revokes through the ACME authority (epic R2, RFC 8555 §7.6).
//
// ACME has no serial-based revocation: the request carries the certificate's
// DER, signed with the account key. So this needs the certificate itself, and
// says so when it does not have one rather than sending a request that cannot
// identify anything. An operator revoking a compromised key needs to know
// immediately that trstctl could not do it, not later.
func (p *Plugin) Revoke(ctx context.Context, req ca.RevokeRequest) error {
	if p == nil || p.driver == nil {
		return errors.New("letsencrypt: plugin is destroyed")
	}
	if len(req.CertificatePEM) == 0 {
		return fmt.Errorf("letsencrypt: %w: ACME identifies the certificate to revoke by its bytes, "+
			"and this request carries none — revocation by serial alone is not something the "+
			"protocol offers", ca.ErrRevocationUnsupported)
	}
	block, _ := pem.Decode(req.CertificatePEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("letsencrypt: certificate material is not a PEM CERTIFICATE block")
	}
	return p.driver.RevokeChain(ctx, block.Bytes, req.ReasonCode)
}

var _ ca.AuthorizedRevoker = (*Plugin)(nil)

// RevokeWithAuthorizations revokes a certificate trstctl did not request, from
// its bytes (N10, RFC 8555 §7.6): trstctl's account first obtains valid
// authorizations for every DNS name in the certificate through this issuer's
// domain-validation solver, then asks for the revocation with its account key.
// The authority decides; a certificate with an IP identifier or no DNS name is
// refused here, since this path only proves control of DNS names.
func (p *Plugin) RevokeWithAuthorizations(ctx context.Context, tenantID string, certDER []byte, reasonCode int) error {
	if p == nil || p.driver == nil {
		return errors.New("letsencrypt: plugin is destroyed")
	}
	info, err := certinfo.Inspect(certDER)
	if err != nil {
		return errors.New("letsencrypt: the certificate to revoke could not be parsed")
	}
	if len(info.IPAddresses) > 0 || len(info.DNSNames) == 0 {
		return errors.New("letsencrypt: only a certificate whose identifiers are all DNS names can be revoked by proving control of them")
	}
	if err := p.driver.AuthorizeIdentifiers(ctx, tenantID, info.DNSNames); err != nil {
		return authorizationFailure(err)
	}
	if err := p.driver.RevokeChain(ctx, certDER, reasonCode); err != nil {
		if acmekey.IsUnauthorized(err) {
			return newSafeACMEError("external_ca_revocation_unauthorized",
				"letsencrypt: the authority refused the revocation: it does not accept trstctl's account, though it is authorized for every name in the certificate", err)
		}
		return newSafeACMEError("external_ca_revocation_failed", "letsencrypt: the authority refused the revocation", err)
	}
	return nil
}

// authorizationFailure names why trstctl's account could not be authorized for
// a certificate's names, in the same closed phrases as issuance.
func authorizationFailure(err error) error {
	switch {
	case errors.Is(err, acme.ErrNoDNS01ProviderConfig), errors.Is(err, acmekey.ErrSolverNotConfigured), errors.Is(err, acmekey.ErrNoSolvableChallenge):
		return dvFailureOrGeneric(err)
	default:
		return newSafeACMEError("external_ca_authorization_failed",
			"letsencrypt: the authority did not authorize trstctl's account for every name in the certificate", err)
	}
}

// explain says what the authority waits for and which setting answers it, or
// passes on the authority's own refusal.
func explain(result, cause error, dnsNames []string) error {
	if wait, detail, later := acmekey.ComeBackLater(cause); later {
		at := time.Now().Add(wait)
		return ca.ComeBack(ca.Answered(result, "The CA asked us to come back later, so trstctl tries again after "+
			at.UTC().Format("2006-01-02 15:04 UTC")+". The CA said: "+detail), at)
	}
	names := strings.Join(dnsNames, ", ")
	const answer = " Set upstream_dns01 and caa_issuer_domain on this CA, and add a DNS provider for the zone " +
		"that allows upstream validation (allow_upstream_dv)."
	switch {
	case errors.Is(cause, acmekey.ErrProfileNotConfirmed):
		return ca.Answered(result, "The CA did not confirm the requested certificate profile. Check acme_profile before retrying. No signing request was sent.")
	case errors.Is(cause, acmekey.ErrProfileNotOffered):
		return ca.Answered(result, "The CA does not offer the configured certificate profile to this account. Check acme_profile and the external account binding.")
	case errors.Is(cause, acmekey.ErrSolverNotConfigured):
		return ca.Answered(result, "The CA waits for proof that you control "+names+" (domain validation), and nothing here answers it."+answer)
	case errors.Is(cause, acmekey.ErrNoSolvableChallenge):
		return ca.Answered(result, "The CA offers no way to prove control of "+names+" that trstctl can use. trstctl answers DNS-01."+answer)
	case errors.Is(cause, acme.ErrNoDNS01ProviderConfig):
		return ca.Answered(result, "The CA waits for a DNS record for "+names+", and no DNS provider covers that zone. "+
			"Add a DNS provider for the zone that allows upstream validation (allow_upstream_dv).")
	}
	// What stopped trstctl's own proof, such as a CAA record or the DNS
	// server's refusal, already has its sentence.
	if answer := ca.AnswerText(cause); answer != "" {
		if errors.Is(cause, acme.ErrCAAForbids) {
			return ca.WithStatus(http.StatusForbidden, ca.Answered(result, answer+" Change the CAA record to allow this CA, or issue from a CA that it allows."))
		}
		return ca.Answered(result, answer)
	}
	if detail := acmekey.ValidationProblem(cause); detail != "" {
		return ca.Answered(result, "The CA looked for the proof and did not accept it: "+detail)
	}
	if status, detail := acmekey.ProblemDetail(cause); detail != "" {
		return ca.WithStatus(status, ca.Answered(result, ca.AnswerText(ca.Refusal(status, detail))))
	}
	return result
}

// dvFailureOrGeneric maps a classified domain-validation failure to a closed
// phrase an operator can act on, and everything else to the generic message.
//
// The phrases name a category, never a value: no provider name, no record
// content, no ACME problem detail. What an operator needs is which of the four
// or five things to go and look at.
func dvFailureOrGeneric(err error) error {
	switch {
	case errors.Is(err, acme.ErrNoDNS01ProviderConfig):
		return newSafeACMEError("external_ca_dns01_unconfigured",
			"letsencrypt: no DNS-01 provider config covers the requested name; add a tenant DNS-01 provider config "+
				"(allow_upstream_dv) for its zone before issuing through this authority", err)
	case errors.Is(err, acmekey.ErrSolverNotConfigured):
		return errors.New("letsencrypt: this issuer has no domain-validation solver configured, " +
			"so it can only obtain certificates for identifiers the authority has already authorized")
	case errors.Is(err, acmekey.ErrNoSolvableChallenge):
		return errors.New("letsencrypt: the authority offered no challenge this deployment can solve")
	case strings.Contains(err.Error(), "acmekey: register:"):
		return newSafeACMEError("external_ca_account_failed", "letsencrypt: ACME account setup failed", err)
	case strings.Contains(err.Error(), "acmekey: authorize order:"):
		return newSafeACMEError("external_ca_order_failed", "letsencrypt: ACME order creation failed", err)
	case strings.Contains(err.Error(), "acmekey: finalize:"):
		return newSafeACMEError("external_ca_finalize_failed", "letsencrypt: ACME certificate finalization failed", err)
	default:
		return newSafeACMEError("external_ca_protocol_failed", "letsencrypt: upstream ACME issuance failed", err)
	}
}

// safeACMEError keeps the provider's arbitrary problem body out of logs and
// PostgreSQL while carrying one closed diagnostic class to the outbox. The raw
// cause remains unwrap-able for in-process control flow and is never rendered by
// Error. An untrusted provider therefore cannot smuggle a credential into the
// retained delivery ledger through its error text.
type safeACMEError struct {
	class string
	text  string
	cause error
}

func newSafeACMEError(class, text string, cause error) error {
	return &safeACMEError{class: class, text: text, cause: cause}
}

func (e *safeACMEError) Error() string             { return e.text }
func (e *safeACMEError) Unwrap() error             { return e.cause }
func (e *safeACMEError) SafeDeliveryClass() string { return e.class }
func (e *safeACMEError) Destroy() {
	var destroyer interface{ Destroy() }
	if errors.As(e.cause, &destroyer) {
		destroyer.Destroy()
	}
	e.cause = nil
}
