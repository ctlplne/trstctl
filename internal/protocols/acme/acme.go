// SPDX-License-Identifier: BUSL-1.1

// Package acme is the built-in ACME (RFC 8555) server (F5). It serves the ACME
// directory, account, order, authorization, challenge, finalize, and certificate
// endpoints, verifying each client request's JWS (via the internal/crypto/jose
// boundary) and enforcing single-use nonces. On finalize it brokers the CSR to a
// configured upstream certificate authority (the ca.CA interface — the built-in
// CA or a CA plugin such as Let's Encrypt). Challenge validation is pluggable
// (a real HTTP-01 validator ships in validate.go).
//
// Served deployments attach the source-of-truth event log with WithStateLog; the
// in-process maps are then a replayed serving view, not the durable truth. This
// package handles no crypto/* directly.
package acme

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/deviceattest"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/protocols/ari"
	"trstctl.com/trstctl/internal/protocols/bodylimit"
)

const (
	maxJWSBody        = 1 << 20
	maxAccountJWSBody = 16 << 10

	statusPending     = "pending"
	statusReady       = "ready"
	statusValid       = "valid"
	statusDeactivated = "deactivated"
	statusInvalid     = "invalid"
	// statusProcessing is RFC 8555's state for an order whose finalize is in
	// flight. It exists here to CLAIM an order atomically, so two concurrent
	// finalize requests cannot both observe "ready" and both mint.
	statusProcessing = "processing"

	// ariRetryAfterSeconds is how long an ARI client should wait before polling
	// renewalInfo again (RFC 9773 Retry-After), here 6 hours.
	ariRetryAfterSeconds = 6 * 60 * 60
)

// QuotaConfig bounds public ACME state. A served deployment gets one ACME server
// per tenant mount, so these limits are tenant-local; source limits are keyed by
// the request peer address and account limits are keyed by the ACME account URL.
type QuotaConfig struct {
	MaxNonces                          int
	MaxAccounts                        int
	MaxPendingOrders                   int
	MaxPendingAuthorizations           int
	MaxPendingChallenges               int
	MaxPendingOrdersPerAccount         int
	MaxPendingAuthorizationsPerAccount int
	MaxPendingChallengesPerAccount     int
	MaxPendingAuthorizationsPerEAB     int
	MaxPendingChallengesPerEAB         int
	MaxNewOrdersPerAccount             int
	MaxAccountMutationsPerAccount      int
	MaxAccountMutationsPerTenant       int
	MaxNewNoncesPerSource              int
	MaxNewAccountsPerSource            int
	MaxNewOrdersPerSource              int
	MaxAccountMutationsPerSource       int
	SourceWindow                       time.Duration
	NonceTTL                           time.Duration
	StateTTL                           time.Duration
	// MaxAnonymousAccountsPerWindow bounds, across every source, the accounts
	// registered without an external account binding in one SourceWindow once
	// the mount is half full. IdleAccountTTL is how long an account that never
	// placed an order keeps its slot under that same pressure (C0145).
	MaxAnonymousAccountsPerWindow int
	IdleAccountTTL                time.Duration
}

// DefaultQuotaConfig returns conservative in-process caps for the public ACME
// surface. The durable ACME state finding is separate; these caps prevent the
// memory-only view from growing without an abuse budget.
func DefaultQuotaConfig() QuotaConfig {
	return QuotaConfig{
		MaxNonces:                          4096,
		MaxAccounts:                        2048,
		MaxPendingOrders:                   4096,
		MaxPendingAuthorizations:           8192,
		MaxPendingChallenges:               24576,
		MaxPendingOrdersPerAccount:         128,
		MaxPendingAuthorizationsPerAccount: 200,
		MaxPendingChallengesPerAccount:     600,
		MaxPendingAuthorizationsPerEAB:     400,
		MaxPendingChallengesPerEAB:         1200,
		MaxNewOrdersPerAccount:             100,
		MaxAccountMutationsPerAccount:      60,
		MaxAccountMutationsPerTenant:       600,
		MaxNewNoncesPerSource:              120,
		MaxNewAccountsPerSource:            20,
		MaxNewOrdersPerSource:              60,
		MaxAccountMutationsPerSource:       60,
		SourceWindow:                       10 * time.Minute,
		NonceTTL:                           10 * time.Minute,
		StateTTL:                           24 * time.Hour,
		MaxAnonymousAccountsPerWindow:      256,
		IdleAccountTTL:                     time.Hour,
	}
}

func normalizeQuota(q QuotaConfig) QuotaConfig {
	d := DefaultQuotaConfig()
	if q.MaxNonces <= 0 {
		q.MaxNonces = d.MaxNonces
	}
	if q.MaxAccounts <= 0 {
		q.MaxAccounts = d.MaxAccounts
	}
	if q.MaxPendingOrders <= 0 {
		q.MaxPendingOrders = d.MaxPendingOrders
	}
	if q.MaxPendingAuthorizations <= 0 {
		q.MaxPendingAuthorizations = d.MaxPendingAuthorizations
	}
	if q.MaxPendingChallenges <= 0 {
		q.MaxPendingChallenges = d.MaxPendingChallenges
	}
	if q.MaxPendingOrdersPerAccount <= 0 {
		q.MaxPendingOrdersPerAccount = d.MaxPendingOrdersPerAccount
	}
	if q.MaxPendingAuthorizationsPerAccount <= 0 {
		q.MaxPendingAuthorizationsPerAccount = d.MaxPendingAuthorizationsPerAccount
	}
	if q.MaxPendingChallengesPerAccount <= 0 {
		q.MaxPendingChallengesPerAccount = d.MaxPendingChallengesPerAccount
	}
	if q.MaxPendingAuthorizationsPerEAB <= 0 {
		q.MaxPendingAuthorizationsPerEAB = d.MaxPendingAuthorizationsPerEAB
	}
	if q.MaxPendingChallengesPerEAB <= 0 {
		q.MaxPendingChallengesPerEAB = d.MaxPendingChallengesPerEAB
	}
	if q.MaxNewOrdersPerAccount <= 0 {
		q.MaxNewOrdersPerAccount = d.MaxNewOrdersPerAccount
	}
	if q.MaxAccountMutationsPerAccount <= 0 {
		q.MaxAccountMutationsPerAccount = d.MaxAccountMutationsPerAccount
	}
	if q.MaxAccountMutationsPerTenant <= 0 {
		q.MaxAccountMutationsPerTenant = d.MaxAccountMutationsPerTenant
	}
	if q.MaxNewNoncesPerSource <= 0 {
		q.MaxNewNoncesPerSource = d.MaxNewNoncesPerSource
	}
	if q.MaxNewAccountsPerSource <= 0 {
		q.MaxNewAccountsPerSource = d.MaxNewAccountsPerSource
	}
	if q.MaxNewOrdersPerSource <= 0 {
		q.MaxNewOrdersPerSource = d.MaxNewOrdersPerSource
	}
	if q.MaxAccountMutationsPerSource <= 0 {
		q.MaxAccountMutationsPerSource = d.MaxAccountMutationsPerSource
	}
	if q.SourceWindow <= 0 {
		q.SourceWindow = d.SourceWindow
	}
	if q.MaxAnonymousAccountsPerWindow <= 0 {
		q.MaxAnonymousAccountsPerWindow = d.MaxAnonymousAccountsPerWindow
	}
	if q.IdleAccountTTL <= 0 {
		q.IdleAccountTTL = d.IdleAccountTTL
	}
	if q.NonceTTL <= 0 {
		q.NonceTTL = d.NonceTTL
	}
	if q.StateTTL <= 0 {
		q.StateTTL = d.StateTTL
	}
	return q
}

type account struct {
	// lifecycle serializes retirement/key rollover against admitted requests.
	// Take it before s.mu; no account waits while holding the tenant state lock.
	lifecycle *sync.RWMutex
	id        string // thumbprint
	url       string
	key       *jose.ACMEKey
	// priorThumbprints are the thumbprints of the keys the account rolled
	// over from, newest first (at most maxPriorKeyThumbprints): a
	// dns-persist-01 record in the hashed form may name any key the account
	// has held (draft-ietf-acme-dns-persist-02 §4.2, P1-ACCOUNTURI).
	priorThumbprints []string
	jwk              json.RawMessage // public JWK needed to rebuild account verification after restart
	contact          []string        // RFC 8555 §7.1.2 account contact URLs (e.g. mailto:)
	status           string          // valid or deactivated; persisted in the account event
	// eabKeyID is the external account credential that authorized this account
	// (RFC 8555 §7.3.4, epic B4). Empty when the deployment does not use EAB.
	// It is what every order under this account is then scoped against, so it
	// travels in the account's state event and survives a replay.
	eabKeyID string
	// createdAt is when the account registered; ordered is set by its first
	// order. An account that never ordered gives its slot back under
	// registration pressure (C0145). Both are rebuilt from the state events.
	createdAt time.Time
	ordered   bool
}

// DirectoryMeta is the optional metadata block the ACME directory advertises
// (RFC 8555 §7.1.1 "meta"). All fields are optional; a zero DirectoryMeta yields the
// minimal directory. ExternalAccountRequired, when true, also makes the server
// reject a newAccount that carries no externalAccountBinding (§7.3.4).
type DirectoryMeta struct {
	TermsOfService          string   // URL of the current terms of service
	Website                 string   // URL of a human-readable CA website
	CAAIdentities           []string // hostnames the CA recognizes in CAA records
	ExternalAccountRequired bool     // require an externalAccountBinding on newAccount
}

// RevocationRequest is the authorized ACME revokeCert effect the served control
// plane receives after RFC 8555 account-key or certificate-key authorization has
// already succeeded. The ACME package remains storage-agnostic; served deployments
// use a hook to make the platform revocation state, OCSP, CRL, and audit trail
// converge before ACME returns success.
type RevocationRequest struct {
	Fingerprint string
	Serial      string
	Reason      int
	CertDER     []byte
}

// RevocationHook persists an authorized revocation effect. It must be idempotent
// for a repeated certificate fingerprint because ACME clients do not send a
// trustctl HTTP Idempotency-Key on revokeCert.
type RevocationHook func(context.Context, RevocationRequest) error

// ErrRevocationRefused is a hook's answer that the certificate's issuer does
// not accept this revocation (an upstream CA configured without a way to
// revoke, say). revokeCert answers it as unauthorized (403) with the reason,
// not as a server error: nothing failed, the request cannot be carried out.
var ErrRevocationRefused = errors.New("acme: the certificate's issuer does not accept this revocation")

// DNS01Automation publishes the DNS-01 TXT record needed for a challenge and
// returns a cleanup function that retracts it. Served deployments implement this
// with tenant provider configs plus the outbox; library embeds can leave it nil
// and publish records out of band.
type DNS01Automation interface {
	Present(ctx context.Context, tenantID, domain, token, keyAuth string) (cleanup func(context.Context) error, err error)
}

// DomainValidationPolicy constrains the ACME challenge methods for a managed
// domain. constrained=false means no tenant policy applies and the RFC 8555
// default challenge set remains available.
type DomainValidationPolicy interface {
	AllowedMethods(ctx context.Context, tenantID, domain string) (methods []string, constrained bool, err error)
}

// dns01CAAPolicy is the read-only CAA check a managed zone can supply for
// client-published proof, when the server does not call DNS01Automation.Present.
type dns01CAAPolicy interface {
	CheckDNS01CAA(ctx context.Context, tenantID, domain string) error
}

// checkManagedCAA runs the tenant CAA policy, when the domain policy supplies
// one, for validation methods other than client-published DNS-01 (M0084).
func (s *Server) checkManagedCAA(ctx context.Context, domain string) error {
	if policy, ok := s.dvPolicy.(dns01CAAPolicy); ok {
		return policy.CheckDNS01CAA(ctx, s.stateTenantID, domain)
	}
	return nil
}

type challenge struct {
	id      string
	typ     string
	token   string
	status  string
	authzID string
	// email-reply-00 (P15): digests of token-part1 and of the expected
	// response, never the values, and the challenge mail's Message-ID.
	emailTokenPart1SHA256 string
	emailResponseSHA256   string
	emailMessageID        string
}

type authorization struct {
	id      string
	orderID string
	// domain is the identifier's value: a DNS name, or an email address when
	// identType is email (P15).
	domain     string
	identType  string
	status     string
	challenges []*challenge
	createdAt  time.Time
}

type order struct {
	id                string
	accountURL        string
	issuanceKey       string
	domains           []string
	authzIDs          []string
	status            string
	authMode          profile.ACMEAuthMode
	certID            string
	replaces          string    // ARI: the certificate identifier this order renews (RFC 9773)
	profile           string    // A55/A56: the selected certificate profile; "" is the mount default
	notAfter          time.Time // the end of validity the client asked for; zero names none
	attestedKeySHA256 string
	deviceAttestation *acmeDeviceAttestationState // A131: evidence of a device-bound attested key
	identType         string                      // P15: "email" for an S/MIME order; "" is dns
	createdAt         time.Time
	// factoryBirth (P12-L2) is the factory birth certificate that answered
	// this order's device-attest-01: finalize records the device's first boot.
	factoryBirth *FactoryBirthGrant
}

// ariWindow is the validity span the server derives a renewal window from.
type ariWindow struct {
	notBefore time.Time
	notAfter  time.Time
}

// issuedCert records what the server needs to authorize a later revokeCert
// (RFC 8555 §7.6): which account ordered the certificate (the account-key path),
// the leaf's public-key thumbprint (the certificate-key path), and its serial.
type issuedCert struct {
	accountURL string
	keyThumb   string // RFC 7638 thumbprint of the certificate's public key
	serial     string
	certID     string
}

// revocation is the recorded fact that a certificate has been revoked.
type revocation struct {
	serial string
	reason int
	at     time.Time
}

type sourceBudget struct {
	resetAt         time.Time
	newNonce        int
	newAccount      int
	newOrder        int
	accountMutation int
}

// Server is the built-in ACME server. Construct it with New and mount it as an
// http.Handler.
type Server struct {
	ca        ca.CA
	validator Validator

	meta                  DirectoryMeta
	staticProfile         *profile.CertificateProfile
	unboundWildcardPolicy func(context.Context, string) (bool, error)
	// A served tenant can change the active profile without restarting ACME.
	// Resolve before each order, outside the state lock, so the profile store's
	// tenant-scoped read is authoritative and cannot block unrelated ACME work.
	profileResolver func(context.Context) (profile.CertificateProfile, error)
	// namedProfileResolver reads any active tenant profile by name, for a
	// credential-pinned or client-requested profile (A55/A56).
	namedProfileResolver func(context.Context, string) (profile.CertificateProfile, error)
	// defaultProfileName is the only profile advertised in the public directory.
	defaultProfileName string

	// onFailure receives a diagnosis for every refusal this server issues
	// (epic I4). Nil disables it.
	//
	// Hooked at problem() rather than at each refusal site because problem() is
	// the single place every ACME failure passes through — the diagnosis
	// therefore cannot miss a path, and a new refusal added later is diagnosed
	// without anybody remembering to wire it.
	onFailure func(context.Context, enrollmentdiag.Diagnosis)

	mu         sync.Mutex
	quota      QuotaConfig
	nonces     map[string]time.Time
	accounts   map[string]*account // by URL
	byKey      map[string]*account // by thumbprint (registration idempotency)
	orders     map[string]*order
	authzs     map[string]*authorization
	challenges map[string]*challenge
	certs      map[string][]byte
	issued     map[string]*issuedCert // by SHA-256 fingerprint (hex) of the leaf DER
	// certOwner indexes certID -> owning account URL, written at the
	// event-apply site so it is rebuilt naturally on replay/restore. getCert
	// ownership is O(1) instead of a full scan of every certificate ever
	// issued under the global lock (AUD-201 follow-up G2/V31). Never pruned,
	// mirroring issued.
	certOwner  map[string]string
	revoked    map[string]revocation // by SHA-256 fingerprint (hex); presence == revoked
	ariWindows map[string]ariWindow  // ARI: certID -> validity span (RFC 9773)
	earlyRenew map[string]bool       // ARI: certIDs flagged for proactive renewal
	sources    map[string]*sourceBudget
	// anonymousAccounts counts registrations without an external account
	// binding in the window ending at anonymousReset (C0145).
	anonymousAccounts int
	anonymousReset    time.Time
	seq               int
	// stateThrough is the last state event sequence this view has applied,
	// stateHead the log's head when it last caught up, and ownApplied the
	// sequences this process appended and applied itself after stateThrough:
	// catching up from the shared log (P15-L1) skips them.
	stateThrough uint64
	stateHead    uint64
	ownApplied   map[uint64]bool
	// shared keeps nonces and finalize claims where every replica sees them
	// (P15-L7); nil keeps them this process's own.
	shared SharedState

	revokeHook              RevocationHook
	accountLimiter          AccountOrderLimiter
	dns01Automation         DNS01Automation
	dvPolicy                DomainValidationPolicy
	deviceAttestationPolicy DeviceAttestationPolicySource
	deviceAttestNow         func() time.Time
	stateScopeMu            sync.RWMutex
	stateScopeSource        StateScopeSource
	stateScope              StateScope
	stateLog                eventLog
	stateTenantID           string
	eabCredentials          map[string]*eabCredential
	// eabSecretResolver reads a rotated credential's MAC key from its secret
	// reference (A54).
	eabSecretResolver func(context.Context, string) ([]byte, error)

	// dnsPersist offers dns-persist-01 when issuer domain names are configured (P1).
	dnsPersist *dnsPersistConfig
	// email offers RFC 8823 email identifiers and email-reply-00 (P15).
	email *emailChallengeConfig

	mux *http.ServeMux
	// factoryBirth (P12-L2) lets a factory device's birth certificate answer
	// device-attest-01 on first boot; nil offers no such path.
	factoryBirth FactoryBirthAuthority
}

// New returns an ACME server brokering issuance to ca, validating challenges with
// validator.
func New(ca ca.CA, validator Validator) *Server {
	s := &Server{
		ca: ca, validator: validator,
		quota:  DefaultQuotaConfig(),
		nonces: map[string]time.Time{}, accounts: map[string]*account{}, byKey: map[string]*account{},
		orders: map[string]*order{}, authzs: map[string]*authorization{},
		challenges: map[string]*challenge{}, certs: map[string][]byte{},
		issued: map[string]*issuedCert{}, revoked: map[string]revocation{},
		certOwner:  map[string]string{},
		ariWindows: map[string]ariWindow{}, earlyRenew: map[string]bool{},
		sources:         map[string]*sourceBudget{},
		ownApplied:      map[uint64]bool{},
		accountLimiter:  newMemoryAccountOrderLimiter(),
		deviceAttestNow: time.Now,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /directory", s.directory)
	mux.HandleFunc("GET /acme/renewal-info/{certid}", s.renewalInfo)
	mux.HandleFunc("GET /acme/new-nonce", s.newNonce)
	mux.HandleFunc("HEAD /acme/new-nonce", s.newNonce)
	mux.HandleFunc("POST /acme/new-account", s.jws(s.newAccount))
	mux.HandleFunc("POST /acme/acct/{id}", s.jwsWithAccountLock(s.updateAccount, true))
	mux.HandleFunc("POST /acme/acct/{id}/orders", s.jws(s.accountOrders))
	mux.HandleFunc("POST /acme/new-order", s.jws(s.newOrder))
	mux.HandleFunc("POST /acme/authz/{id}", s.jws(s.getAuthz))
	mux.HandleFunc("POST /acme/chal/{id}", s.jws(s.acceptChallenge))
	mux.HandleFunc("POST /acme/order/{id}", s.jws(s.getOrder))
	mux.HandleFunc("POST /acme/order/{id}/finalize", s.jws(s.finalize))
	mux.HandleFunc("POST /acme/cert/{id}", s.jws(s.getCert))
	// RFC 8555 §7.3.5 (account key rollover) and §7.6 (certificate revocation).
	mux.HandleFunc("POST /acme/key-change", s.jwsWithAccountLock(s.keyChange, true))
	mux.HandleFunc("POST /acme/revoke-cert", s.jws(s.revokeCert))
	s.mux = mux
	return s
}

// WithQuota installs public ACME abuse budgets and lifecycle caps. It returns s
// for chaining and is safe to call once immediately after New, before serving.
func (s *Server) WithQuota(q QuotaConfig) *Server {
	s.quota = normalizeQuota(q)
	return s
}

// WithAccountOrderLimiter installs the account-keyed state-write limiter. Served
// deployments pass a PostgreSQL-backed limiter; tests and embedded uses default to
// a process-local token bucket.
func (s *Server) WithAccountOrderLimiter(l AccountOrderLimiter) *Server {
	s.accountLimiter = l
	return s
}

// tenantCAAPolicy is the tenant-wide CAA rule (M0084): when the tenant has
// named its CAA issuer, every order is checked against live CAA records
// before it is finalized, whichever challenge validated it. mail selects the
// issuemail property for an S/MIME order's mail domain.
type tenantCAAPolicy interface {
	CheckTenantCAA(ctx context.Context, tenantID, name string, mail bool) error
}

// checkTenantCAA applies the tenant-wide CAA rule to every identifier of an
// order. names is a copy taken under the state lock.
func (s *Server) checkTenantCAA(ctx context.Context, names []string, mail bool) error {
	policy, ok := s.dvPolicy.(tenantCAAPolicy)
	if !ok {
		return nil
	}
	for _, name := range names {
		if mail {
			_, domain, found := strings.Cut(name, "@")
			if !found {
				return fmt.Errorf("acme: %q is not a mail address", name)
			}
			name = domain
		}
		if err := policy.CheckTenantCAA(ctx, s.stateTenantID, name, mail); err != nil {
			return err
		}
	}
	return nil
}

// WithDNS01Automation wires managed DNS-01 publish/cleanup for accounts with
// an active EAB credential whose explicit scope covers the order identifier.
// Other accounts publish DNS-01 TXT records out of band before accepting the
// challenge.
func (s *Server) WithDNS01Automation(a DNS01Automation) *Server {
	s.dns01Automation = a
	return s
}

// WithDomainValidationPolicy wires tenant-managed DV method policy into new-order
// challenge selection and challenge acceptance. Nil preserves the library default:
// every public-trust order offers HTTP-01, DNS-01, and TLS-ALPN-01.
func (s *Server) WithDomainValidationPolicy(p DomainValidationPolicy) *Server {
	s.dvPolicy = p
	return s
}

// WithDeviceAttestationPolicy opts this ACME mount into profile-scoped
// device-attest-01. Nil/default construction offers only the existing DV
// challenges.
func (s *Server) WithDeviceAttestationPolicy(p DeviceAttestationPolicySource) *Server {
	s.deviceAttestationPolicy = p
	return s
}

// WithDirectoryMeta sets the directory meta block (RFC 8555 §7.1.1) the server
// advertises and, if ExternalAccountRequired is set, enables the §7.3.4
// external-account-binding requirement on newAccount. It returns s for chaining and
// is safe to call once immediately after New, before serving.
func (s *Server) WithDirectoryMeta(m DirectoryMeta) *Server {
	s.meta = m
	return s
}

// WithExternalAccountBindings installs the ACME External Account Binding key set
// (RFC 8555 §7.3.4). When required is true, newAccount must carry a valid EAB JWS.
// Keys are copied into locked memory; call Destroy when the server is shut down.
func (s *Server) WithExternalAccountBindings(required bool, keys []ExternalAccountBindingKey) (*Server, error) {
	next := make(map[string]*eabCredential, len(keys))
	for _, key := range keys {
		keyID := strings.TrimSpace(key.KeyID)
		if keyID == "" {
			destroyEABCredentials(next)
			return nil, errors.New("acme: external account binding key id is required")
		}
		if _, dup := next[keyID]; dup {
			destroyEABCredentials(next)
			return nil, fmt.Errorf("acme: duplicate external account binding key id %q", keyID)
		}
		if len(key.HMACKey) < 16 {
			destroyEABCredentials(next)
			return nil, fmt.Errorf("acme: external account binding key %q must be at least 16 bytes", keyID)
		}
		for _, entry := range key.Policy.AllowedIdentifiers {
			if err := ValidEABIdentifierEntry(entry); err != nil {
				destroyEABCredentials(next)
				return nil, fmt.Errorf("acme: external account binding key %q: %w", keyID, err)
			}
		}
		buf, err := secret.NewFrom(key.HMACKey)
		if err != nil {
			destroyEABCredentials(next)
			return nil, fmt.Errorf("acme: external account binding key %q: %w", keyID, err)
		}
		policy := key.Policy
		policy.AllowedIdentifiers = append([]string(nil), policy.AllowedIdentifiers...)
		next[keyID] = &eabCredential{keyID: keyID, key: buf, policy: policy}
	}
	if required && len(next) == 0 {
		return nil, errors.New("acme: external account binding required with no keys")
	}

	s.mu.Lock()
	old := s.eabCredentials
	s.eabCredentials = next
	s.meta.ExternalAccountRequired = required
	s.mu.Unlock()
	destroyEABCredentials(old)
	return s, nil
}

// Destroy wipes ACME server secret material. It is safe to call more than once.
func (s *Server) Destroy() {
	if s == nil {
		return
	}
	s.mu.Lock()
	creds := s.eabCredentials
	s.eabCredentials = nil
	s.mu.Unlock()
	destroyEABCredentials(creds)
}

func destroyEABCredentials(creds map[string]*eabCredential) {
	for _, cred := range creds {
		if cred != nil && cred.key != nil {
			cred.key.Destroy()
		}
	}
}

// WithCertificateProfile sets the profile policy this ACME mount serves. trstctl
// defaults to public_trust (full DV); trust_authenticated is an explicit internal
// PKI profile choice and never falls out of an empty profile field.
func (s *Server) WithCertificateProfile(p profile.CertificateProfile) (*Server, error) {
	mode, err := profile.NormalizeACMEAuthMode(p.ACMEAuthMode)
	if err != nil {
		return nil, err
	}
	p.ACMEAuthMode = mode
	s.staticProfile = &p
	return s, nil
}

// WithCertificateProfileResolver reads the active, tenant-bound certificate
// profile for each new order. A read failure refuses issuance; it never falls
// back to public_trust or to a stale in-memory profile.
func (s *Server) WithCertificateProfileResolver(resolve func(context.Context) (profile.CertificateProfile, error)) *Server {
	s.profileResolver = resolve
	return s
}

// WithNamedCertificateProfileResolver reads any active tenant profile by name
// (A55/A56). Without it a credential-pinned or client-requested profile is
// refused rather than silently issued under the default.
func (s *Server) WithNamedCertificateProfileResolver(resolve func(context.Context, string) (profile.CertificateProfile, error)) *Server {
	s.namedProfileResolver = resolve
	return s
}

// WithDefaultProfileName names the mount's default profile so the directory
// can advertise it (draft-ietf-acme-profiles meta.profiles).
func (s *Server) WithDefaultProfileName(name string) *Server {
	s.defaultProfileName = strings.TrimSpace(name)
	return s
}

// selectOrderProfile gives a pinned account its own profile. An unpinned
// account can name the mount default or leave the request empty.
func (s *Server) selectOrderProfile(requested, pinned string) (string, string) {
	if pinned != "" {
		if requested != "" && requested != pinned {
			return "", "this account's external account credential pins profile " + strconv.Quote(pinned) + "; it cannot order under " + strconv.Quote(requested)
		}
		return pinned, ""
	}
	if requested != "" && requested != s.defaultProfileName {
		return "", "profile " + strconv.Quote(requested) + " is not offered by this server; see the directory's meta.profiles"
	}
	return requested, ""
}

// WithUnboundWildcardPolicy supplies the tenant decision when neither a
// default profile nor a named profile was bound to the ACME order.
func (s *Server) WithUnboundWildcardPolicy(allow func(context.Context, string) (bool, error)) *Server {
	s.unboundWildcardPolicy = allow
	return s
}

// Resolve both settings from the same active revision.
type orderPolicy struct {
	mode           profile.ACMEAuthMode
	bound          bool
	allowWildcards bool
}

func (s *Server) policyForProfile(ctx context.Context, name string) (orderPolicy, error) {
	var p profile.CertificateProfile
	var err error
	switch {
	case name != "":
		if s.namedProfileResolver == nil {
			return orderPolicy{}, errors.New("acme: named certificate profiles are not resolvable on this mount")
		}
		p, err = s.namedProfileResolver(ctx, name)
	case s.profileResolver != nil:
		p, err = s.profileResolver(ctx)
	case s.staticProfile != nil:
		p = *s.staticProfile
	default:
		return orderPolicy{mode: profile.ACMEAuthModePublicTrust}, nil
	}
	if err != nil {
		return orderPolicy{}, err
	}
	mode, err := profile.NormalizeACMEAuthMode(p.ACMEAuthMode)
	return orderPolicy{mode: mode, bound: true, allowWildcards: p.AllowWildcards}, err
}

// WithRevocationHook installs the served-platform revocation effect. The hook is
// invoked only after ACME revokeCert authorization succeeds; if it fails, revokeCert
// fails and the in-memory ACME state is not marked revoked.
func (s *Server) WithRevocationHook(h RevocationHook) *Server {
	s.revokeHook = h
	return s
}

var errDVMethodNotAllowed = errors.New("acme: domain-validation method is not allowed")

func defaultChallengeTypes() []string {
	return []string{ChallengeHTTP01, ChallengeDNS01, ChallengeTLSALPN01}
}

func (s *Server) challengeTypesForDomain(ctx context.Context, domain, profileName string) ([]string, error) {
	challengeTypes, err := s.challengeTypesForDomainUnfiltered(ctx, domain, profileName)
	if err != nil || !strings.HasPrefix(domain, "*.") {
		return challengeTypes, err
	}
	// C0452: a wildcard name is provable only through DNS (RFC 8555 section 8.3).
	filtered := challengeTypes[:0:0]
	for _, t := range challengeTypes {
		if wildcardMethod(t) {
			filtered = append(filtered, t)
		}
	}
	if len(filtered) == 0 {
		return nil, fmt.Errorf("%w for %q", errDVMethodNotAllowed, domain)
	}
	return filtered, nil
}

func (s *Server) challengeTypesForDomainUnfiltered(ctx context.Context, domain, profileName string) ([]string, error) {
	var challengeTypes []string
	if s.dvPolicy == nil {
		challengeTypes = s.offeredChallengeTypes()
	} else {
		methods, constrained, err := s.dvPolicy.AllowedMethods(ctx, s.stateTenantID, domain)
		if err != nil {
			return nil, fmt.Errorf("acme: domain-validation policy lookup for %q: %w", domain, err)
		}
		if !constrained {
			challengeTypes = s.offeredChallengeTypes()
		} else {
			allowed := make(map[string]bool, len(methods))
			for _, method := range methods {
				method = strings.TrimSpace(method)
				if method == "" {
					continue
				}
				if !knownMethod(method) {
					return nil, fmt.Errorf("acme: domain-validation policy for %q returned unknown method %q", domain, method)
				}
				allowed[method] = true
			}
			for _, method := range s.offeredChallengeTypes() {
				if allowed[method] {
					challengeTypes = append(challengeTypes, method)
				}
			}
			if len(challengeTypes) == 0 {
				return nil, fmt.Errorf("%w for %q", errDVMethodNotAllowed, domain)
			}
		}
	}
	if _, enabled, err := s.lookupDeviceAttestationPolicy(ctx, domain, profileName); err != nil {
		return nil, err
	} else if enabled {
		challengeTypes = append(challengeTypes, ChallengeDeviceAttest01)
	} else if factory, err := s.isFactoryDevice(ctx, domain); err != nil {
		return nil, err
	} else if factory {
		// P12-L2: a factory device's name may be answered by its birth
		// certificate on first boot.
		challengeTypes = append(challengeTypes, ChallengeDeviceAttest01)
	}
	return challengeTypes, nil
}

func (s *Server) challengeAllowed(ctx context.Context, domain, challengeType, profileName string) error {
	challengeTypes, err := s.challengeTypesForDomain(ctx, domain, profileName)
	if err != nil {
		return err
	}
	for _, allowed := range challengeTypes {
		if allowed == challengeType {
			return nil
		}
	}
	return fmt.Errorf("%w: %s for %q", errDVMethodNotAllowed, challengeType, domain)
}

// writeValidationRefusal answers a challenge that was refused before anything
// was checked at the client's own end: by CAA with RFC 8555's "caa" error,
// otherwise as not authorized.
func (s *Server) writeValidationRefusal(w http.ResponseWriter, r *http.Request, err error) {
	status, problemType := http.StatusBadRequest, "unauthorized"
	if errors.Is(err, ErrCAAForbids) {
		status, problemType = http.StatusForbidden, "caa"
	}
	s.problem(w, r, status, problemType, "challenge validation failed: "+err.Error())
}

func (s *Server) writeDVPolicyProblem(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, errDVMethodNotAllowed) {
		s.problem(w, r, http.StatusBadRequest, "unauthorized", err.Error())
		return
	}
	s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the DV policy lookup is unavailable", err)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, release, err := s.beginStateScope(r.Context())
	if err != nil {
		http.Error(w, "ACME tenant state is unavailable", http.StatusServiceUnavailable)
		return
	}
	defer release()
	s.mux.ServeHTTP(w, r.WithContext(ctx))
}

func baseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func requestURL(r *http.Request) string {
	// The enrollment relay preserves the stable public authority in Host while
	// dialing the control-plane upstream. RequestURI keeps the client's exact
	// escaped path/query spelling, so this is the same string the stock client
	// received from the directory/resource response and signed.
	requestTarget := r.RequestURI
	if requestTarget == "" {
		requestTarget = r.URL.RequestURI()
	}
	return baseURL(r) + requestTarget
}

func addLink(w http.ResponseWriter, target, rel string) {
	w.Header().Add("Link", fmt.Sprintf("<%s>;rel=\"%s\"", target, rel))
}

func addIndexLink(w http.ResponseWriter, r *http.Request) {
	addLink(w, baseURL(r)+"/directory", "index")
}

func (s *Server) nextID() string {
	s.seq++
	if s.stateScope.Identity != "" {
		// P15-L1: replicas share one state log, so a served ID also carries a
		// random part; two replicas minting the same counter value at once
		// still name different objects.
		part, _ := crypto.RandomBytes(8)
		return crypto.SHA256Hex([]byte(s.stateScope.Identity)) + "-" + fmt.Sprintf("%d", s.seq) + "-" + hex.EncodeToString(part)
	}
	return fmt.Sprintf("%d", s.seq)
}

// SharedState keeps the ACME state replicas must agree on at the moment they
// act (P15-L7): nonces any replica may redeem once, and the one finalize of
// an order, leased so a stopped replica's claim lapses.
type SharedState interface {
	MintNonce(ctx context.Context, nonce string, expires time.Time) error
	RedeemNonce(ctx context.Context, nonce string) (bool, error)
	ClaimFinalize(ctx context.Context, orderID string, until time.Time) (bool, error)
	ReleaseFinalize(ctx context.Context, orderID string) error
}

// WithSharedState keeps nonces and finalize claims in state every replica
// shares (P15-L7), so a client needs no affinity to one replica.
func (s *Server) WithSharedState(state SharedState) *Server {
	s.shared = state
	return s
}

// NonceSourceBudget is an optional shared admission for new-nonce requests.
// Served mounts use it to apply one source budget across their replicas.
type NonceSourceBudget interface {
	TakeNonceSource(ctx context.Context, source string, limit int, window time.Duration) (bool, error)
}

// NonceLimit is how many live nonces this mount holds at most (its quota),
// which a shared nonce state enforces across replicas by rotating old slots.
func (s *Server) NonceLimit() int { return s.quota.MaxNonces }

// finalizeClaimTTL bounds how long a finalize may hold its order before
// another replica may take it over.
const finalizeClaimTTL = 2 * time.Minute

// mintSharedNonce mints a nonce in the shared state (P15-L7).
func (s *Server) mintSharedNonce(ctx context.Context, now time.Time) (string, error) {
	b, err := crypto.RandomBytes(16)
	if err != nil {
		return "", err
	}
	n := base64.RawURLEncoding.EncodeToString(b)
	if err := s.shared.MintNonce(ctx, n, now.Add(s.quota.NonceTTL)); err != nil {
		return "", err
	}
	return n, nil
}

func (s *Server) mintNonce(now time.Time) (string, bool) {
	b, err := crypto.RandomBytes(16)
	if err != nil {
		return "", false
	}
	if len(s.nonces) >= s.quota.MaxNonces {
		var oldest string
		var at time.Time
		for nonce, minted := range s.nonces {
			if oldest == "" || minted.Before(at) {
				oldest, at = nonce, minted
			}
		}
		delete(s.nonces, oldest)
	}
	n := base64.RawURLEncoding.EncodeToString(b)
	s.nonces[n] = now
	return n, true
}

func randomToken() string {
	b, _ := crypto.RandomBytes(24)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (s *Server) directory(w http.ResponseWriter, r *http.Request) {
	base := baseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"newNonce":   base + "/acme/new-nonce",
		"newAccount": base + "/acme/new-account",
		"newOrder":   base + "/acme/new-order",
		// RFC 8555 §7.1.1: the directory MUST advertise keyChange, and a revokeCert
		// resource MUST exist — without them a client cannot roll its account key
		// (§7.3.5) or revoke a certificate (§7.6).
		"keyChange":   base + "/acme/key-change",
		"revokeCert":  base + "/acme/revoke-cert",
		"renewalInfo": base + "/acme/renewal-info",
		"meta":        s.directoryMeta(base),
	})
}

// directoryMeta renders the RFC 8555 §7.1.1 "meta" object from the configured
// DirectoryMeta. termsOfService defaults to <base>/terms when unset so existing
// clients still see a ToS URL; the richer fields (website, caaIdentities,
// externalAccountRequired) appear only when configured.
func (s *Server) directoryMeta(base string) map[string]any {
	meta := map[string]any{}
	if s.meta.TermsOfService != "" {
		meta["termsOfService"] = s.meta.TermsOfService
	} else {
		meta["termsOfService"] = base + "/terms"
	}
	if s.meta.Website != "" {
		meta["website"] = s.meta.Website
	}
	if len(s.meta.CAAIdentities) > 0 {
		meta["caaIdentities"] = s.meta.CAAIdentities
	}
	if s.meta.ExternalAccountRequired {
		meta["externalAccountRequired"] = true
	}
	// draft-ietf-acme-dns-persist-02 §4.1: a CA taking the hashed accounturi
	// advertises the prefix it hashes under (P1-ACCOUNTURI).
	if s.dnsPersist != nil && s.dnsPersist.hashed {
		meta["accountHashPrefix"] = DNSPersistAccountHashPrefix(base)
	}
	// The capability lets EAB clients request a private profile explicitly.
	// Its value is independent of which credentials or pins are configured.
	meta["credentialProfileSelection"] = true
	if name := s.defaultProfileName; name != "" {
		meta["profiles"] = map[string]string{
			name: "trstctl certificate profile " + name,
		}
	}
	return meta
}

func (s *Server) newNonce(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	source := sourceKey(r)
	if sharedBudget, ok := s.shared.(NonceSourceBudget); ok {
		allowed, err := sharedBudget.TakeNonceSource(r.Context(), source, s.quota.MaxNewNoncesPerSource, s.quota.SourceWindow)
		if err != nil {
			s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the shared ACME source budget is unavailable")
			return
		}
		if !allowed {
			s.rateLimited(w, r, "too many ACME newNonce requests from this source")
			return
		}
	} else {
		s.mu.Lock()
		s.pruneExpiredLocked(now)
		allowed := s.consumeSourceLocked(source, "nonce", now)
		s.mu.Unlock()
		if !allowed {
			s.rateLimited(w, r, "too many ACME newNonce requests from this source")
			return
		}
	}
	var nonce string
	var ok bool
	if s.shared == nil {
		s.mu.Lock()
		s.pruneExpiredLocked(now)
		nonce, ok = s.mintNonce(now)
		s.mu.Unlock()
	} else {
		var err error
		nonce, err = s.mintSharedNonce(r.Context(), now)
		if err != nil {
			s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the shared ACME nonce state is unavailable")
			return
		}
		ok = true
	}
	if !ok {
		s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "ACME nonce generation is unavailable")
		return
	}
	w.Header().Set("Replay-Nonce", nonce)
	w.Header().Set("Cache-Control", "no-store")
	addIndexLink(w, r)
	w.WriteHeader(http.StatusNoContent)
}

// jwsHandler is a POST handler that has already had its JWS verified; account is
// non-nil for kid-authenticated requests.
type jwsHandler func(w http.ResponseWriter, r *http.Request, msg *jose.ACMEMessage, acct *account)

// jws wraps a handler with JWS verification and single-use nonce enforcement,
// always returning a fresh Replay-Nonce.
func (s *Server) jws(h jwsHandler) http.HandlerFunc {
	return s.jwsWithAccountLock(h, false)
}

func (s *Server) jwsWithAccountLock(h jwsHandler, exclusive bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		maxBody := maxJWSBody
		if r.URL.Path == "/acme/new-account" || r.URL.Path == "/acme/key-change" ||
			(strings.HasPrefix(r.URL.Path, "/acme/acct/") && !strings.HasSuffix(r.URL.Path, "/orders")) {
			maxBody = maxAccountJWSBody
		}
		body, err := bodylimit.ReadAll(r.Body, int64(maxBody))
		if errors.Is(err, bodylimit.ErrTooLarge) {
			s.problem(w, r, http.StatusRequestEntityTooLarge, "malformed", "request body too large")
			return
		}
		if err != nil {
			s.problem(w, r, http.StatusBadRequest, "malformed", "cannot read request body")
			return
		}
		msg, err := jose.ParseACMEJWS(body)
		if err != nil {
			s.problem(w, r, http.StatusBadRequest, "malformed", err.Error())
			return
		}
		// RFC 8555 section 6.2: "jwk" and "kid" are mutually exclusive. A header
		// carrying both would be verified with the kid account's key while a
		// handler reads the unverified jwk member (C0451).
		if msg.Protected.Kid != "" && len(msg.Protected.JWK) > 0 {
			s.problem(w, r, http.StatusBadRequest, "malformed", "JWS protected header must not carry both jwk and kid")
			return
		}
		// RFC 8555 §6.4/6.4.1 binds the signed protected "url" string to
		// the exact HTTP request URL. Check it before touching the nonce: a
		// routing intermediary that changes path, authority, or scheme must not
		// redirect an otherwise valid account signature to another ACME action,
		// and its rejected attempt must not burn the client's one-use nonce.
		if msg.Protected.URL != requestURL(r) {
			s.problem(w, r, http.StatusUnauthorized, "unauthorized", "JWS protected url does not match request URL")
			return
		}

		if s.shared != nil {
			// P15-L7: a nonce any replica minted is taken once, here or there.
			redeemed, err := s.shared.RedeemNonce(r.Context(), msg.Protected.Nonce)
			if err != nil {
				s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the shared ACME nonce state is unavailable")
				return
			}
			if !redeemed {
				s.problem(w, r, http.StatusBadRequest, "badNonce", "unknown or used nonce")
				return
			}
		}
		s.mu.Lock()
		now := time.Now()
		s.pruneExpiredLocked(now)
		if s.shared == nil {
			if _, ok := s.nonces[msg.Protected.Nonce]; !ok {
				s.mu.Unlock()
				s.problem(w, r, http.StatusBadRequest, "badNonce", "unknown or used nonce")
				return
			}
			delete(s.nonces, msg.Protected.Nonce)
		}

		var acct *account
		var key *jose.ACMEKey
		if msg.Protected.Kid != "" {
			acct = s.accounts[msg.Protected.Kid]
			if acct == nil {
				s.mu.Unlock()
				s.problem(w, r, http.StatusBadRequest, "accountDoesNotExist", "unknown account")
				return
			}
			key = acct.key
		} else if len(msg.Protected.JWK) > 0 {
			key, err = jose.ACMEKeyFromJWK(msg.Protected.JWK)
			if err != nil {
				s.mu.Unlock()
				s.problem(w, r, http.StatusBadRequest, "badPublicKey", err.Error())
				return
			}
		} else {
			s.mu.Unlock()
			s.problem(w, r, http.StatusBadRequest, "malformed", "JWS has neither kid nor jwk")
			return
		}
		s.mu.Unlock()

		if err := msg.Verify(key); err != nil {
			s.problem(w, r, http.StatusUnauthorized, "unauthorized", "JWS verification failed")
			return
		}
		// A valid signature is necessary but an inactive or superseded account
		// key no longer authorizes a request. Also cover JWK-signed lookups: they
		// must not create a replacement account with the deactivated key.
		s.mu.Lock()
		known := acct
		if known == nil {
			known = s.byKey[key.Thumbprint()]
		}
		s.mu.Unlock()
		if known != nil {
			// Do not fill the protocol worker pool with requests waiting on one
			// account's slow CA or validation operation. The client can retry.
			locked := false
			if exclusive {
				locked = known.lifecycle.TryLock()
				if locked {
					defer known.lifecycle.Unlock()
				}
			} else {
				locked = known.lifecycle.TryRLock()
				if locked {
					defer known.lifecycle.RUnlock()
				}
			}
			if !locked {
				w.Header().Set("Retry-After", "1")
				s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "account has an operation in progress; retry")
				return
			}
			s.mu.Lock()
			active := known.status == statusValid && known.key.Thumbprint() == key.Thumbprint()
			s.mu.Unlock()
			if !active {
				s.problem(w, r, http.StatusUnauthorized, "unauthorized", "account is inactive or its key has changed")
				return
			}
		}

		// Every ACME response carries a fresh nonce.
		var nonce string
		var ok bool
		if s.shared == nil {
			s.mu.Lock()
			now = time.Now()
			s.pruneExpiredLocked(now)
			nonce, ok = s.mintNonce(now)
			s.mu.Unlock()
		} else {
			var err error
			nonce, err = s.mintSharedNonce(r.Context(), time.Now())
			if err != nil {
				s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the shared ACME nonce state is unavailable")
				return
			}
			ok = true
		}
		if !ok {
			s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "ACME nonce generation is unavailable")
			return
		}
		w.Header().Set("Replay-Nonce", nonce)
		addIndexLink(w, r)
		h(w, r, msg, acct)
	}
}

// newAccountRequest is the RFC 8555 §7.3 new-account request payload.
type newAccountRequest struct {
	Contact                []string        `json:"contact"`
	TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
	OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
	ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
}

func (s *Server) newAccount(w http.ResponseWriter, r *http.Request, msg *jose.ACMEMessage, _ *account) {
	key, err := jose.ACMEKeyFromJWK(msg.Protected.JWK)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "badPublicKey", err.Error())
		return
	}

	// The payload is optional (an empty body is a bare registration), but when
	// present it must be well-formed JSON.
	var req newAccountRequest
	if len(msg.Payload) > 0 {
		if err := json.Unmarshal(msg.Payload, &req); err != nil {
			s.problem(w, r, http.StatusBadRequest, "malformed", "cannot parse new-account request")
			return
		}
	}
	if err := validateAccountContacts(req.Contact); err != nil {
		s.problem(w, r, http.StatusBadRequest, "invalidContact", err.Error())
		return
	}

	thumb := key.Thumbprint()
	s.mu.Lock()
	now := time.Now()
	s.pruneExpiredLocked(now)
	acct := s.byKey[thumb]
	existed := acct != nil
	if existed && acct.status != statusValid {
		s.mu.Unlock()
		s.problem(w, r, http.StatusUnauthorized, "unauthorized", "account is inactive")
		return
	}

	// RFC 8555 §7.3.1: onlyReturnExisting asks the server to look up an existing
	// account WITHOUT creating one; if none exists it MUST return 400
	// accountDoesNotExist.
	if !existed && req.OnlyReturnExisting {
		s.mu.Unlock()
		s.problem(w, r, http.StatusBadRequest, "accountDoesNotExist", "no account exists for this key")
		return
	}

	if !existed {
		if !s.consumeSourceLocked(sourceKey(r), "account", now) {
			s.mu.Unlock()
			s.rateLimited(w, r, "too many ACME account creations from this source")
			return
		}
		// C0145: a mount at least half full gives back the slots of accounts
		// that registered and never ordered, and bounds anonymous
		// registrations across all sources, so the cap cannot be filled and
		// held by registrations alone.
		pressured := s.activeAccountsLocked() >= s.quota.MaxAccounts/2
		if pressured {
			if err := s.reclaimIdleAccountsLocked(r.Context(), now); err != nil {
				s.mu.Unlock()
				s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the account store is unavailable", err)
				return
			}
		}
		if s.activeAccountsLocked() >= s.quota.MaxAccounts {
			s.mu.Unlock()
			s.rateLimited(w, r, "too many ACME accounts on this tenant mount")
			return
		}
		if pressured && len(req.ExternalAccountBinding) == 0 && !s.consumeAnonymousAccountLocked(now) {
			s.mu.Unlock()
			s.rateLimited(w, r, "too many ACME accounts are being registered on this tenant mount without an external account binding")
			return
		}
		// RFC 8555 §7.3.4: when configured, external account binding proves
		// this ACME account key was pre-authorized by an external account.
		if s.meta.ExternalAccountRequired && len(req.ExternalAccountBinding) == 0 {
			s.mu.Unlock()
			s.problem(w, r, http.StatusBadRequest, "externalAccountRequired", "this CA requires an external account binding")
			return
		}
		boundEABKeyID := ""
		var boundEABCredential *eabCredential
		if len(req.ExternalAccountBinding) > 0 {
			eab, err := jose.ParseACMEJWS(req.ExternalAccountBinding)
			if err != nil {
				s.mu.Unlock()
				s.problem(w, r, http.StatusBadRequest, "malformed", "cannot parse external account binding")
				return
			}
			keyID := strings.TrimSpace(eab.Protected.Kid)
			cred := s.eabCredentials[keyID]
			if cred == nil {
				s.mu.Unlock()
				s.problem(w, r, http.StatusUnauthorized, "unauthorized", "unknown external account binding key id")
				return
			}
			// The credential's own state gates the door before the MAC is even
			// checked: a disabled, expired, or exhausted credential admits nothing
			// (B4). Refusing here rather than at the first order means the client
			// learns immediately, and the certificates already issued under this
			// credential are untouched.
			if ok, reason := cred.active(time.Now()); !ok {
				s.mu.Unlock()
				s.problem(w, r, http.StatusUnauthorized, "unauthorized", reason)
				return
			}
			var macKey []byte
			if cred.key != nil {
				macKey = cred.key.Bytes()
			}
			if macKey == nil {
				s.mu.Unlock()
				s.problem(w, r, http.StatusInternalServerError, "serverInternal", "external account binding key is unavailable")
				return
			}
			if err := eab.VerifyExternalAccountBinding(macKey, keyID, baseURL(r)+"/acme/new-account", thumb); err != nil {
				s.mu.Unlock()
				s.problem(w, r, http.StatusUnauthorized, "unauthorized", "external account binding verification failed")
				return
			}
			// Keep the kid. Discarding it here is what made every admitted account
			// identical and left nothing to scope, count, or switch off.
			boundEABKeyID, boundEABCredential = keyID, cred
		}
		acct = &account{
			lifecycle: &sync.RWMutex{},
			id:        thumb, url: baseURL(r) + "/acme/acct/" + s.nextID(), key: key,
			jwk: copyRawMessage(msg.Protected.JWK), contact: req.Contact, status: statusValid,
			eabKeyID: boundEABKeyID, createdAt: now,
		}
		if err := s.appendStateEventLocked(r.Context(), acmeEventAccountUpserted, accountEventFrom(acct, s.seq)); err != nil {
			s.mu.Unlock()
			s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the account store is unavailable", err)
			return
		}
		s.byKey[thumb] = acct
		s.accounts[acct.url] = acct
		if boundEABCredential != nil {
			boundEABCredential.recordAccountBound(time.Now())
		}
	}
	url := acct.url
	contact := append([]string(nil), acct.contact...)
	s.mu.Unlock()

	// A returning account is 200 OK; a freshly created one is 201 Created (§7.3.1).
	code := http.StatusCreated
	if existed {
		code = http.StatusOK
	}
	w.Header().Set("Location", url)
	body := map[string]any{"status": statusValid, "orders": url + "/orders"}
	if len(contact) > 0 {
		body["contact"] = contact
	}
	writeJSON(w, code, body)
}

func (s *Server) newOrder(w http.ResponseWriter, r *http.Request, msg *jose.ACMEMessage, acct *account) {
	if acct == nil {
		s.problem(w, r, http.StatusUnauthorized, "unauthorized", "newOrder requires an existing account (kid)")
		return
	}
	req, err := ParseOrderRequest(msg.Payload)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	if !req.NotAfter.IsZero() && !req.NotAfter.After(time.Now()) {
		s.problem(w, r, http.StatusBadRequest, "malformed", "acme: notAfter is in the past")
		return
	}
	s.mu.Lock()
	sourceNow := time.Now()
	s.pruneExpiredLocked(sourceNow)
	allowedSource := s.consumeSourceLocked(sourceKey(r), "order", sourceNow)
	s.mu.Unlock()
	if !allowedSource {
		s.rateLimited(w, r, "too many ACME newOrder requests from this source")
		return
	}
	// P15: an order naming email identifiers is an RFC 8823 S/MIME order; it
	// holds only email identifiers, each in a mail domain this server issues for.
	var emailAddresses []string
	if req.hasIdentifierType(IdentifierEmail) {
		addresses, problemType, detail := s.emailOrderIdentifiers(req)
		if problemType != "" {
			s.problem(w, r, http.StatusBadRequest, problemType, detail)
			return
		}
		emailAddresses = addresses
	}
	// The credential that admitted this account decides what it may ask for
	// (B4). This runs before any work is done and before any rate limiter, so a
	// denial costs nothing and is recorded against the credential rather than
	// disappearing into a generic rejection.
	eabGrant, eabDenial := s.authorizeOrderAgainstEAB(acct, req)
	eabCred := eabGrant.credential
	if eabDenial != "" {
		if eabCred != nil {
			eabCred.recordDenial(time.Now())
		}
		s.recordEABOrderDenial(r.Context(), acct, req, eabDenial)
		s.problem(w, r, http.StatusForbidden, "unauthorized", eabDenial)
		return
	}
	pinnedProfile := eabGrant.profile
	selectedProfile, profileProblem := s.selectOrderProfile(req.Profile, pinnedProfile)
	if emailAddresses != nil {
		selectedProfile, profileProblem = s.email.profile, ""
		if requested := strings.TrimSpace(req.Profile); requested != "" && requested != s.email.profile {
			profileProblem = "an S/MIME order is issued under profile " + strconv.Quote(s.email.profile)
		}
		if pinnedProfile != "" && pinnedProfile != s.email.profile {
			profileProblem = "this account's external account credential pins a profile that does not issue S/MIME certificates"
		}
	}
	if profileProblem != "" {
		s.problem(w, r, http.StatusBadRequest, "invalidProfile", profileProblem)
		return
	}
	policy, err := s.policyForProfile(r.Context(), selectedProfile)
	authMode := policy.mode
	if err != nil {
		s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the ACME certificate profile for this order is unavailable")
		return
	}
	// Internal-trust issuance requires mandatory EAB and an exact profile pin
	// on this account. The mount default grants no authority to skip DV.
	if authMode == profile.ACMEAuthModeTrustAuthenticated && emailAddresses != nil {
		s.problem(w, r, http.StatusForbidden, "unauthorized", "an S/MIME order always proves control of the mailbox")
		return
	}
	if authMode == profile.ACMEAuthModeTrustAuthenticated && (!eabGrant.required || selectedProfile == "" || pinnedProfile != selectedProfile) {
		s.problem(w, r, http.StatusForbidden, "unauthorized", "internal-trust ACME orders require mandatory EAB and a credential pinned to the issuing profile")
		return
	}
	if s.quota.MaxNewOrdersPerAccount > 0 && s.accountLimiter != nil {
		allowed, retryAfter, err := s.accountLimiter.AllowNewOrder(r.Context(), s.stateTenantID, acct.url, s.quota.MaxNewOrdersPerAccount)
		if err != nil {
			// N0226: the limiter's store error (pool, tenant routing, SQLSTATE
			// text) goes to the failure diagnosis, never the response body.
			s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the order rate limiter is unavailable", err)
			return
		}
		if !allowed {
			s.rateLimitedAfter(w, r, retryAfter, "too many ACME newOrder requests for this account")
			return
		}
	}
	challengeTypesByDomain := make(map[string][]string, len(req.Identifiers))
	pendingChallengeDelta := 0
	if emailAddresses != nil {
		for _, address := range emailAddresses {
			challengeTypesByDomain[address] = []string{ChallengeEmailReply00}
			pendingChallengeDelta++
		}
	} else {
		for _, id := range req.Identifiers {
			if authMode == profile.ACMEAuthModeTrustAuthenticated && !IsWildcard(id.Value) {
				continue
			}
			if err := s.checkWildcardPermission(r.Context(), policy, id.Value); err != nil {
				s.writeDVPolicyProblem(w, r, err)
				return
			}
			challengeTypes, err := s.challengeTypesForDomain(r.Context(), id.Value, selectedProfile)
			if err != nil {
				s.writeDVPolicyProblem(w, r, err)
				return
			}
			challengeTypesByDomain[id.Value] = challengeTypes
			pendingChallengeDelta += len(challengeTypes)
		}
	}
	base := baseURL(r)
	s.mu.Lock()
	now := time.Now()
	s.pruneExpiredLocked(now)
	if s.pendingOrdersLocked("") >= s.quota.MaxPendingOrders {
		s.mu.Unlock()
		s.rateLimited(w, r, "too many pending ACME orders")
		return
	}
	if s.pendingOrdersLocked(acct.url) >= s.quota.MaxPendingOrdersPerAccount {
		s.mu.Unlock()
		s.rateLimited(w, r, "too many pending ACME orders for this account")
		return
	}
	values := req.Domains()
	identType := ""
	if emailAddresses != nil {
		values, identType = emailAddresses, IdentifierEmail
	}
	// Only the identifiers that actually need proof consume pending work.
	pendingAuthzDelta := len(challengeTypesByDomain)
	globalPending, accountPending, credentialPending := s.pendingWorkLocked(acct)
	if globalPending.authorizations+pendingAuthzDelta > s.quota.MaxPendingAuthorizations {
		s.mu.Unlock()
		s.rateLimited(w, r, "too many pending ACME authorizations")
		return
	}
	if globalPending.challenges+pendingChallengeDelta > s.quota.MaxPendingChallenges {
		s.mu.Unlock()
		s.rateLimited(w, r, "too many pending ACME challenges")
		return
	}
	if accountPending.authorizations+pendingAuthzDelta > s.quota.MaxPendingAuthorizationsPerAccount ||
		accountPending.challenges+pendingChallengeDelta > s.quota.MaxPendingChallengesPerAccount {
		s.mu.Unlock()
		s.rateLimited(w, r, "too much pending ACME challenge work for this account")
		return
	}
	if eabCred != nil && (credentialPending.authorizations+pendingAuthzDelta > s.quota.MaxPendingAuthorizationsPerEAB ||
		credentialPending.challenges+pendingChallengeDelta > s.quota.MaxPendingChallengesPerEAB) {
		s.mu.Unlock()
		s.rateLimited(w, r, "too much pending ACME challenge work for this external account credential")
		return
	}
	orderStatus := statusPending
	if pendingAuthzDelta == 0 {
		orderStatus = statusReady
	}
	o := &order{id: s.nextID(), accountURL: acct.url, status: orderStatus, authMode: authMode, replaces: req.Replaces, profile: selectedProfile, notAfter: req.NotAfter, identType: identType, createdAt: now}
	// Persist this identity before issuance. A new order must renew even when
	// the client reuses identical CSR bytes; retries must recover the same mint.
	o.issuanceKey = ca.ProviderIdempotencyKey(strings.Join([]string{"acme-order-v1", s.stateTenantID, acct.url, o.id}, "\x00"))
	var authzURLs []string
	var authzs []*authorization
	var mails []EmailChallengeMail
	for _, value := range values {
		o.domains = append(o.domains, value)
		az := &authorization{id: s.nextID(), orderID: o.id, domain: value, identType: identType, status: statusPending, createdAt: now}
		challengeTypes := challengeTypesByDomain[value]
		if authMode == profile.ACMEAuthModeTrustAuthenticated && !IsWildcard(value) {
			az.status = statusValid
			challengeTypes = []string{ChallengeHTTP01}
		}
		for _, ct := range challengeTypes {
			ch := &challenge{id: s.nextID(), typ: ct, token: randomToken(), status: az.status, authzID: az.id}
			if ct == ChallengeEmailReply00 {
				mails = append(mails, s.newEmailChallenge(ch, value, acct.key.Thumbprint(), now))
			}
			az.challenges = append(az.challenges, ch)
		}
		authzs = append(authzs, az)
		o.authzIDs = append(o.authzIDs, az.id)
		authzURLs = append(authzURLs, base+"/acme/authz/"+az.id)
	}
	denial, err := s.appendOrderWithEABQuotaLocked(r.Context(), orderCreatedEventFrom(o, authzs, s.seq), acct, req, pinnedProfile)
	if err != nil {
		s.mu.Unlock()
		s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the order store is unavailable", err)
		return
	}
	if denial != "" {
		s.mu.Unlock()
		if eabCred != nil {
			eabCred.recordDenial(time.Now())
		}
		s.recordEABOrderDenial(r.Context(), acct, req, denial)
		s.problem(w, r, http.StatusForbidden, "unauthorized", denial)
		return
	}
	for _, az := range authzs {
		s.authzs[az.id] = az
		for _, ch := range az.challenges {
			s.challenges[ch.id] = ch
		}
	}
	s.orders[o.id] = o
	if owner := s.accounts[o.accountURL]; owner != nil {
		owner.ordered = true
	}
	// Count the order against the credential only once it exists (B4), and while
	// s.mu is still held so a concurrent newOrder sees it (M0053).
	if eabCred != nil {
		eabCred.recordOrder(time.Now())
	}
	orderURL := base + "/acme/order/" + o.id
	s.mu.Unlock()

	// P15: the challenge mail goes out after the order exists (RFC 8823 §3
	// step 4), through the outbox; it carries token-part1, which the state does not.
	for _, mail := range mails {
		if err := s.email.mailer.QueueChallengeMail(r.Context(), mail); err != nil {
			s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the challenge mail could not be queued", err)
			return
		}
	}

	w.Header().Set("Location", orderURL)
	writeJSON(w, http.StatusCreated, s.orderJSON(base, o, authzURLs))
}

func (s *Server) getAuthz(w http.ResponseWriter, r *http.Request, _ *jose.ACMEMessage, acct *account) {
	base := baseURL(r)
	s.mu.Lock()
	az := s.authzs[r.PathValue("id")]
	var owner string
	if az != nil {
		if o := s.orders[az.orderID]; o != nil {
			owner = o.accountURL
		}
	}
	s.mu.Unlock()
	if az == nil {
		s.problem(w, r, http.StatusNotFound, "malformed", "no such authorization")
		return
	}
	if !s.accountOwns(owner, acct) {
		s.problem(w, r, http.StatusNotFound, "malformed", "no such authorization")
		return
	}
	writeJSON(w, http.StatusOK, s.authzJSON(base, az))
}

func (s *Server) acceptChallenge(w http.ResponseWriter, r *http.Request, msg *jose.ACMEMessage, acct *account) {
	base := baseURL(r)
	s.mu.Lock()
	ch := s.challenges[r.PathValue("id")]
	if ch == nil {
		s.mu.Unlock()
		s.problem(w, r, http.StatusNotFound, "malformed", "no such challenge")
		return
	}
	az := s.authzs[ch.authzID]
	if az == nil {
		s.mu.Unlock()
		s.problem(w, r, http.StatusNotFound, "malformed", "no such authorization")
		return
	}
	o := s.orders[az.orderID]
	if o == nil {
		s.mu.Unlock()
		s.problem(w, r, http.StatusNotFound, "malformed", "no such order")
		return
	}
	// Responding to a challenge is scoped to the account that owns it (RFC 8555
	// §7.5.1), same as fetching the order, authorization or certificate. Those
	// three check ownership and this one did not, so any registered account could
	// drive validation state on another account's authorization by challenge ID —
	// and for device-attest-01, bind its own key attestation to that
	// authorization. Checked under the lock, before anything is acted on. 404
	// rather than 403: a non-owner should not learn the challenge exists.
	if !s.accountOwns(o.accountURL, acct) {
		s.mu.Unlock()
		s.problem(w, r, http.StatusNotFound, "malformed", "no such challenge")
		return
	}
	if ch.typ == ChallengeEmailReply00 {
		// RFC 8823 §3 step 7: the client says it has replied. The reply itself
		// validates the challenge when the intake verifies it (AcceptEmailReply),
		// before or after this POST; until then the challenge is processing.
		// The reply may have validated the authorization already, so this
		// POST is answered whatever the authorization's state; it only ever
		// moves a pending challenge of a pending authorization to processing.
		if ch.status == statusPending && az.status == statusPending && o.status == statusPending {
			ch.status = statusProcessing
		}
		out := s.challengeJSON(base, ch)
		s.mu.Unlock()
		addLink(w, base+"/acme/authz/"+az.id, "up")
		writeJSON(w, http.StatusOK, out)
		return
	}
	// C0412: a challenge answered after its authorization is valid or its order
	// has moved on (a sibling method, a late device attestation) is refused: no
	// validation runs, no state event is written, and no attestation is bound to
	// an order that is no longer pending.
	if az.status != statusPending || o.status != statusPending {
		s.mu.Unlock()
		s.problem(w, r, http.StatusBadRequest, "unauthorized", "challenge is not pending")
		return
	}
	s.mu.Unlock()
	r = withACMEDiagnosticIdentity(r, "dns:"+strings.ToLower(strings.TrimSpace(az.domain)))

	if IsWildcard(az.domain) {
		policy, err := s.policyForProfile(r.Context(), o.profile)
		if err != nil {
			s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the ACME certificate profile for this order is unavailable")
			return
		}
		if err := s.checkWildcardPermission(r.Context(), policy, az.domain); err != nil {
			s.writeDVPolicyProblem(w, r, err)
			return
		}
	}
	if err := s.challengeAllowed(r.Context(), az.domain, ch.typ, o.profile); err != nil {
		s.writeDVPolicyProblem(w, r, err)
		return
	}

	var attested deviceAttestationOutcome
	var cleanup func(context.Context) error
	switch ch.typ {
	case ChallengeDeviceAttest01:
		var err error
		attested, err = s.validateDeviceAttestation(r.Context(), msg, acct, ch, az, o)
		if err != nil {
			s.problem(w, r, http.StatusBadRequest, "unauthorized", "challenge validation failed: "+err.Error())
			return
		}
	case ChallengeDNSPersist01:
		if err := s.checkManagedCAA(r.Context(), az.domain); err != nil {
			s.writeValidationRefusal(w, r, err)
			return
		}
		if err := s.validateDNSPersist(r.Context(), az.domain, acct); err != nil {
			s.writeValidationRefusal(w, r, err)
			return
		}
	default:
		keyAuth := ch.token + "." + acct.key.Thumbprint()
		if ch.typ != ChallengeDNS01 {
			// M0084: the tenant CAA policy applies to every validation method
			// for a managed domain, not only DNS-01.
			if err := s.checkManagedCAA(r.Context(), az.domain); err != nil {
				s.writeValidationRefusal(w, r, err)
				return
			}
		}
		if ch.typ == ChallengeDNS01 {
			var err error
			if s.dns01Automation != nil && s.eabAllowsDNS01Publication(acct, az.domain) {
				cleanup, err = s.dns01Automation.Present(r.Context(), s.stateTenantID, az.domain, ch.token, keyAuth)
			} else if policy, ok := s.dvPolicy.(dns01CAAPolicy); ok {
				err = policy.CheckDNS01CAA(r.Context(), s.stateTenantID, az.domain)
			}
			if err != nil {
				s.writeValidationRefusal(w, r, err)
				return
			}
		}
		validateErr := s.validator.Validate(r.Context(), ch.typ, az.domain, ch.token, keyAuth)
		if cleanup != nil && validateErr != nil {
			_ = cleanup(context.WithoutCancel(r.Context()))
		}
		if validateErr != nil {
			// C0450: the cause (resolver or SSRF-guard text) stays server-side.
			// A dns-01 record that was read and did not match is the client's
			// own record, so that one message is passed on.
			validators, _ := s.validator.(Validators)
			if failure := challengeFailure(ch.typ, az.domain, validateErr, validators.Network); failure != nil {
				s.problemWithError(w, r, http.StatusBadRequest, failure.Problem(), failure.ClientDetail(), failure)
				return
			}
			detail := "challenge validation failed"
			if (ch.typ != ChallengeHTTP01 && ch.typ != ChallengeDNS01) || errors.Is(validateErr, errDNS01Mismatch) {
				detail += ": " + validateErr.Error()
			}
			cause, problemType := validateErr, "unauthorized"
			if ch.typ == ChallengeDNS01 && !errors.Is(validateErr, errDNS01Mismatch) {
				cause = fmt.Errorf("%w: %w", enrollmentdiag.ErrChallengeNotVisible, validateErr)
				problemType = "dns"
				detail = "The server could not read the TXT record at " + DNS01RecordName(az.domain) + "."
				if cleanup == nil {
					// The client publishes this record; this server did not.
					record := DNS01RecordName(az.domain)
					cause = &enrollmentdiag.ClientRecordFailure{Record: record, Target: validators.alias(r.Context(), record), Err: validateErr}
					detail += " Your ACME client publishes that record. If the name is an alias (CNAME), publish it at the alias target."
				}
			}
			s.problemWithError(w, r, http.StatusBadRequest, problemType, detail, cause)
			return
		}
	}

	s.mu.Lock()
	ch = s.challenges[r.PathValue("id")]
	if ch == nil {
		s.mu.Unlock()
		s.problem(w, r, http.StatusNotFound, "malformed", "no such challenge")
		return
	}
	if ch.status != statusPending {
		s.mu.Unlock()
		s.problem(w, r, http.StatusBadRequest, "unauthorized", "challenge is not pending")
		return
	}
	az = s.authzs[ch.authzID]
	if az == nil {
		s.mu.Unlock()
		s.problem(w, r, http.StatusNotFound, "malformed", "no such authorization")
		return
	}
	o = s.orders[az.orderID]
	orderStatus := ""
	if o != nil {
		orderStatus = o.status
		ready := true
		for _, id := range o.authzIDs {
			if id == az.id {
				continue
			}
			if other := s.authzs[id]; other == nil || other.status != statusValid {
				ready = false
				break
			}
		}
		// An order only moves forward: a late sibling challenge on an order
		// that is already processing, valid or invalid must not send it back
		// to ready (C0412).
		if ready && o.status == statusPending {
			orderStatus = statusReady
		}
	}
	event := challengeValidatedEventFrom(ch, az, o, orderStatus)
	if len(attested.keyDigest) > 0 {
		event.AttestedKeySHA256 = base64.RawURLEncoding.EncodeToString(attested.keyDigest)
		event.DeviceAttestation = attested.evidence
		event.FactoryBirth = attested.factoryBirth
	}
	if err := s.appendStateEventLocked(r.Context(), acmeEventChallengeValidated, event); err != nil {
		s.mu.Unlock()
		s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the challenge state store is unavailable", err)
		return
	}
	ch.status = statusValid
	az.status = statusValid
	if o := s.orders[az.orderID]; o != nil {
		if event.AttestedKeySHA256 != "" {
			o.attestedKeySHA256 = event.AttestedKeySHA256
		}
		if event.DeviceAttestation != nil {
			o.deviceAttestation = event.DeviceAttestation
		}
		if event.FactoryBirth != nil {
			o.factoryBirth = event.FactoryBirth
		}
		if s.allAuthzValid(o) && o.status == statusPending {
			o.status = statusReady
		}
	}
	s.mu.Unlock()

	if cleanup != nil {
		_ = cleanup(context.WithoutCancel(r.Context()))
	}
	addLink(w, base+"/acme/authz/"+az.id, "up")
	writeJSON(w, http.StatusOK, s.challengeJSON(base, ch))
}

func (s *Server) getOrder(w http.ResponseWriter, r *http.Request, _ *jose.ACMEMessage, acct *account) {
	base := baseURL(r)
	s.mu.Lock()
	o := s.orders[r.PathValue("id")]
	var authzURLs []string
	if o != nil {
		for _, id := range o.authzIDs {
			authzURLs = append(authzURLs, base+"/acme/authz/"+id)
		}
	}
	s.mu.Unlock()
	if o == nil {
		s.problem(w, r, http.StatusNotFound, "malformed", "no such order")
		return
	}
	if !s.accountOwns(o.accountURL, acct) {
		s.problem(w, r, http.StatusNotFound, "malformed", "no such order")
		return
	}
	writeJSON(w, http.StatusOK, s.orderJSON(base, o, authzURLs))
}

func (s *Server) finalize(w http.ResponseWriter, r *http.Request, msg *jose.ACMEMessage, acct *account) {
	base := baseURL(r)
	s.mu.Lock()
	o := s.orders[r.PathValue("id")]
	// RFC 8555 objects belong to the account that created them, and the check
	// runs INSIDE the locked block BEFORE any state changes (AUD-201 follow-up
	// G1/V15): the claim used to flip statusReady -> statusProcessing first and
	// verify ownership only after unlocking, so a non-owner — order IDs are
	// sequential and guessable, and acct can even be nil for jwk-signed posts —
	// could repeatedly flip a victim's ready order into processing and starve
	// the owner's own finalize with 403 orderNotReady. The denial is
	// deliberately indistinguishable from "no such order" so the endpoint is
	// not an existence oracle.
	if o == nil || !s.accountOwns(o.accountURL, acct) {
		s.mu.Unlock()
		s.problem(w, r, http.StatusNotFound, "malformed", "no such order")
		return
	}
	// C0454: an order opened before binding became mandatory is not finalized
	// for an account that still has none.
	if s.meta.ExternalAccountRequired && acct != nil && acct.eabKeyID == "" && o.status != statusValid {
		s.mu.Unlock()
		s.problem(w, r, http.StatusForbidden, "externalAccountRequired", eabUnboundAccountDenial)
		return
	}
	replayValid := o.status == statusValid && o.certID != ""
	var replayAuthzURLs []string
	if replayValid {
		replayAuthzURLs = s.orderAuthzURLs(base, o)
	}
	// Claim the order while still holding the lock. The readiness check used to
	// happen AFTER this unlock, so two concurrent finalize requests both saw
	// "ready" and both went on to mint — one order, two certificates. Flipping
	// the status here makes the claim atomic: the loser sees "processing".
	claimed := false
	if !replayValid && o.status == statusReady {
		o.status = statusProcessing
		claimed = true
	}
	// Capture the status for the not-ready branch while the lock is held — the
	// old code re-read o.status after unlocking, a data race.
	statusAtClaim := o.status
	s.mu.Unlock()
	// Release the claim if this request does not go on to issue, so a transient
	// failure does not wedge the order in "processing" forever.
	issued := false
	defer func() {
		if claimed && !issued {
			s.mu.Lock()
			if o.status == statusProcessing {
				o.status = statusReady
			}
			s.mu.Unlock()
		}
	}()
	if replayValid {
		writeJSON(w, http.StatusOK, s.orderJSON(base, o, replayAuthzURLs))
		return
	}
	if !claimed {
		if statusAtClaim == statusProcessing {
			s.problem(w, r, http.StatusForbidden, "orderNotReady", "order finalization is already in progress")
			return
		}
		s.problem(w, r, http.StatusForbidden, "orderNotReady", "order is not ready to finalize")
		return
	}
	if s.shared != nil {
		// P15-L7: the claim above is this process's; replicas sharing the state
		// also claim the order where all of them see it, so only one issues.
		held, err := s.shared.ClaimFinalize(r.Context(), o.id, time.Now().Add(finalizeClaimTTL))
		if err != nil {
			s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the shared ACME finalize claim is unavailable")
			return
		}
		if !held {
			s.problem(w, r, http.StatusForbidden, "orderNotReady", "order finalization is already in progress")
			return
		}
		defer func() {
			if !issued {
				_ = s.shared.ReleaseFinalize(context.WithoutCancel(r.Context()), o.id)
			}
		}()
	}
	// M0084: the tenant's own CAA issuer, when set, is checked for every
	// identifier at the one step every order passes, so no challenge type and
	// no pre-authorized order goes around it.
	s.mu.Lock()
	orderNames := make([]string, 0, len(o.authzIDs))
	for _, id := range o.authzIDs {
		if az := s.authzs[id]; az != nil {
			orderNames = append(orderNames, az.domain)
		}
	}
	s.mu.Unlock()
	if err := s.checkTenantCAA(r.Context(), orderNames, o.identType == IdentifierEmail); err != nil {
		// The cause (resolver text, the governing name) stays server-side (C0450).
		s.problemWithError(w, r, http.StatusForbidden, "caa", "the CAA records for this order do not allow this CA to issue", err)
		return
	}
	var policy orderPolicy
	if o.authMode == profile.ACMEAuthModeTrustAuthenticated || slices.ContainsFunc(o.domains, IsWildcard) {
		var err error
		policy, err = s.policyForProfile(r.Context(), o.profile)
		if err != nil {
			s.problem(w, r, http.StatusServiceUnavailable, "serverInternal", "the ACME certificate profile for this order is unavailable")
			return
		}
	}
	if o.authMode == profile.ACMEAuthModeTrustAuthenticated || policy.mode == profile.ACMEAuthModeTrustAuthenticated {
		// Recheck the retained profile and the account's current pin. An
		// unnamed order cannot prove which profile its grant authorized.
		s.mu.Lock()
		credential := s.eabCredentials[acct.eabKeyID]
		authorized := s.meta.ExternalAccountRequired && o.profile != "" &&
			credential != nil && strings.TrimSpace(credential.policy.Profile) == o.profile &&
			credential.pendingFinalizationAllowed(time.Now())
		s.mu.Unlock()
		if o.authMode != policy.mode || !authorized {
			s.problem(w, r, http.StatusForbidden, "unauthorized", "internal-trust ACME authorization is no longer active")
			return
		}
	}
	for _, domain := range o.domains {
		if !IsWildcard(domain) {
			continue
		}
		if err := s.checkWildcardPermission(r.Context(), policy, domain); err != nil {
			s.writeDVPolicyProblem(w, r, err)
			return
		}
		method := s.wildcardProof(o, domain)
		if method == "" {
			s.problem(w, r, http.StatusForbidden, "unauthorized", "wildcard DNS proof is missing. Start a new ACME order.")
			return
		}
		if err := s.challengeAllowed(r.Context(), domain, method, o.profile); err != nil {
			s.writeDVPolicyProblem(w, r, err)
			return
		}
	}
	csr, err := ParseFinalizeRequest(msg.Payload)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "badCSR", err.Error())
		return
	}
	if o.attestedKeySHA256 != "" {
		digest, err := deviceattest.CSRPublicKeySHA256(csr)
		if err != nil {
			s.problem(w, r, http.StatusBadRequest, "badCSR", err.Error())
			return
		}
		if base64.RawURLEncoding.EncodeToString(digest) != o.attestedKeySHA256 {
			s.problem(w, r, http.StatusBadRequest, "badCSR", "finalize CSR does not contain the attested key")
			return
		}
	}

	// RFC 8555 §7.4: the finalize CSR MUST indicate the exact same set of
	// identifiers as the order. Without this the order's validated identifiers
	// are advisory — DNSNames below is passed to the CA but every in-process CA
	// takes its names from the CSR (internal/ca/ca.go documents exactly that),
	// so an account that validated one domain it controls could finalize with a
	// CSR for any other name and receive a certificate for it.
	//
	// This reads the CSR's names but does NOT verify its signature, so the
	// opaque-bytes seam is intact: proof-of-possession remains the licensed
	// issuer's job, and a CSR whose subject algorithm the core parser cannot
	// verify still reaches the CA unchanged.
	dnsNames := o.domains
	if o.identType == IdentifierEmail {
		// P15: RFC 8823 §3 step 8 and §3.3 — the CSR names exactly the order's
		// addresses and asks for a signing-only key usage.
		if err := csrEmailIdentifiersMatchOrder(csr, o.domains); err != nil {
			s.problem(w, r, http.StatusBadRequest, "badCSR", err.Error())
			return
		}
		dnsNames = nil
	} else if err := csrIdentifiersMatchOrder(csr, o.domains); err != nil {
		s.problem(w, r, http.StatusBadRequest, "badCSR", err.Error())
		return
	}

	// C0455: the factory grant was given when the challenge was answered, up
	// to a day ago. Ask the factory again before minting.
	if o.factoryBirth != nil {
		identifier := ""
		if len(o.domains) > 0 {
			identifier = o.domains[0]
		}
		if err := s.confirmFactoryFirstBoot(r.Context(), identifier, *o.factoryBirth, csr); err != nil {
			s.problemWithError(w, r, http.StatusForbidden, "unauthorized", "factory first boot is no longer allowed for this order: "+err.Error(), err)
			return
		}
	}

	cert, err := s.ca.Issue(r.Context(), ca.IssueRequest{
		CSR: csr, DNSNames: dnsNames, TTL: o.requestedLifetime(time.Now()),
		ProviderIdempotencyKey: o.issuanceKey,
		Requester:              "acme:" + o.accountURL,
		// A55/A56: the profile the order selected; empty keeps the mount default.
		ProfileName: o.profile, Protocol: "acme",
		// A131: a device-bound attested key becomes a device-bound custody
		// claim on the certificate, with this evidence.
		DeviceAttestation: o.deviceAttestation.issueEvidence(),
		RenewsLeafDER:     s.earlierLeafOfAccount(o),
	})
	if err != nil {
		if detail := crypto.SubjectKeyRefusalDetail(err); detail != "" {
			// RFC 8555 §7.4: an unacceptable CSR, here its key, is badCSR.
			s.problemWithError(w, r, http.StatusBadRequest, "badCSR", detail, err)
			return
		}
		var protected *profile.NameProtectedError
		if errors.As(err, &protected) {
			s.problemWithError(w, r, http.StatusForbidden, "unauthorized", protected.Error(), err)
			return
		}
		if errors.Is(err, profile.ErrApprovalRequired) {
			s.problemWithError(w, r, http.StatusForbidden, "unauthorized", "This request requires certificate approval outside ACME.", err)
			return
		}
		// P15-L10: the certificate profile refusing the request is the
		// client's error (RFC 8555 §6.7): a name it does not permit is
		// rejectedIdentifier, anything else badCSR. A 500 told the client to
		// retry a request that can never succeed.
		var refusal *profile.Refusal
		if errors.As(err, &refusal) {
			problem := "badCSR"
			if refusal.Identifier {
				problem = "rejectedIdentifier"
			}
			s.problemWithError(w, r, http.StatusBadRequest, problem, refusal.Error(), err)
			return
		}
		if reason, retryAfter, undecided := enrollmentdiag.Undecided(err); undecided {
			// The order stays ready, so the client may finalize it again.
			w.Header().Set("Retry-After", retryAfter)
			s.problemWithError(w, r, http.StatusServiceUnavailable, "serverInternal", reason+"; finalize this order again", err)
			return
		}
		// N0226: only a typed issuing-profile refusal is named to the client,
		// because the operator needs it to fix the profile and it describes
		// configuration, not internals. Store and signer errors stay closed.
		detail := "issuance failed"
		if crypto.IsLeafProfileViolation(err) {
			detail = "issuance failed: " + leafProfileRefusalText(err)
		}
		s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", detail, err)
		return
	}
	// P12-L2: a factory device's first boot over ACME is recorded as its EST
	// first boot is, against the birth certificate that answered the order.
	if o.factoryBirth != nil {
		if err := s.recordFactoryFirstBoot(r.Context(), *o.factoryBirth, csr, cert.CertificatePEM); err != nil {
			s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "recording the device's first boot failed", err)
			return
		}
	}

	s.mu.Lock()
	certID := s.nextID()
	payload := certificateIssuedEventFrom(o.id, certID, acct.url, cert.CertificatePEM, cert.Serial, s.seq)
	if err := s.appendStateEventLocked(r.Context(), acmeEventCertificateIssued, payload); err != nil {
		s.mu.Unlock()
		s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the certificate state store is unavailable", err)
		return
	}
	if err := s.applyCertificateIssuedEventLocked(payload); err != nil {
		s.mu.Unlock()
		s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the certificate state store is unavailable", err)
		return
	}
	authzURLs := s.orderAuthzURLs(base, o)
	// The claim taken at entry is now consumed: applyCertificateIssuedEventLocked
	// has moved the order to its issued state, so the deferred release must not
	// put it back to "ready".
	issued = true
	s.mu.Unlock()

	w.Header().Set("Location", base+"/acme/order/"+o.id)
	writeJSON(w, http.StatusOK, s.orderJSON(base, o, authzURLs))
}

func (s *Server) orderAuthzURLs(base string, o *order) []string {
	authzURLs := make([]string, 0, len(o.authzIDs))
	for _, id := range o.authzIDs {
		authzURLs = append(authzURLs, base+"/acme/authz/"+id)
	}
	return authzURLs
}

func (s *Server) getCert(w http.ResponseWriter, r *http.Request, _ *jose.ACMEMessage, acct *account) {
	certID := r.PathValue("id")
	s.mu.Lock()
	pem := s.certs[certID]
	owner, known := s.certOwner[certID]
	s.mu.Unlock()
	if pem == nil {
		s.problem(w, r, http.StatusNotFound, "malformed", "no such certificate")
		return
	}
	// A certificate with no recorded issuing account cannot be shown to be the
	// caller's, so it is not served rather than served to everyone.
	if !known || !s.accountOwns(owner, acct) {
		s.problem(w, r, http.StatusNotFound, "malformed", "no such certificate")
		return
	}
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	_, _ = w.Write(pem)
}

// keyChange implements account key rollover (RFC 8555 §7.3.5). The OUTER JWS is
// kid-authenticated with the OLD account key (verified by the jws wrapper). Its
// payload is an INNER JWS, signed by the NEW key, whose protected header carries the
// new key as `jwk` and whose payload is {"account": <acctURL>, "oldKey": <oldKey>}.
// The server checks possession of the new key (inner signature), that the inner
// `account`/`oldKey` match the requesting account, and that the new key is not
// already bound to another account, then rotates the account key.
func (s *Server) keyChange(w http.ResponseWriter, r *http.Request, msg *jose.ACMEMessage, acct *account) {
	if acct == nil {
		// §7.3.5: keyChange MUST be kid-authenticated by the existing account.
		s.problem(w, r, http.StatusUnauthorized, "unauthorized", "keyChange requires an existing account (kid)")
		return
	}
	inner, err := jose.ParseACMEJWS(msg.Payload)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "keyChange inner JWS: "+err.Error())
		return
	}
	// RFC 8555 §7.3.5: the inner JWS names the same URL as the outer one and has
	// no nonce, so it cannot be replayed to another endpoint or reused (C0412).
	if inner.Protected.URL != msg.Protected.URL || inner.Protected.Nonce != "" {
		s.problem(w, r, http.StatusBadRequest, "malformed", "keyChange inner JWS must carry the keyChange url and no nonce")
		return
	}
	newKey, err := jose.ACMEKeyFromJWK(inner.Protected.JWK)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "badPublicKey", "keyChange new key: "+err.Error())
		return
	}
	// The inner JWS must be signed by the new key (proof of possession).
	if err := inner.Verify(newKey); err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "keyChange inner JWS not signed by the new key")
		return
	}
	body, err := ParseKeyChangeInner(inner.Payload)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	oldKey, err := jose.ACMEKeyFromJWK(body.OldKey)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", "keyChange oldKey: "+err.Error())
		return
	}
	// The inner payload must name THIS account and its CURRENT key.
	if body.Account != acct.url {
		s.problem(w, r, http.StatusForbidden, "unauthorized", "keyChange account URL does not match the authenticated account")
		return
	}
	if !s.admitAccountMutation(w, r, acct) {
		return
	}
	newThumb := newKey.Thumbprint()
	s.mu.Lock()
	if oldKey.Thumbprint() != acct.key.Thumbprint() {
		s.mu.Unlock()
		s.problem(w, r, http.StatusForbidden, "unauthorized", "keyChange oldKey does not match the account's current key")
		return
	}
	// The new key must not already be in use by a different account (§7.3.5: 409).
	if other := s.byKey[newThumb]; other != nil && other.url != acct.url {
		s.mu.Unlock()
		w.Header().Set("Location", other.url)
		s.problem(w, r, http.StatusConflict, "accountDoesNotExist", "the new key is already in use by another account")
		return
	}
	// Rotate: re-key the thumbprint index and swap the account's verifying key.
	updated := *acct
	updated.id = newThumb
	updated.key = newKey
	updated.jwk = copyRawMessage(inner.Protected.JWK)
	if err := s.appendStateEventLocked(r.Context(), acmeEventAccountUpserted, accountEventFrom(&updated, 0)); err != nil {
		s.mu.Unlock()
		s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the account store is unavailable", err)
		return
	}
	delete(s.byKey, acct.key.Thumbprint())
	acct.priorThumbprints = withPriorThumbprint(acct.priorThumbprints, acct.id, newThumb)
	acct.key = newKey
	acct.id = newThumb
	acct.jwk = updated.jwk
	s.byKey[newThumb] = acct
	url := acct.url
	s.mu.Unlock()

	w.Header().Set("Location", url)
	writeJSON(w, http.StatusOK, map[string]any{"status": statusValid, "orders": url + "/orders"})
}

// revokeCert implements certificate revocation (RFC 8555 §7.6). The request is
// authorized EITHER by the account that issued the certificate (kid JWS) OR by the
// certificate's own key pair (jwk JWS whose embedded key matches the certificate).
// On success the certificate's serial is recorded revoked; a served deployment
// routes this to the revocation service / OCSP-CRL store (tracked as the served
// wire-in, EXC-WIRE-02). A double revocation returns 400 alreadyRevoked.
func (s *Server) revokeCert(w http.ResponseWriter, r *http.Request, msg *jose.ACMEMessage, acct *account) {
	req, err := ParseRevokeRequest(msg.Payload)
	if err != nil {
		s.problem(w, r, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	fp := certFingerprint(req.CertDER)
	if fp == "" {
		s.problem(w, r, http.StatusBadRequest, "malformed", "revoke certificate does not parse")
		return
	}

	s.mu.Lock()
	ic := s.issued[fp]
	if ic == nil {
		s.mu.Unlock()
		// §7.6: the server does not have a record of this certificate.
		s.problem(w, r, http.StatusNotFound, "malformed", "no such certificate")
		return
	}
	if _, done := s.revoked[fp]; done {
		s.mu.Unlock()
		s.problem(w, r, http.StatusBadRequest, "alreadyRevoked", "certificate is already revoked")
		return
	}
	authorized := false
	switch {
	case acct != nil:
		// Account-key path: the account that ordered the certificate may revoke it.
		authorized = ic.accountURL == acct.url
	case len(msg.Protected.JWK) > 0:
		// Certificate-key path: the embedded JWK must be the certificate's key.
		if reqKey, kerr := jose.ACMEKeyFromJWK(msg.Protected.JWK); kerr == nil {
			authorized = ic.keyThumb != "" && reqKey.Thumbprint() == ic.keyThumb
		}
	}
	if !authorized {
		s.mu.Unlock()
		s.problem(w, r, http.StatusForbidden, "unauthorized", "not authorized to revoke this certificate")
		return
	}
	revReq := RevocationRequest{Fingerprint: fp, Serial: ic.serial, Reason: req.Reason, CertDER: req.CertDER}
	hook := s.revokeHook
	revokedAt := time.Now()
	s.mu.Unlock()

	if hook != nil {
		if err := hook(r.Context(), revReq); err != nil {
			if errors.Is(err, ErrRevocationRefused) {
				s.problem(w, r, http.StatusForbidden, "unauthorized", err.Error())
				return
			}
			s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "revocation failed", err)
			return
		}
	}

	s.mu.Lock()
	if _, done := s.revoked[fp]; !done {
		payload := acmeCertificateRevokedEvent{Fingerprint: fp, Serial: ic.serial, Reason: req.Reason, At: revokedAt}
		if err := s.appendStateEventLocked(r.Context(), acmeEventCertificateRevoked, payload); err != nil {
			s.mu.Unlock()
			s.problemWithError(w, r, http.StatusInternalServerError, "serverInternal", "the revocation state store is unavailable", err)
			return
		}
		s.revoked[fp] = revocation{serial: ic.serial, reason: req.Reason, at: revokedAt}
	}
	s.mu.Unlock()

	// §7.6: a successful revocation responds 200 with an empty body.
	w.WriteHeader(http.StatusOK)
}

// IsRevoked reports whether the certificate with the given SHA-256 DER fingerprint
// (lowercase hex, as certinfo.Inspect reports it) has been revoked through this
// server, along with its recorded serial. It lets a served deployment / test
// confirm the revocation took effect without reaching into server internals.
func (s *Server) IsRevoked(fingerprintHex string) (serial string, revoked bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.revoked[fingerprintHex]
	return rec.serial, ok
}

// certFingerprint returns the SHA-256 fingerprint (lowercase hex) of a certificate
// DER, computed inside the crypto boundary (AN-3 — the acme package must not import
// crypto/*). Returns "" if the DER does not parse as a certificate.
func certFingerprint(der []byte) string {
	info, err := certinfo.Inspect(der)
	if err != nil {
		return ""
	}
	return info.SHA256Fingerprint
}

// renewalInfo serves ACME Renewal Information (RFC 9773) for a certificate: a
// suggested renewal window and a Retry-After poll hint. It is an unauthenticated
// GET. An early-renewal flag (set by MarkEarlyRenewal for a mass-revocation
// scenario) moves the window into the past so clients renew proactively.
func (s *Server) renewalInfo(w http.ResponseWriter, r *http.Request) {
	certid := r.PathValue("certid")
	if !ari.ValidCertID(certid) {
		s.problem(w, r, http.StatusBadRequest, "malformed", "invalid certificate identifier")
		return
	}
	info, ok := s.LookupRenewalInfo(certid, time.Now())
	if !ok {
		s.problem(w, r, http.StatusNotFound, "malformed", "no renewal information for this certificate")
		return
	}
	w.Header().Set("Retry-After", strconv.Itoa(ariRetryAfterSeconds))
	w.Header().Set("Cache-Control", "no-store")
	addIndexLink(w, r)
	writeJSON(w, http.StatusOK, info)
}

// LookupRenewalInfo returns exactly the renewal information the public
// renewalInfo handler would publish for certID at the supplied time. It is a
// read-only operator-observability seam: callers can distinguish an actually
// published window from one they could merely compute from certificate dates.
func (s *Server) LookupRenewalInfo(certID string, at time.Time) (ari.RenewalInfo, bool) {
	if !ari.ValidCertID(certID) {
		return ari.RenewalInfo{}, false
	}
	s.mu.Lock()
	win, ok := s.ariWindows[certID]
	early := s.earlyRenew[certID]
	s.mu.Unlock()
	if !ok {
		return ari.RenewalInfo{}, false
	}
	return ari.RenewalInfo{SuggestedWindow: ari.SuggestWindow(win.notBefore, win.notAfter, at, early)}, true
}

// MarkEarlyRenewal flags a certificate (by its ARI certificate identifier) for
// proactive renewal — the renewalInfo window for it then starts immediately. This
// is how a mass-revocation event signals clients to renew ahead of schedule.
func (s *Server) MarkEarlyRenewal(certID string) {
	_ = s.MarkEarlyRenewalContext(context.Background(), certID)
}

// MarkEarlyRenewalContext is MarkEarlyRenewal with explicit append context for
// served deployments that persist ACME ARI state through the event log.
func (s *Server) MarkEarlyRenewalContext(ctx context.Context, certID string) error {
	ctx, release, err := s.beginStateScope(ctx)
	if err != nil {
		return err
	}
	defer release()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.earlyRenew[certID] {
		return nil
	}
	if err := s.appendStateEventLocked(ctx, acmeEventEarlyRenewalMarked, acmeEarlyRenewalEvent{CertID: certID}); err != nil {
		return err
	}
	s.earlyRenew[certID] = true
	return nil
}

// sourceKey is the client a request is counted against: the connection's
// peer, or behind a load balancer in server.trusted_proxies the address it
// forwarded (M1-L1).
func sourceKey(r *http.Request) string {
	if key := netsec.ClientLimiterKey(r); key != "" {
		return key
	}
	return "unknown"
}

func (s *Server) consumeSourceLocked(source, kind string, now time.Time) bool {
	b := s.sources[source]
	if b == nil || !now.Before(b.resetAt) {
		b = &sourceBudget{resetAt: now.Add(s.quota.SourceWindow)}
		s.sources[source] = b
	}
	switch kind {
	case "nonce":
		if b.newNonce >= s.quota.MaxNewNoncesPerSource {
			return false
		}
		b.newNonce++
	case "account":
		if b.newAccount >= s.quota.MaxNewAccountsPerSource {
			return false
		}
		b.newAccount++
	case "order":
		if b.newOrder >= s.quota.MaxNewOrdersPerSource {
			return false
		}
		b.newOrder++
	case "account-mutation":
		if b.accountMutation >= s.quota.MaxAccountMutationsPerSource {
			return false
		}
		b.accountMutation++
	}
	return true
}

func (s *Server) pruneExpiredLocked(now time.Time) {
	for nonce, created := range s.nonces {
		if !created.IsZero() && now.Sub(created) > s.quota.NonceTTL {
			delete(s.nonces, nonce)
		}
	}
	for source, budget := range s.sources {
		if budget == nil || !now.Before(budget.resetAt) {
			delete(s.sources, source)
		}
	}
	for id, o := range s.orders {
		if o == nil || o.status == statusValid || now.Sub(o.createdAt) <= s.quota.StateTTL {
			continue
		}
		s.deleteOrderStateLocked(id)
	}
}

func (s *Server) deleteOrderStateLocked(orderID string) {
	o := s.orders[orderID]
	if o == nil {
		return
	}
	for _, authzID := range o.authzIDs {
		if az := s.authzs[authzID]; az != nil {
			for _, ch := range az.challenges {
				delete(s.challenges, ch.id)
			}
		}
		delete(s.authzs, authzID)
	}
	delete(s.orders, orderID)
}

func (s *Server) pendingOrdersLocked(accountURL string) int {
	n := 0
	for _, o := range s.orders {
		if o == nil || o.status == statusValid || o.status == statusInvalid || o.status == statusDeactivated {
			continue
		}
		if accountURL == "" || o.accountURL == accountURL {
			n++
		}
	}
	return n
}

// idleAccountReclaimBatch bounds the accounts one registration retires.
const idleAccountReclaimBatch = 32

// reclaimIdleAccountsLocked deactivates valid accounts that never placed an
// order and registered more than IdleAccountTTL ago, a bounded batch a call.
// The deactivation is a state event like an operator's. An account whose
// request is in flight keeps its slot until a later pass.
func (s *Server) reclaimIdleAccountsLocked(ctx context.Context, now time.Time) error {
	reclaimed := 0
	for _, acct := range s.accounts {
		if reclaimed >= idleAccountReclaimBatch {
			return nil
		}
		if acct == nil || acct.status != statusValid || acct.ordered || acct.createdAt.IsZero() ||
			now.Sub(acct.createdAt) <= s.quota.IdleAccountTTL {
			continue
		}
		if acct.lifecycle != nil {
			if !acct.lifecycle.TryLock() {
				continue
			}
		}
		updated := *acct
		updated.status = statusDeactivated
		err := s.appendStateEventLocked(ctx, acmeEventAccountUpserted, accountEventFrom(&updated, 0))
		if err == nil {
			acct.status = statusDeactivated
			s.cancelAccountOrdersLocked(acct.url)
			reclaimed++
		}
		if acct.lifecycle != nil {
			acct.lifecycle.Unlock()
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// consumeAnonymousAccountLocked takes one registration from the mount-wide
// budget for accounts without an external account binding.
func (s *Server) consumeAnonymousAccountLocked(now time.Time) bool {
	if !now.Before(s.anonymousReset) {
		s.anonymousReset = now.Add(s.quota.SourceWindow)
		s.anonymousAccounts = 0
	}
	if s.anonymousAccounts >= s.quota.MaxAnonymousAccountsPerWindow {
		return false
	}
	s.anonymousAccounts++
	return true
}

func (s *Server) activeAccountsLocked() int {
	n := 0
	for _, acct := range s.accounts {
		if acct != nil && acct.status == statusValid {
			n++
		}
	}
	return n
}

type pendingOrderWork struct {
	authorizations int
	challenges     int
}

func (s *Server) pendingWorkLocked(acct *account) (global, accountWork, credential pendingOrderWork) {
	belongs := func(az *authorization) (bool, bool, bool) {
		if az == nil || az.status != statusPending {
			return false, false, false
		}
		order := s.orders[az.orderID]
		if order == nil || order.status == statusInvalid || order.status == statusDeactivated {
			return false, false, false
		}
		owned := order.accountURL == acct.url
		if acct.eabKeyID == "" {
			return true, owned, false
		}
		owner := s.accounts[order.accountURL]
		return true, owned, owner != nil && owner.eabKeyID == acct.eabKeyID
	}
	for _, az := range s.authzs {
		if az == nil || az.status != statusPending {
			continue
		}
		active, owned, sameCredential := belongs(az)
		if !active {
			continue
		}
		global.authorizations++
		if owned {
			accountWork.authorizations++
		}
		if sameCredential {
			credential.authorizations++
		}
	}
	for _, ch := range s.challenges {
		if ch == nil || ch.status != statusPending && ch.status != statusProcessing {
			continue
		}
		az := s.authzs[ch.authzID]
		if az == nil || az.status != statusPending {
			continue
		}
		active, owned, sameCredential := belongs(az)
		if !active {
			continue
		}
		global.challenges++
		if owned {
			accountWork.challenges++
		}
		if sameCredential {
			credential.challenges++
		}
	}
	return global, accountWork, credential
}

func (s *Server) allAuthzValid(o *order) bool {
	for _, id := range o.authzIDs {
		if az := s.authzs[id]; az == nil || az.status != statusValid {
			return false
		}
	}
	return true
}

func (s *Server) orderJSON(base string, o *order, authzURLs []string) map[string]any {
	ids := make([]map[string]string, 0, len(o.domains))
	for _, d := range o.domains {
		ids = append(ids, map[string]string{"type": identifierTypeOf(o.identType), "value": d})
	}
	out := map[string]any{
		"status":         o.status,
		"identifiers":    ids,
		"authorizations": authzURLs,
		"finalize":       base + "/acme/order/" + o.id + "/finalize",
	}
	// Only the authenticated order holder sees the selected profile. A
	// private pin stays out of the unauthenticated directory.
	if o.profile != "" {
		out["profile"] = o.profile
	}
	if !o.notAfter.IsZero() {
		out["notAfter"] = o.notAfter.Format(time.RFC3339)
	}
	if o.certID != "" {
		out["certificate"] = base + "/acme/cert/" + o.certID
	}
	return out
}

func (s *Server) authzJSON(base string, az *authorization) map[string]any {
	chals := make([]map[string]any, 0, len(az.challenges))
	for _, ch := range az.challenges {
		chals = append(chals, s.challengeJSON(base, ch))
	}
	// RFC 8555 sections 7.1.3 and 7.1.4. Keep the full identifier in
	// the order, event log and validators. Only the wire authorization
	// carries the base name and a separate wildcard marker.
	out := map[string]any{
		"status":     az.status,
		"identifier": map[string]string{"type": identifierTypeOf(az.identType), "value": strings.TrimPrefix(az.domain, "*.")},
		"challenges": chals,
	}
	if IsWildcard(az.domain) {
		out["wildcard"] = true
	}
	return out
}

func (s *Server) rateLimited(w http.ResponseWriter, r *http.Request, detail string) {
	s.rateLimitedAfter(w, r, s.quota.SourceWindow, detail)
}

func (s *Server) rateLimitedAfter(w http.ResponseWriter, r *http.Request, retryAfter time.Duration, detail string) {
	retry := int(math.Ceil(retryAfter.Seconds()))
	if retry <= 0 {
		retry = 60
	}
	w.Header().Set("Retry-After", strconv.Itoa(retry))
	s.problem(w, r, http.StatusTooManyRequests, "rateLimited", detail)
}

func (s *Server) problem(w http.ResponseWriter, r *http.Request, status int, typ, detail string) {
	s.problemWithError(w, r, status, typ, detail, nil)
}

func (s *Server) problemWithError(w http.ResponseWriter, r *http.Request, status int, typ, detail string, err error) {
	s.mu.Lock()
	notify := s.onFailure
	s.mu.Unlock()
	if notify != nil {
		// The step comes from the path the client was on, which is the only
		// evidence available here about where in the flow this happened.
		diagnosis := enrollmentdiag.ClassifyACME(acmeStepForPath(r), typ, err).WithEvidence(enrollmentdiag.Evidence{
			OperationRef: r.Method + " " + r.URL.Path,
			IdentityRef:  acmeIdentityRef(r), EndpointRef: strings.TrimSpace(r.Host),
		})
		notify(r.Context(), diagnosis)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "urn:ietf:params:acme:error:" + typ, "detail": detail, "status": status,
	})
}

type acmeDiagnosticIdentityContextKey struct{}

func withACMEDiagnosticIdentity(r *http.Request, identityRef string) *http.Request {
	if r == nil || strings.TrimSpace(identityRef) == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), acmeDiagnosticIdentityContextKey{}, identityRef))
}

func acmeIdentityRef(r *http.Request) string {
	if r == nil {
		return ""
	}
	if identityRef, _ := r.Context().Value(acmeDiagnosticIdentityContextKey{}).(string); identityRef != "" {
		return identityRef
	}
	_, identity := acmeDiagnosticRoute(r)
	return identity
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// SetFailureDiagnosis records a diagnosis for every refusal this server issues
// (epic I4).
//
// A setter rather than a constructor option, because New has a fixed two-argument
// signature that a dozen call sites use and widening it would touch all of them
// to express something only one caller wants.
func (s *Server) SetFailureDiagnosis(fn func(context.Context, enrollmentdiag.Diagnosis)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onFailure = fn
}

// acmeStepForPath infers which step of the flow a request was on.
//
// From the PATH, which is the one piece of evidence available at the refusal
// site that says where the client had got to. It is deliberately coarse: an
// unrecognized path yields an empty step and the classifier substitutes its own
// default, rather than this function guessing at a stage nobody observed.
func acmeStepForPath(r *http.Request) enrollmentdiag.Step {
	step, _ := acmeDiagnosticRoute(r)
	return step
}

// Match the mounted resource shapes exactly. A resource ID can itself contain
// a step name, and finalize's last segment is an action, not the order ID.
func acmeDiagnosticRoute(r *http.Request) (enrollmentdiag.Step, string) {
	if r == nil || r.URL == nil || !strings.HasPrefix(r.URL.Path, "/acme/") {
		return "", ""
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/acme/"), "/")
	if len(parts) == 1 {
		switch parts[0] {
		case "new-account", "key-change":
			return enrollmentdiag.StepAccount, ""
		case "new-order":
			return enrollmentdiag.StepOrder, ""
		case "revoke-cert":
			return enrollmentdiag.StepRevocation, ""
		}
	}
	if len(parts) >= 2 && parts[1] != "" {
		if len(parts) == 2 {
			switch parts[0] {
			case "acct":
				return enrollmentdiag.StepAccount, "account:" + parts[1]
			case "order":
				return enrollmentdiag.StepOrder, "order:" + parts[1]
			case "authz":
				return enrollmentdiag.StepAuthorize, "authorization:" + parts[1]
			case "chal":
				return enrollmentdiag.StepValidation, "challenge:" + parts[1]
			case "cert":
				return enrollmentdiag.StepIssue, "certificate:" + parts[1]
			}
		}
		if len(parts) == 3 {
			if parts[0] == "order" && parts[2] == "finalize" {
				return enrollmentdiag.StepIssue, "order:" + parts[1]
			}
			if parts[0] == "acct" && parts[2] == "orders" {
				return enrollmentdiag.StepOrder, "account:" + parts[1]
			}
		}
	}
	return "", ""
}

// csrIdentifiersMatchOrder enforces RFC 8555 §7.4: the finalize CSR must request
// exactly the identifier set the order validated — no more (which would be
// unauthorized issuance) and no fewer (which would certify less than the client
// asked for while the order reports fulfilled).
//
// Comparison is over the CSR's dNSName SANs plus its subject CN when the CN is
// not already a SAN, because a CA that copies the subject would otherwise certify
// a name the order never covered. DNS names are compared case-insensitively and
// with a single trailing dot ignored, both of which denote the same name.
func csrIdentifiersMatchOrder(csrDER []byte, authorized []string) error {
	ids, err := crypto.CSRRequestedIdentifiers(csrDER)
	if err != nil {
		return fmt.Errorf("acme: finalize CSR is unreadable: %w", err)
	}
	requested := map[string]bool{}
	for _, name := range ids.DNSNames {
		requested[normalizeACMEIdentifier(name)] = true
	}
	if cn := strings.TrimSpace(ids.CommonName); cn != "" {
		requested[normalizeACMEIdentifier(cn)] = true
	}
	// Any non-DNS SAN is outside what an ACME dns identifier can authorize.
	if len(ids.IPAddresses) > 0 || len(ids.EmailAddresses) > 0 || len(ids.SmtpUTF8Mailboxes) > 0 || len(ids.URIs) > 0 {
		return errors.New("acme: finalize CSR requests identifiers the order did not authorize")
	}
	allowed := map[string]bool{}
	for _, name := range authorized {
		allowed[normalizeACMEIdentifier(name)] = true
	}
	for name := range requested {
		if !allowed[name] {
			return errors.New("acme: finalize CSR requests an identifier the order did not authorize")
		}
	}
	for name := range allowed {
		if !requested[name] {
			return errors.New("acme: finalize CSR omits an identifier the order authorized")
		}
	}
	if len(requested) == 0 {
		return errors.New("acme: finalize CSR requests no identifiers")
	}
	return nil
}

// normalizeACMEIdentifier folds a DNS name to its comparable form: DNS labels are
// case-insensitive, and a single trailing dot denotes the same (fully qualified)
// name.
func normalizeACMEIdentifier(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// accountOwns reports whether the authenticated account owns an object recorded
// with ownerURL. It fails closed: an unauthenticated request, or an object with
// no recorded owner, is never treated as owned.
func (s *Server) accountOwns(ownerURL string, acct *account) bool {
	if acct == nil || ownerURL == "" {
		return false
	}
	return ownerURL == acct.url
}

// leafProfileRefusalText returns the innermost message of a typed leaf-profile
// refusal, so wrapping layers (which may carry request ids or store detail) are
// not echoed to an ACME client.
func leafProfileRefusalText(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil || !crypto.IsLeafProfileViolation(next) {
			return err.Error()
		}
		err = next
	}
}

// requestedLifetime is the validity the client asked for with notAfter, counted
// from now, or zero when it named none: the certificate profile then decides.
func (o *order) requestedLifetime(now time.Time) time.Duration {
	if o.notAfter.IsZero() {
		return 0
	}
	return max(o.notAfter.Sub(now).Truncate(time.Second), time.Second)
}
