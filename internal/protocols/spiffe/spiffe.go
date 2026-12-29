// SPDX-License-Identifier: BUSL-1.1

// Package spiffe implements the SPIFFE Workload API (S11.1): it issues
// SPIFFE-standard workload identities — X.509-SVIDs and JWT-SVIDs — to callers
// that match a registration entry's selectors, distributes the trust bundle, and
// supports rotation-before-expiry. It is SPIRE-compatible in shape: registration
// entries bind a SPIFFE ID to the selectors a workload must present, and a caller
// receives an SVID for every entry whose selectors it satisfies.
//
// Non-negotiables: issuance is audited (AN-2) and tenant-scoped (AN-1); SVIDs are
// signed through the AN-3 crypto boundary backed by the isolated signer (AN-4);
// the issuance path is bulkheaded (AN-7). Attestation (which gates *which*
// workload may receive an identity) is S11.2/S11.9 and layers on top of this.
package spiffe

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/tenancy"
)

// ErrNoIdentity is returned when a caller's selectors match no registration
// entry: the Workload API issues nothing rather than guessing (fail-closed).
var ErrNoIdentity = errors.New("spiffe: no registered identity for caller selectors")

// ErrHeld is the answer for an identity that was revoked and not yet released.
var ErrHeld = fmt.Errorf("%w: the identity was revoked and is held until a person releases it", ErrNoIdentity)

// ErrAuditUnavailable means a signed SVID was withheld because its issuance
// event could not be appended. Callers may retry; public APIs must not expose
// the underlying event-log error.
var ErrAuditUnavailable = errors.New("spiffe: issuance audit unavailable")

// Issuer is the seam between the Workload API and the CA / isolated signer. The
// Workload API decides *which* identities a caller may hold; the Issuer turns an
// authorized SPIFFE ID into a signed SVID through the crypto boundary.
type Issuer interface {
	SignX509SVID(ctx context.Context, spiffeID string, pubDER []byte, ttl time.Duration) (certDER []byte, err error)
	SignJWTSVID(ctx context.Context, spiffeID string, audience []string, ttl time.Duration) (token string, err error)
	X509Bundle(ctx context.Context) (caDER [][]byte, err error)
	JWTBundle(ctx context.Context) (crypto.JWKS, error)
}

// CAIssuer is the default Issuer: an X.509 CA mints X509-SVIDs and a JWT signing
// key mints JWT-SVIDs. Both are DigestSigners, so the private keys live in the
// isolated signer (AN-4) and never cross the boundary in the clear.
type CAIssuer struct {
	CACertDER []byte
	CASigner  crypto.DigestSigner
	// Status is where the certificates say their revocation list is published.
	Status    crypto.RevocationPointers
	JWTSigner crypto.DigestSigner
	JWTKeyID  string
	// JWTKeys, when set, replaces JWTSigner and JWTKeyID with a rotating set
	// (N5-L3): JWT-SVIDs are signed with the active key, and the JWT bundle
	// publishes every key a verifier may meet — the active one, the next one
	// ahead of its activation, and the previous one until it retires.
	JWTKeys func(ctx context.Context) (active JWTKey, published []JWTKey, err error)
}

// JWTKey is one JWT signing key and the key ID its tokens name.
type JWTKey struct {
	Signer crypto.DigestSigner
	KeyID  string
}

// jwtSigningKey is the key a new JWT-SVID is signed with.
func (c *CAIssuer) jwtSigningKey(ctx context.Context) (JWTKey, error) {
	if c.JWTKeys == nil {
		return JWTKey{Signer: c.JWTSigner, KeyID: c.JWTKeyID}, nil
	}
	active, _, err := c.JWTKeys(ctx)
	if err != nil {
		return JWTKey{}, fmt.Errorf("spiffe: JWT signing key: %w", err)
	}
	if active.Signer == nil || active.KeyID == "" {
		return JWTKey{}, fmt.Errorf("spiffe: no active JWT signing key")
	}
	return active, nil
}

// SignX509SVID implements Issuer.
func (c *CAIssuer) SignX509SVID(_ context.Context, spiffeID string, pubDER []byte, ttl time.Duration) ([]byte, error) {
	return crypto.SignSVID(c.CACertDER, c.CASigner, pubDER, spiffeID, ttl, c.Status)
}

// SignJWTSVID implements Issuer.
func (c *CAIssuer) SignJWTSVID(ctx context.Context, spiffeID string, audience []string, ttl time.Duration) (string, error) {
	if len(audience) == 0 {
		return "", fmt.Errorf("spiffe: JWT-SVID requires at least one audience")
	}
	key, err := c.jwtSigningKey(ctx)
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims := map[string]any{
		"sub": spiffeID,
		"aud": audience,
		"iat": now.Unix(),
		"exp": now.Add(ttl).Unix(),
	}
	return crypto.SignJWT(key.Signer, key.KeyID, claims)
}

// SignJWTSVIDWithClaims signs a JWT-SVID carrying extra claims (M4's token
// exchange adds scope, jti and act). The registered claims sub, aud, iat and
// exp are the SVID's own and cannot be replaced.
func (c *CAIssuer) SignJWTSVIDWithClaims(ctx context.Context, spiffeID string, audience []string, ttl time.Duration, extra map[string]any) (string, error) {
	return c.signJWTClaims(ctx, "JWT", spiffeID, audience, ttl, extra)
}

// SignJWTAccessToken signs an RFC 9068 JWT access token (header typ
// "at+jwt") for spiffeID with the same SPIFFE JWT key (M4-L3), so a relying
// party verifies it against the same key set and tells it from a JWT-SVID by
// its type. sub, aud, iat and exp are its own; extra carries iss, client_id,
// jti and scope.
func (c *CAIssuer) SignJWTAccessToken(ctx context.Context, spiffeID string, audience []string, ttl time.Duration, extra map[string]any) (string, error) {
	return c.signJWTClaims(ctx, "at+jwt", spiffeID, audience, ttl, extra)
}

func (c *CAIssuer) signJWTClaims(ctx context.Context, typ, spiffeID string, audience []string, ttl time.Duration, extra map[string]any) (string, error) {
	if len(audience) == 0 {
		return "", fmt.Errorf("spiffe: JWT-SVID requires at least one audience")
	}
	key, err := c.jwtSigningKey(ctx)
	if err != nil {
		return "", err
	}
	now := time.Now()
	claims := map[string]any{}
	for name, value := range extra {
		switch name {
		case "sub", "aud", "iat", "exp":
			return "", fmt.Errorf("spiffe: claim %q is the SVID's own", name)
		}
		claims[name] = value
	}
	claims["sub"], claims["aud"], claims["iat"], claims["exp"] = spiffeID, audience, now.Unix(), now.Add(ttl).Unix()
	if typ == "JWT" {
		return crypto.SignJWT(key.Signer, key.KeyID, claims)
	}
	return crypto.SignJWTTyped(key.Signer, key.KeyID, typ, claims)
}

// X509Bundle implements Issuer.
func (c *CAIssuer) X509Bundle(context.Context) ([][]byte, error) {
	return [][]byte{c.CACertDER}, nil
}

// JWTBundle implements Issuer.
func (c *CAIssuer) JWTBundle(ctx context.Context) (crypto.JWKS, error) {
	published := []JWTKey{{Signer: c.JWTSigner, KeyID: c.JWTKeyID}}
	if c.JWTKeys != nil {
		var err error
		if _, published, err = c.JWTKeys(ctx); err != nil {
			return crypto.JWKS{}, fmt.Errorf("spiffe: JWT bundle: %w", err)
		}
	}
	set := crypto.JWKS{Keys: make([]crypto.JWK, 0, len(published))}
	for _, key := range published {
		jwk, err := crypto.PublicJWK(key.Signer.Public(), key.KeyID)
		if err != nil {
			return crypto.JWKS{}, err
		}
		set.Keys = append(set.Keys, jwk)
	}
	return set, nil
}

// RegistrationEntry binds a SPIFFE ID to the workload selectors that authorize
// it. A caller receives an SVID for the entry only if it presents *every*
// selector the entry requires (SPIRE semantics).
type RegistrationEntry struct {
	SPIFFEID  string
	Selectors []string
	X509TTL   time.Duration
	JWTTTL    time.Duration
	// ParentID scopes this entry to the node that may deliver it (epic B3).
	//
	// SPIRE's name for the same idea, and the same reason: once a host agent can
	// ask for SVIDs on a workload's behalf, "which selectors did you observe" is
	// a claim made by that agent, and an agent that could claim any selectors
	// could obtain any workload's identity in the trust domain. A compromise of
	// one host would become a compromise of every service.
	//
	// EMPTY MEANS NOT AGENT-DELIVERABLE — not "any agent". An entry an operator
	// has not scoped to a node stays reachable only on the control plane's own
	// socket, exactly as before this epic. That keeps every existing entry
	// working unchanged while making agent delivery something an operator turns
	// on per entry, and it means the failure direction of a forgotten field is a
	// refusal rather than a silent widening of who can impersonate a workload.
	ParentID string
}

// Config configures a Workload API Server.
type Config struct {
	Issuer   Issuer
	TenantID string
	// TenantServiceWork brackets each finite issuance operation, including audit
	// and graph recording. It must not be held for the lifetime of a stream.
	TenantServiceWork tenancy.ServiceWork
	// TrustDomain is the SPIFFE trust domain (e.g. "example.org") this server's
	// SVIDs and bundle belong to. It labels the bundle map in the gRPC Workload API
	// X509Bundles response. Optional for the library FetchX509SVIDs path.
	TrustDomain    string
	Entries        []RegistrationEntry
	DefaultX509TTL time.Duration
	DefaultJWTTTL  time.Duration
	Pool           *bulkhead.Pool    // AN-7; nil runs inline
	Audit          auditsink.Auditor // AN-2; nil = no-op
	Graph          *graph.Graph      // F21; nil = not mapped
	// Admit decides before every signature whether an identity may still be
	// issued through a node ("" is the control plane's socket). ErrHeld leaves
	// the identity out of the answer. nil admits all.
	Admit func(ctx context.Context, spiffeID, nodeID string) error
	// Record puts an issued X.509 identity on record before it is handed out, with
	// the issuance event that Audit gets otherwise.
	Record func(ctx context.Context, entry RegistrationEntry, nodeID string, certDER []byte) error
}

// Server is the SPIFFE Workload API.
type Server struct {
	cfg Config
}

// New validates the configuration and constructs a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Issuer == nil {
		return nil, fmt.Errorf("spiffe: Issuer is required")
	}
	if cfg.TenantID == "" {
		return nil, fmt.Errorf("spiffe: TenantID is required (AN-1)")
	}
	if cfg.DefaultX509TTL <= 0 {
		cfg.DefaultX509TTL = time.Hour
	}
	if cfg.DefaultJWTTTL <= 0 {
		cfg.DefaultJWTTTL = 5 * time.Minute
	}
	if cfg.Audit == nil {
		cfg.Audit = auditsink.Nop{}
	}
	for i := range cfg.Entries {
		if crypto.IsReservedWorkloadSPIFFEID(cfg.Entries[i].SPIFFEID) {
			return nil, fmt.Errorf("spiffe: entry %d claims the reserved automatic workload namespace", i)
		}
		if _, err := crypto.ParseSPIFFEID(cfg.Entries[i].SPIFFEID); err != nil {
			return nil, fmt.Errorf("spiffe: entry %d: %w", i, err)
		}
	}
	return &Server{cfg: cfg}, nil
}

// X509SVID is an issued X.509-SVID with its trust bundle.
type X509SVID struct {
	SPIFFEID  string
	CertChain [][]byte // leaf DER first
	Bundle    [][]byte // trust-domain CA DER
	ExpiresAt time.Time
}

// JWTSVID is an issued JWT-SVID.
type JWTSVID struct {
	SPIFFEID  string
	Token     string
	ExpiresAt time.Time
}

// FetchX509SVIDs issues an X.509-SVID for every registration entry whose
// selectors the caller satisfies, over the caller's public key (PKIX DER).
func (s *Server) FetchX509SVIDs(ctx context.Context, pubDER []byte, selectors []string) ([]X509SVID, error) {
	return s.fetchX509(ctx, "", pubDER, selectors)
}

func (s *Server) fetchX509(ctx context.Context, parentID string, pubDER []byte, selectors []string) ([]X509SVID, error) {
	var out []X509SVID
	err := s.run(func() error {
		ctx, release, err := s.cfg.TenantServiceWork.Begin(ctx, s.cfg.TenantID)
		if err != nil {
			return err
		}
		defer release()
		entries, err := s.admitted(ctx, s.matchedForParent(selectors, parentID), parentID)
		if err != nil {
			return err
		}
		bundle, err := s.cfg.Issuer.X509Bundle(ctx)
		if err != nil {
			return err
		}
		for _, e := range entries {
			ttl := e.X509TTL
			if ttl <= 0 {
				ttl = s.cfg.DefaultX509TTL
			}
			certDER, err := s.cfg.Issuer.SignX509SVID(ctx, e.SPIFFEID, pubDER, ttl)
			if err != nil {
				return fmt.Errorf("spiffe: sign X509-SVID %s: %w", e.SPIFFEID, err)
			}
			_, notAfter, err := crypto.CertValidity(certDER)
			if err != nil {
				return err
			}
			if err := s.recordX509(ctx, e, parentID, certDER); err != nil {
				return err
			}
			out = append(out, X509SVID{SPIFFEID: e.SPIFFEID, CertChain: [][]byte{certDER}, Bundle: bundle, ExpiresAt: notAfter})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FetchX509SVIDsForNode issues X.509-SVIDs on behalf of a workload attested by a
// host agent (epic B3).
//
// Identical to FetchX509SVIDs except that the entries it will consider are the
// ones scoped to THIS node. That difference is the whole security story of
// moving the Workload API onto hosts: the selectors arrive as an agent's claim
// about a process it inspected, and a claim is only as good as the bound on what
// it can unlock. Scoping to the node bounds it — a compromised agent can
// impersonate the workloads on its own machine, which it could do anyway by
// reading their memory, and nothing else in the trust domain.
//
// nodeID must be the agent's own authenticated identity, taken from the
// certificate it presented on the channel, never from anything in the request.
func (s *Server) FetchX509SVIDsForNode(ctx context.Context, nodeID string, pubDER []byte, selectors []string) ([]X509SVID, error) {
	if strings.TrimSpace(nodeID) == "" {
		// An empty node would select the unscoped entries — the ones reserved
		// for the control plane's own socket — so a caller that failed to
		// identify its node must be refused rather than defaulted.
		return nil, ErrNoIdentity
	}
	return s.fetchX509(ctx, nodeID, pubDER, selectors)
}

// FetchJWTSVIDsForNode is FetchJWTSVIDs scoped to a delivering node (epic B3).
func (s *Server) FetchJWTSVIDsForNode(ctx context.Context, nodeID string, audience, selectors []string) ([]JWTSVID, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, ErrNoIdentity
	}
	return s.fetchJWT(ctx, nodeID, audience, selectors)
}

// FetchJWTSVIDs issues a JWT-SVID (bound to the given audience) for every entry
// whose selectors the caller satisfies.
func (s *Server) FetchJWTSVIDs(ctx context.Context, audience, selectors []string) ([]JWTSVID, error) {
	return s.fetchJWT(ctx, "", audience, selectors)
}

func (s *Server) fetchJWT(ctx context.Context, parentID string, audience, selectors []string) ([]JWTSVID, error) {
	if len(audience) == 0 {
		return nil, fmt.Errorf("spiffe: audience required for JWT-SVID")
	}
	var out []JWTSVID
	err := s.run(func() error {
		ctx, release, err := s.cfg.TenantServiceWork.Begin(ctx, s.cfg.TenantID)
		if err != nil {
			return err
		}
		defer release()
		entries, err := s.admitted(ctx, s.matchedForParent(selectors, parentID), parentID)
		if err != nil {
			return err
		}
		for _, e := range entries {
			ttl := e.JWTTTL
			if ttl <= 0 {
				ttl = s.cfg.DefaultJWTTTL
			}
			tok, err := s.cfg.Issuer.SignJWTSVID(ctx, e.SPIFFEID, audience, ttl)
			if err != nil {
				return fmt.Errorf("spiffe: sign JWT-SVID %s: %w", e.SPIFFEID, err)
			}
			if err := s.recordIssued(ctx, "jwt", e.SPIFFEID); err != nil {
				return err
			}
			out = append(out, JWTSVID{SPIFFEID: e.SPIFFEID, Token: tok, ExpiresAt: time.Now().Add(ttl)})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// FetchX509Bundle returns the trust-domain CA bundle (DER).
func (s *Server) FetchX509Bundle(ctx context.Context) ([][]byte, error) {
	return s.cfg.Issuer.X509Bundle(ctx)
}

// FetchJWTBundle returns the JWT trust bundle as a JWKS.
func (s *Server) FetchJWTBundle(ctx context.Context) (crypto.JWKS, error) {
	return s.cfg.Issuer.JWTBundle(ctx)
}

// admitted drops the entries that may not be issued now.
func (s *Server) admitted(ctx context.Context, entries []RegistrationEntry, nodeID string) ([]RegistrationEntry, error) {
	if len(entries) == 0 {
		return nil, ErrNoIdentity
	}
	if s.cfg.Admit == nil {
		return entries, nil
	}
	var out []RegistrationEntry
	for _, e := range entries {
		err := s.cfg.Admit(ctx, e.SPIFFEID, nodeID)
		if errors.Is(err, ErrHeld) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, ErrHeld
	}
	return out, nil
}

// matchedForParent is matched() scoped to a delivering node (epic B3).
//
// parentID is the SPIFFE ID of the agent asking on a workload's behalf, or ""
// when the control plane's own socket is asking. The two cases are deliberately
// not symmetric:
//
//   - "" (the local socket) sees entries with NO ParentID. It is the pre-B3
//     behavior, unchanged, and it cannot reach node-scoped entries because it
//     is not that node.
//   - a real parentID sees only entries scoped to exactly that node. It cannot
//     reach unscoped entries, because an unscoped entry has not been authorized
//     for delivery by any agent at all.
//
// So neither caller is a superset of the other, and an entry is reachable by
// exactly one path. That is what makes the migration observable: an operator
// moves an entry by setting ParentID, and the entry stops being served locally
// at the same moment it starts being served on the host.
func (s *Server) matchedForParent(selectors []string, parentID string) []RegistrationEntry {
	have := make(map[string]bool, len(selectors))
	for _, sel := range selectors {
		have[sel] = true
	}
	var out []RegistrationEntry
	for _, e := range s.cfg.Entries {
		if len(e.Selectors) == 0 {
			continue
		}
		if e.ParentID != parentID {
			continue
		}
		ok := true
		for _, need := range e.Selectors {
			if !have[need] {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) recordX509(ctx context.Context, e RegistrationEntry, parentID string, certDER []byte) error {
	if s.cfg.Record == nil {
		return s.recordIssued(ctx, "x509", e.SPIFFEID)
	}
	err := s.cfg.Record(ctx, e, parentID, certDER)
	if errors.Is(err, ErrHeld) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
	}
	s.mapIssued("x509", e.SPIFFEID)
	return nil
}

// recordAdditionalX509 audits the second certificate of an identity and puts its
// serial number on record beside the first, so that revoking the identity reaches
// both. It is handed out on the control plane's own socket, so it has no parent.
func (s *Server) recordAdditionalX509(ctx context.Context, additional AdditionalX509SVID, spiffeID string) error {
	if err := s.recordIssued(ctx, "x509-additional:"+additional.Hint, spiffeID); err != nil {
		return err
	}
	if s.cfg.Record == nil {
		return nil
	}
	for _, e := range s.cfg.Entries {
		if e.SPIFFEID == spiffeID && e.ParentID == "" {
			return s.recordX509(ctx, e, "", additional.CertificateDER)
		}
	}
	return fmt.Errorf("spiffe: no registration entry for %s", spiffeID)
}

func (s *Server) recordIssued(ctx context.Context, kind, spiffeID string) error {
	if err := auditsink.Emit(ctx, s.cfg.Audit, nil, "spiffe.svid.issued", s.cfg.TenantID,
		[]byte(fmt.Sprintf(`{"type":%q,"spiffe_id":%q}`, kind, spiffeID))); err != nil {
		return fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
	}
	s.mapIssued(kind, spiffeID)
	return nil
}

func (s *Server) mapIssued(kind, spiffeID string) {
	if s.cfg.Graph != nil {
		s.cfg.Graph.AddNode(graph.Node{
			ID:   spiffeID,
			Kind: graph.KindWorkload,
			Name: spiffeID,
			Attrs: map[string]string{
				"tenant_id": s.cfg.TenantID,
				"svid":      kind,
			},
		})
	}
}

func (s *Server) run(fn func() error) error {
	if s.cfg.Pool == nil {
		return fn()
	}
	errc := make(chan error, 1)
	if err := s.cfg.Pool.Submit(func() { errc <- fn() }); err != nil {
		return err
	}
	return <-errc
}

// NeedsRotation reports whether an X509-SVID should be rotated at time now: like
// SPIRE, trstctl rotates once a SVID has passed `fraction` of its lifetime
// (default 0.5 when fraction is out of (0,1)). This is the rotate-before-expiry
// policy a Workload API client applies to the streamed SVID.
func NeedsRotation(svid X509SVID, now time.Time, fraction float64) (bool, error) {
	if len(svid.CertChain) == 0 {
		return false, fmt.Errorf("spiffe: empty SVID chain")
	}
	nb, na, err := crypto.CertValidity(svid.CertChain[0])
	if err != nil {
		return false, err
	}
	if fraction <= 0 || fraction >= 1 {
		fraction = 0.5
	}
	threshold := nb.Add(time.Duration(float64(na.Sub(nb)) * fraction))
	return !now.Before(threshold), nil
}
