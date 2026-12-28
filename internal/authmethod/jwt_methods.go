// SPDX-License-Identifier: BUSL-1.1

package authmethod

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// JWTMethod authenticates a generic signed JWT against an operator-supplied JWKS.
// It is the generic non-human login method for platforms that can mint a workload
// JWT but do not need provider-specific claim rules. Signature verification stays
// behind internal/crypto (AN-3); the optional tenant claim binds the credential to
// the tenant whose login route is being used (AN-1).
type JWTMethod struct {
	NameValue       string
	JWKS            crypto.JWKS
	Issuer          string
	Audience        string
	TenantID        string
	TenantClaim     string
	SubjectClaim    string
	Scopes          []string
	ScopesClaim     string
	RequiredClaims  map[string]string
	PrincipalPrefix string
	// BoundSubjects and BoundClaims limit which workloads of the issuer may log
	// in (see bounds.go).
	BoundSubjects []string
	BoundClaims   map[string][]string
	Now           func() time.Time
	Leeway        time.Duration
	Replay        *JTICache
	Guard         ReplayGuard
	// ExchangeUses is how many token exchanges one subject token may make
	// before it expires (M4-L4); zero or one means once. Machine login reads
	// AllowTokenReuse instead.
	ExchangeUses int
	// ExchangeAudiences limits what an exchange may ask for; see AudiencesAllowed.
	ExchangeAudiences []AudienceRule
}

// Name implements Method.
func (j JWTMethod) Name() string {
	if j.NameValue != "" {
		return j.NameValue
	}
	return "jwt"
}

// WithReplayGuard returns a copy of j with a bounded jti replay cache attached.
func (j JWTMethod) WithReplayGuard(maxEntries int) JWTMethod {
	j.Replay = NewJTICache(maxEntries)
	return j
}

// Authenticate implements Method.
func (j JWTMethod) Authenticate(ctx context.Context, credential []byte) (string, []string, error) {
	if strings.TrimSpace(j.Issuer) == "" {
		return "", nil, fmt.Errorf("%s: issuer binding is required", j.Name())
	}
	v, err := authenticateJWT(ctx, credential, jwtMethodOptions{
		name:            j.Name(),
		jwks:            j.JWKS,
		issuer:          j.Issuer,
		audience:        j.Audience,
		tenantID:        j.TenantID,
		tenantClaim:     j.TenantClaim,
		subjectClaim:    j.SubjectClaim,
		scopes:          j.Scopes,
		scopesClaim:     j.ScopesClaim,
		requiredClaims:  j.RequiredClaims,
		principalPrefix: j.PrincipalPrefix,
		boundSubjects:   j.BoundSubjects,
		boundClaims:     j.BoundClaims,
		now:             j.Now,
		leeway:          j.Leeway,
		replay:          j.Replay,
	})
	if err != nil {
		return "", nil, err
	}
	defer v.destroy()
	if err := useOnce(ctx, j.Guard, j.Name(), v); err != nil {
		return "", nil, err
	}
	return v.principal, v.scopes, nil
}

// KubernetesSATMethod authenticates a Kubernetes projected ServiceAccount token.
// It verifies the JWT exactly like generic OIDC, then enforces the Kubernetes
// namespace/service-account claims a real API server signs into projected SATs.
type KubernetesSATMethod struct {
	JWKS                   crypto.JWKS
	Issuer                 string
	Audience               string
	TenantID               string
	TenantClaim            string
	AllowedNamespaces      map[string]bool
	AllowedServiceAccounts map[string]bool // "namespace/name"
	Scopes                 []string
	Now                    func() time.Time
	Leeway                 time.Duration
	Replay                 *JTICache
	Guard                  ReplayGuard
	// ExchangeUses is how many token exchanges one subject token may make
	// before it expires (M4-L4); zero or one means once. Machine login reads
	// AllowTokenReuse instead.
	ExchangeUses int
	// ExchangeAudiences limits what an exchange may ask for; see AudiencesAllowed.
	ExchangeAudiences []AudienceRule
	// AllowTokenReuse marks a method whose operator let the same token log in
	// again until it expires (A238-L8). Authenticate never reads it: the
	// machine login's durable replay guard is attached only to a method that
	// does not allow reuse, and the token exchange always records single use.
	AllowTokenReuse bool
}

// Name implements Method.
func (KubernetesSATMethod) Name() string { return "kubernetes" }

// Authenticate implements Method.
func (k KubernetesSATMethod) Authenticate(ctx context.Context, credential []byte) (string, []string, error) {
	if strings.TrimSpace(k.Issuer) == "" {
		return "", nil, errors.New("kubernetes: issuer binding is required")
	}
	v, err := authenticateJWT(ctx, credential, jwtMethodOptions{
		name:        k.Name(),
		jwks:        k.JWKS,
		issuer:      k.Issuer,
		audience:    k.Audience,
		tenantID:    k.TenantID,
		tenantClaim: k.TenantClaim,
		scopes:      k.Scopes,
		now:         k.Now,
		leeway:      k.Leeway,
		replay:      k.Replay,
	})
	if err != nil {
		return "", nil, err
	}
	defer v.destroy()
	var c struct {
		K8s struct {
			Namespace      string `json:"namespace"`
			ServiceAccount struct {
				Name string `json:"name"`
				UID  string `json:"uid"`
			} `json:"serviceaccount"`
			Pod struct {
				Name string `json:"name"`
				UID  string `json:"uid"`
			} `json:"pod"`
		} `json:"kubernetes.io"`
	}
	if err := json.Unmarshal(v.raw, &c); err != nil {
		return "", nil, v.rejected("kubernetes.io", fmt.Errorf("kubernetes: parse claims: %w", err))
	}
	ns := c.K8s.Namespace
	sa := c.K8s.ServiceAccount.Name
	if ns == "" || sa == "" {
		return "", nil, v.rejected("kubernetes.io", fmt.Errorf("kubernetes: token missing namespace/serviceaccount"))
	}
	if len(k.AllowedNamespaces) > 0 && !k.AllowedNamespaces[ns] {
		return "", nil, v.rejected("kubernetes.io/namespace", fmt.Errorf("kubernetes: namespace %s is not allowed", ns))
	}
	saKey := ns + "/" + sa
	if len(k.AllowedServiceAccounts) > 0 && !k.AllowedServiceAccounts[saKey] {
		return "", nil, v.rejected("kubernetes.io/serviceaccount", fmt.Errorf("kubernetes: serviceaccount %s is not allowed", saKey))
	}
	wantSub := "system:serviceaccount:" + ns + ":" + sa
	if v.principal != wantSub {
		return "", nil, v.rejected("sub", fmt.Errorf("kubernetes: subject does not match namespace/serviceaccount"))
	}
	if err := useOnce(ctx, k.Guard, k.Name(), v); err != nil {
		return "", nil, err
	}
	return v.principal, v.scopes, nil
}

// GCPMethod authenticates a Google-signed workload identity JWT, including GCE
// metadata identity tokens. It verifies Google-style nested compute_engine claims
// and requires an explicit project allow-list because Google signs tokens for
// every project with the same issuer and key set.
type GCPMethod struct {
	JWKS            crypto.JWKS
	Issuer          string
	Audience        string
	TenantID        string
	TenantClaim     string
	AllowedProjects map[string]bool
	Scopes          []string
	Now             func() time.Time
	Leeway          time.Duration
	Replay          *JTICache
	Guard           ReplayGuard
	// ExchangeUses is how many token exchanges one subject token may make
	// before it expires (M4-L4); zero or one means once. Machine login reads
	// AllowTokenReuse instead.
	ExchangeUses int
	// ExchangeAudiences limits what an exchange may ask for; see AudiencesAllowed.
	ExchangeAudiences []AudienceRule
	// AllowTokenReuse: see KubernetesSATMethod.AllowTokenReuse.
	AllowTokenReuse bool
}

// Name implements Method.
func (GCPMethod) Name() string { return "gcp" }

// Authenticate implements Method.
func (g GCPMethod) Authenticate(ctx context.Context, credential []byte) (string, []string, error) {
	if len(g.AllowedProjects) == 0 {
		return "", nil, errors.New("gcp: allowed_projects binding is required")
	}
	v, err := authenticateJWT(ctx, credential, jwtMethodOptions{
		name:        g.Name(),
		jwks:        g.JWKS,
		issuer:      g.Issuer,
		audience:    g.Audience,
		tenantID:    g.TenantID,
		tenantClaim: g.TenantClaim,
		scopes:      g.Scopes,
		now:         g.Now,
		leeway:      g.Leeway,
		replay:      g.Replay,
	})
	if err != nil {
		return "", nil, err
	}
	defer v.destroy()
	var c struct {
		Google struct {
			ComputeEngine struct {
				InstanceID   string `json:"instance_id"`
				ProjectID    string `json:"project_id"`
				Zone         string `json:"zone"`
				InstanceName string `json:"instance_name"`
			} `json:"compute_engine"`
		} `json:"google"`
	}
	if err := json.Unmarshal(v.raw, &c); err != nil {
		return "", nil, v.rejected("google", fmt.Errorf("gcp: parse claims: %w", err))
	}
	ce := c.Google.ComputeEngine
	if ce.InstanceID == "" || ce.ProjectID == "" {
		return "", nil, v.rejected("google", fmt.Errorf("gcp: token missing compute_engine instance/project"))
	}
	if !g.AllowedProjects[ce.ProjectID] {
		return "", nil, v.rejected("google.compute_engine.project_id", fmt.Errorf("gcp: project %s is not allowed", ce.ProjectID))
	}
	if err := useOnce(ctx, g.Guard, g.Name(), v); err != nil {
		return "", nil, err
	}
	return "gcp:" + ce.ProjectID + "/" + ce.InstanceID, v.scopes, nil
}

// AzureMethod authenticates an Azure workload JWT, such as a managed-identity or
// federated credential token. It checks the issuer/audience/signature, optional
// trstctl tenant claim, and an Azure tenant allow-list or tenant-specific issuer.
type AzureMethod struct {
	JWKS                crypto.JWKS
	Issuer              string
	Audience            string
	TenantID            string
	TenantClaim         string
	AllowedAzureTenants map[string]bool
	PrincipalClaim      string
	Scopes              []string
	Now                 func() time.Time
	Leeway              time.Duration
	Replay              *JTICache
	Guard               ReplayGuard
	// ExchangeUses is how many token exchanges one subject token may make
	// before it expires (M4-L4); zero or one means once. Machine login reads
	// AllowTokenReuse instead.
	ExchangeUses int
	// ExchangeAudiences limits what an exchange may ask for; see AudiencesAllowed.
	ExchangeAudiences []AudienceRule
	// AllowTokenReuse: see KubernetesSATMethod.AllowTokenReuse.
	AllowTokenReuse bool
}

// Name implements Method.
func (AzureMethod) Name() string { return "azure" }

// Authenticate implements Method.
func (a AzureMethod) Authenticate(ctx context.Context, credential []byte) (string, []string, error) {
	issuerTenant := AzureTenantFromIssuer(a.Issuer)
	if len(a.AllowedAzureTenants) == 0 && issuerTenant == "" {
		return "", nil, errors.New("azure: tenant allow-list or tenant-specific issuer is required")
	}
	subjectClaim := a.PrincipalClaim
	if subjectClaim == "" {
		subjectClaim = "oid"
	}
	v, err := authenticateJWT(ctx, credential, jwtMethodOptions{
		name:         a.Name(),
		jwks:         a.JWKS,
		issuer:       a.Issuer,
		audience:     a.Audience,
		tenantID:     a.TenantID,
		tenantClaim:  a.TenantClaim,
		subjectClaim: subjectClaim,
		scopes:       a.Scopes,
		now:          a.Now,
		leeway:       a.Leeway,
		replay:       a.Replay,
	})
	if err != nil {
		return "", nil, err
	}
	defer v.destroy()
	tid, ok, err := v.claims.string("tid")
	if err != nil {
		return "", nil, v.rejected("tid", fmt.Errorf("azure: parse tid claim: %w", err))
	}
	if len(a.AllowedAzureTenants) > 0 {
		if !ok || !a.AllowedAzureTenants[tid] {
			return "", nil, v.rejected("tid", fmt.Errorf("azure: tenant is not allowed"))
		}
	}
	if issuerTenant != "" && (!ok || !strings.EqualFold(tid, issuerTenant)) {
		return "", nil, v.rejected("tid", errors.New("azure: signed tid does not match issuer tenant"))
	}
	if err := useOnce(ctx, a.Guard, a.Name(), v); err != nil {
		return "", nil, err
	}
	return "azure:" + v.principal, v.scopes, nil
}

type jwtMethodOptions struct {
	name            string
	jwks            crypto.JWKS
	issuer          string
	audience        string
	tenantID        string
	tenantClaim     string
	subjectClaim    string
	scopes          []string
	scopesClaim     string
	requiredClaims  map[string]string
	principalPrefix string
	boundSubjects   []string
	boundClaims     map[string][]string
	now             func() time.Time
	leeway          time.Duration
	replay          *JTICache
}

type verifiedJWT struct {
	raw       []byte
	claims    jwtClaimSet
	principal string
	scopes    []string
	useKey    string
	exp       time.Time
	// issuer and subject are the token's own, for the record of a refusal.
	issuer, subject string
}

// rejected names the token in a refusal that a method makes after verifying it.
func (v verifiedJWT) rejected(claim string, err error) error {
	return &RejectionError{Issuer: v.issuer, Subject: v.subject, Claim: claim, Err: err}
}

func (v *verifiedJWT) destroy() {
	if v == nil {
		return
	}
	secret.Wipe(v.raw)
	for name, raw := range v.claims {
		secret.Wipe(raw)
		delete(v.claims, name)
	}
	v.raw = nil
	v.claims = nil
}

type registeredJWTClaims struct {
	Iss string   `json:"iss"`
	Aud audience `json:"aud"`
	Sub string   `json:"sub"`
	Exp int64    `json:"exp"`
	Nbf int64    `json:"nbf"`
	Iat int64    `json:"iat"`
	JTI string   `json:"jti"`
}

type jwtClaimSet map[string]json.RawMessage

func authenticateJWT(ctx context.Context, credential []byte, opts jwtMethodOptions) (verifiedJWT, error) {
	methodName := firstNonEmpty(opts.name, "jwt")
	raw, err := crypto.VerifyJWTBytes(credential, opts.jwks)
	if err != nil {
		return verifiedJWT{}, fmt.Errorf("%s: %w", methodName, err)
	}
	retainRaw := false
	var claims jwtClaimSet
	defer func() {
		if retainRaw {
			return
		}
		secret.Wipe(raw)
		for name, claim := range claims {
			secret.Wipe(claim)
			delete(claims, name)
		}
	}()
	var reg registeredJWTClaims
	if err := json.Unmarshal(raw, &reg); err != nil {
		return verifiedJWT{}, fmt.Errorf("%s: parse claims: %w", methodName, err)
	}
	// Every refusal from here on is of a token whose signature holds, so it
	// names the token's issuer and subject for the record.
	subject := reg.Sub
	refuse := func(claim string, err error) (verifiedJWT, error) {
		return verifiedJWT{}, &RejectionError{Issuer: reg.Iss, Subject: subject, Claim: claim, Err: err}
	}
	if opts.issuer != "" && reg.Iss != opts.issuer {
		return refuse("iss", fmt.Errorf("%s: unexpected issuer", methodName))
	}
	if opts.audience != "" && !reg.Aud.contains(opts.audience) {
		return refuse("aud", fmt.Errorf("%s: unexpected audience", methodName))
	}
	now := time.Now
	if opts.now != nil {
		now = opts.now
	}
	leeway := opts.leeway
	if leeway <= 0 {
		leeway = defaultLeeway
	}
	nowT := now()
	if reg.Exp == 0 {
		return refuse("exp", fmt.Errorf("%s: token has no exp claim", methodName))
	}
	if !nowT.Before(time.Unix(reg.Exp, 0)) {
		return refuse("exp", fmt.Errorf("%s: token expired", methodName))
	}
	if reg.Nbf != 0 && nowT.Add(leeway).Before(time.Unix(reg.Nbf, 0)) {
		return refuse("nbf", fmt.Errorf("%s: token not yet valid (nbf)", methodName))
	}
	if reg.Iat != 0 && nowT.Add(leeway).Before(time.Unix(reg.Iat, 0)) {
		return refuse("iat", fmt.Errorf("%s: token issued in the future (iat)", methodName))
	}
	if opts.replay != nil {
		if reg.JTI == "" {
			return refuse("jti", fmt.Errorf("%s: token has no jti (replay defense requires one)", methodName))
		}
		if !opts.replay.Add(reg.JTI, time.Unix(reg.Exp, 0), nowT) {
			return refuse("jti", fmt.Errorf("%s: token replayed (jti already seen)", methodName))
		}
	}

	if err := json.Unmarshal(raw, &claims); err != nil {
		return verifiedJWT{}, fmt.Errorf("%s: parse claim map: %w", methodName, err)
	}
	for claim, want := range opts.requiredClaims {
		got, ok, err := claims.string(claim)
		if err != nil {
			return refuse(claim, fmt.Errorf("%s: parse %s claim: %w", methodName, claim, err))
		}
		if !ok || got != want {
			return refuse(claim, fmt.Errorf("%s: required claim %s mismatch", methodName, claim))
		}
	}
	if opts.tenantClaim != "" {
		got, ok, err := claims.string(opts.tenantClaim)
		if err != nil {
			return refuse(opts.tenantClaim, fmt.Errorf("%s: parse tenant claim: %w", methodName, err))
		}
		if !ok || opts.tenantID == "" || got != opts.tenantID {
			return refuse(opts.tenantClaim, fmt.Errorf("%s: tenant claim mismatch", methodName))
		}
	}
	subjectClaim := firstNonEmpty(opts.subjectClaim, "sub")
	principal := reg.Sub
	if subjectClaim != "sub" {
		var ok bool
		principal, ok, err = claims.string(subjectClaim)
		if err != nil {
			return refuse(subjectClaim, fmt.Errorf("%s: parse subject claim: %w", methodName, err))
		}
		if !ok {
			principal = ""
		}
	}
	if principal != "" {
		subject = principal
	}
	if principal == "" {
		return refuse(subjectClaim, fmt.Errorf("%s: token has no subject", methodName))
	}
	if claim := unmetBound(opts.boundSubjects, opts.boundClaims, principal, claims); claim != "" {
		return refuse(claim, fmt.Errorf("%s: %w: claim %s", methodName, errOutOfBounds, claim))
	}
	if opts.principalPrefix != "" {
		principal = opts.principalPrefix + principal
	}
	scopes := append([]string(nil), opts.scopes...)
	// A JWT claim is identity-provider data, not permission authority unless the
	// operator explicitly names that claim as the method's scope source. This
	// prevents a workload-controlled `scope`/`scopes` claim from widening a
	// statically configured least-privilege grant.
	if opts.scopesClaim != "" {
		fromToken, ok, claimErr := claims.strings(opts.scopesClaim)
		if claimErr != nil {
			return refuse(opts.scopesClaim, fmt.Errorf("%s: parse scopes claim: %w", methodName, claimErr))
		}
		if !ok || len(fromToken) == 0 {
			return refuse(opts.scopesClaim, fmt.Errorf("%s: token has no non-empty %s scopes claim", methodName, opts.scopesClaim))
		}
		scopes = fromToken
	}
	// The single-use key binds the authenticated signing input, which is stable
	// across signature encodings. useOnce records it after the method's checks.
	useKey := signedJWTUseKey(credential)
	if reg.JTI != "" {
		useKey = "jti:" + crypto.SHA256Hex([]byte(reg.Iss+"\x00"+reg.JTI))
	}
	retainRaw = true
	return verifiedJWT{raw: raw, claims: claims, principal: principal, scopes: scopes, useKey: useKey, exp: time.Unix(reg.Exp, 0),
		issuer: reg.Iss, subject: subject}, nil
}

// ReplayRecordMargin is added to a credential's own expiry before it is handed
// to a durable single-use guard. The guard drops records on the database clock
// while the credential's life is judged on each replica's clock, so without a
// margin a captured proof could be reused in the last clock-skew window of its
// life (M0035).
const ReplayRecordMargin = 10 * time.Minute

// UseKey is the single-use key and expiry of a JWT credential that a method has
// already verified: the same key the methods' guards record, so a token used for
// one purpose counts as used for every other. It reads the claims without
// verifying them; call it only after Authenticate succeeded.
func UseKey(credential []byte) (string, time.Time, error) {
	parts := bytes.Split(credential, []byte("."))
	if len(parts) != 3 {
		return "", time.Time{}, errors.New("authmethod: not a JWT")
	}
	payload := make([]byte, base64.RawURLEncoding.DecodedLen(len(parts[1])))
	n, err := base64.RawURLEncoding.Decode(payload, parts[1])
	if err != nil {
		return "", time.Time{}, errors.New("authmethod: unreadable JWT claims")
	}
	defer secret.Wipe(payload)
	var reg registeredJWTClaims
	if err := json.Unmarshal(payload[:n], &reg); err != nil || reg.Exp == 0 {
		return "", time.Time{}, errors.New("authmethod: unreadable JWT claims")
	}
	key := signedJWTUseKey(credential)
	if reg.JTI != "" {
		key = "jti:" + crypto.SHA256Hex([]byte(reg.Iss+"\x00"+reg.JTI))
	}
	return key, time.Unix(reg.Exp, 0).Add(ReplayRecordMargin), nil
}

func signedJWTUseKey(credential []byte) string {
	lastDot := bytes.LastIndexByte(credential, '.')
	return "token:" + crypto.SHA256Hex(credential[:lastDot])
}

// useOnce records the token's single use with the method's durable guard. Each
// method calls it last, after its own checks, so a token refused for any reason
// never uses up a valid token's one use.
func useOnce(ctx context.Context, guard ReplayGuard, method string, v verifiedJWT) error {
	if guard == nil {
		return nil
	}
	first, err := guard.FirstUse(ctx, method, v.useKey, v.exp.Add(ReplayRecordMargin))
	if err != nil {
		return fmt.Errorf("%s: record single use: %w", method, err)
	}
	if !first {
		return v.rejected("jti", fmt.Errorf("%s: %w", method, ErrCredentialReplayed))
	}
	return nil
}

func (c jwtClaimSet) string(name string) (string, bool, error) {
	raw, ok := c[name]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return "", false, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false, err
	}
	return s, true, nil
}

func (c jwtClaimSet) strings(name string) ([]string, bool, error) {
	raw, ok := c[name]
	if !ok || len(raw) == 0 || string(raw) == "null" {
		return nil, false, nil
	}
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr, true, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, false, err
	}
	if strings.TrimSpace(s) == "" {
		return nil, true, nil
	}
	return strings.Fields(s), true, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
