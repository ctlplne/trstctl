// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/protocols/ari"
	"trstctl.com/trstctl/internal/store"
)

// ExternalCAFactory constructs one short-lived upstream CA client for one outbox
// delivery. cleanup MUST destroy every credential buffer and close idle network
// connections. The registry stores the factory, never the authority-bearing
// material used by the client (AN-8).
type ExternalCAFactory func(context.Context) (implementation ca.CA, cleanup func(), err error)

// ExternalARIFetch gets public RFC 9773 data using the selected ACME issuer's
// operator-owned egress and TLS policy. It carries no account credential.
type ExternalARIFetch func(context.Context, string) (ari.RenewalInfo, time.Duration, error)

// ExternalCA is one configured upstream CA registry entry served by the control
// plane. ID is the operator-facing stable selector; Type is the integration kind
// (for example "letsencrypt", "digicert", "adcs", "awspca"). Production wiring
// uses Name+Factory so credentials are loaded just in time. CA remains as a
// deliberate injection seam for already-constructed test and signed-WASM CAs.
type ExternalCA struct {
	ID       string
	Type     string
	Name     string
	TenantID string
	// Endpoint is non-secret operator routing metadata used to bind refusal
	// diagnostics to the exact D2 prove-fixed target.
	Endpoint       string
	CA             ca.CA
	Factory        ExternalCAFactory
	vaultRecovery  *vaultRecovery
	issuerLifetime ca.Option
	ARIFetch       ExternalARIFetch
	// Probe asks the CA's address for any answer, for the connection check.
	Probe func(context.Context) error
	// ARIIssuerKeyIDs are the normalized Subject Key Identifiers of this
	// authority's issuing intermediates (A51): a discovered leaf whose
	// Authority Key Identifier is one of them is polled for ARI here.
	ARIIssuerKeyIDs []string
	// ReplaySafety may opt a custom adapter into retry-after-ambiguous-failure
	// only when its receiver enforces ca.ProviderIdempotencyKey.
	ReplaySafety ca.ExternalIssueReplaySafety
	// UpstreamDNS01 records that this ACME authority validates names through the
	// tenant's DNS-01 provider configs. It is non-secret routing metadata used by
	// the endpoint-lifecycle preview to fail closed when no provider config can
	// publish a challenge for the requested name.
	UpstreamDNS01 bool
	// ADCSRevocation routes an adcs issuer's revocations to its relay (A162).
	ADCSRevocation ADCSRevocationRelay
	// AtlasV2 selects certificate-bound revocation for native GlobalSign factories.
	AtlasV2 bool
	// EntrustGatewayV1 enables confirmed revocation on the native CA Gateway.
	EntrustGatewayV1 bool
	// RevokeBy is how a venafi authority's revocations address the
	// certificate (OD-7): thumbprint or certificate_dn; empty for others.
	RevokeBy string
	// ClientCertFile is the certificate this deployment shows to the authority, if it
	// uses mutual TLS.
	ClientCertFile string
}

type factoryExternalCA struct {
	name    string
	factory ExternalCAFactory
}

func (c factoryExternalCA) Name() string { return c.name }

func (c factoryExternalCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	implementation, cleanup, err := c.factory(ctx)
	if err != nil {
		return ca.Certificate{}, err
	}
	if cleanup != nil {
		defer cleanup()
	}
	if implementation == nil {
		return ca.Certificate{}, errors.New("external CA factory returned no implementation")
	}
	return implementation.Issue(ctx, req)
}

// Revoke uses the same short-lived factory as issuance. No standing upstream
// credential or client is retained in the registry between worker attempts.
func (c factoryExternalCA) Revoke(ctx context.Context, req ca.RevokeRequest) error {
	implementation, cleanup, err := c.factory(ctx)
	if cleanup != nil {
		defer cleanup()
	}
	if err != nil {
		return err
	}
	if implementation == nil {
		return errors.New("external CA factory returned no implementation")
	}
	return ca.RevokeThrough(ctx, implementation, req)
}

type externalCAOperationRefContextKey struct{}

// diagnosticExternalCA observes the raw provider refusal before AD CS's
// at-most-once guard intentionally turns every ambiguous error into
// ErrEffectIndeterminate. After that guard, the stable HRESULT is gone.
type diagnosticExternalCA struct {
	inner       ca.CA
	authorityID string
	endpoint    string
	orch        *orchestrator.Orchestrator
}

func (c diagnosticExternalCA) Name() string { return c.inner.Name() }

func (c diagnosticExternalCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	certificate, err := c.inner.Issue(ctx, req)
	if err == nil || c.orch == nil {
		return certificate, err
	}
	operationKey, _ := ctx.Value(externalCAOperationRefContextKey{}).(string)
	if operationKey == "" {
		operationKey = req.ProviderIdempotencyKey
	}
	diagnosis := enrollmentdiag.ClassifyADCS(enrollmentdiag.StepAuthorize, err.Error(), err).WithEvidence(enrollmentdiag.Evidence{
		OperationRef: "external-ca:" + c.authorityID + ":" + operationKey,
		IdentityRef:  externalCAIdentityRef(req), EndpointRef: strings.TrimSpace(c.endpoint),
	})
	if diagnosticErr := c.orch.RecordEnrollmentDiagnosis(ctx, req.TenantID, diagnosis); diagnosticErr != nil {
		return ca.Certificate{}, errors.Join(err, fmt.Errorf("server: persist AD CS refusal diagnosis: %w", diagnosticErr))
	}
	return ca.Certificate{}, err
}

type externalCARegistry struct {
	items []api.ExternalCA
	byID  map[string]externalCAEntry
	// store refuses a subject key the tenant recorded as compromised before a
	// CSR goes to any connector (owner decision, batch 11).
	store *store.Store
	orch  *orchestrator.Orchestrator
}

type externalCAEntry struct {
	meta          api.ExternalCA
	tenantID      string
	svc           *ca.IssuanceService
	revocationCA  ca.CA
	vaultRecovery *vaultRecovery
	ariFetch      ExternalARIFetch
	probe         func(context.Context) error
	// ariIssuerKeyIDs is the normalized ARIIssuerKeyIDs set (A51).
	ariIssuerKeyIDs map[string]struct{}
	// adcsRevocation is set when an adcs issuer revokes through its relay (A162).
	adcsRevocation   ADCSRevocationRelay
	atlasV2          bool
	entrustGatewayV1 bool
	// endpoint is where the CA is asked.
	endpoint string
}

func (e externalCAEntry) boundTo(tenantID string) bool {
	return tenantID != "" && e.tenantID == tenantID
}

// matchesARIIssuer reports whether a leaf's Authority Key Identifier names one
// of this authority's declared issuing intermediates.
func (e externalCAEntry) matchesARIIssuer(authorityKeyID string) bool {
	if len(e.ariIssuerKeyIDs) == 0 || authorityKeyID == "" {
		return false
	}
	_, ok := e.ariIssuerKeyIDs[strings.ToLower(authorityKeyID)]
	return ok
}

// A factory wrapper exposes Revoke even when its real adapter cannot revoke.
// Use the shipped kind matrix for factories without constructing a credentialed
// client during a read-only preview. Direct plugins can report their own backend
// capability, including catemplate's optional RevokingBackend.
func (e externalCAEntry) canRevoke() bool {
	if e.adcsRevocation.Relay != "" {
		return true
	}
	if e.revocationCA == nil {
		return false
	}
	if capable, ok := e.revocationCA.(interface{ CanRevoke() bool }); ok {
		return capable.CanRevoke()
	}
	if _, ok := e.revocationCA.(factoryExternalCA); ok {
		if e.meta.Type == "entrust" {
			return e.entrustGatewayV1
		}
		if e.meta.Type == "globalsign" {
			return e.atlasV2
		}
		return ca.CanRevoke(e.meta.Type)
	}
	if _, ok := e.revocationCA.(diagnosticExternalCA); ok {
		return ca.CanRevoke(e.meta.Type)
	}
	_, ok := e.revocationCA.(ca.Revoker)
	return ok
}

func (s *Server) buildExternalCAService(d Deps, idem *orchestrator.Idempotency) (api.ExternalCAService, error) {
	externalCAs := append([]ExternalCA(nil), d.ExternalCAs...)
	if s.plugins != nil {
		externalCAs = append(externalCAs, s.plugins.ExternalCAs()...)
	}
	if len(externalCAs) == 0 {
		return nil, nil
	}
	if d.Store == nil || idem == nil || s.outbox == nil {
		return nil, fmt.Errorf("server: external CA registry requires store, idempotency, and outbox")
	}
	reg := &externalCARegistry{byID: map[string]externalCAEntry{}, store: d.Store, orch: s.orch}
	for _, cfg := range externalCAs {
		id := strings.TrimSpace(cfg.ID)
		if id == "" {
			return nil, fmt.Errorf("server: external CA registry entry has empty id")
		}
		if (cfg.CA == nil) == (cfg.Factory == nil) {
			return nil, fmt.Errorf("server: external CA %q must configure exactly one CA implementation or factory", id)
		}
		if _, exists := reg.byID[id]; exists {
			return nil, fmt.Errorf("server: duplicate external CA id %q", id)
		}
		if strings.TrimSpace(cfg.TenantID) == "" {
			return nil, fmt.Errorf("server: external CA %q requires a tenant binding", id)
		}
		implementation := cfg.CA
		name := strings.TrimSpace(cfg.Name)
		if cfg.Factory != nil {
			if name == "" {
				return nil, fmt.Errorf("server: external CA %q factory has no display name", id)
			}
			implementation = factoryExternalCA{name: name, factory: cfg.Factory}
		} else if name == "" {
			name = cfg.CA.Name()
		}
		typ := strings.TrimSpace(cfg.Type)
		if typ == "" {
			typ = implementation.Name()
		}
		if strings.EqualFold(typ, "adcs") && s.orch != nil {
			implementation = diagnosticExternalCA{
				inner: implementation, authorityID: id, endpoint: strings.TrimSpace(cfg.Endpoint), orch: s.orch,
			}
		}
		meta := api.ExternalCA{ID: id, Type: typ, Name: name, Status: "available", UpstreamDNS01: cfg.UpstreamDNS01,
			RevocationRelay: cfg.ADCSRevocation.Relay, RevocationCAConfig: cfg.ADCSRevocation.CAConfig, RevokeBy: cfg.RevokeBy}
		replaySafety := cfg.ReplaySafety
		if externalCATypeHasReceiverIdempotency(typ) {
			replaySafety = ca.ExternalIssueReconciled
		}
		if cfg.ARIFetch != nil && typ != "letsencrypt" {
			return nil, fmt.Errorf("server: external CA %q cannot fetch ACME ARI for type %q", id, typ)
		}
		var issuerKeyIDs map[string]struct{}
		if len(cfg.ARIIssuerKeyIDs) > 0 {
			if cfg.ARIFetch == nil {
				return nil, fmt.Errorf("server: external CA %q declares ARI issuer key ids but cannot fetch ACME ARI", id)
			}
			issuerKeyIDs = make(map[string]struct{}, len(cfg.ARIIssuerKeyIDs))
			for _, keyID := range cfg.ARIIssuerKeyIDs {
				normalized, err := config.NormalizeARIIssuerKeyID(keyID)
				if err != nil {
					return nil, fmt.Errorf("server: external CA %q ari_issuer_key_ids: %w", id, err)
				}
				issuerKeyIDs[normalized] = struct{}{}
			}
		}
		if cfg.ADCSRevocation.Relay != "" && (!strings.EqualFold(typ, "adcs") || strings.TrimSpace(cfg.TenantID) == "" ||
			!relay.ValidCAConfig(cfg.ADCSRevocation.CAConfig)) {
			return nil, fmt.Errorf("server: external CA %q revocation relay needs an adcs issuer, its tenant and its certsrv CA", id)
		}
		options := []ca.Option{ca.WithAuditLog(d.Log), ca.WithLifetimeWarning(d.Logger, d.LifecycleAlertBefore),
			ca.WithOutboxIssueWorker(id, s.wakeOutbox), ca.WithExternalIssueReplaySafety(replaySafety)}
		// The shipped ACME and Sectigo adapters say when they are about to
		// sign, as does an adapter that declares it (ca.SigningMarker).
		if _, marks := cfg.CA.(ca.SigningMarker); marks || cfg.Factory != nil && (typ == "letsencrypt" || typ == "sectigo") {
			options = append(options, ca.WithSigningMarkedByIssuer())
		}
		if s.orch != nil {
			revocable := externalCAEntry{meta: meta, revocationCA: implementation, adcsRevocation: cfg.ADCSRevocation,
				atlasV2: cfg.AtlasV2, entrustGatewayV1: cfg.EntrustGatewayV1}
			// An AD CS relay revokes recorded certificates only.
			options = append(options, ca.WithRefusedCertificateHandler(reg.noteRefused(id, revocable.canRevoke() && cfg.ADCSRevocation.Relay == "")))
		}
		if cfg.issuerLifetime != nil {
			options = append(options, cfg.issuerLifetime)
		}
		reg.byID[id] = externalCAEntry{
			meta: meta, tenantID: strings.TrimSpace(cfg.TenantID), revocationCA: implementation, vaultRecovery: cfg.vaultRecovery, probe: cfg.Probe,
			ariFetch: cfg.ARIFetch, ariIssuerKeyIDs: issuerKeyIDs, endpoint: strings.TrimSpace(cfg.Endpoint), adcsRevocation: cfg.ADCSRevocation, atlasV2: cfg.AtlasV2, entrustGatewayV1: cfg.EntrustGatewayV1,
			svc: ca.NewIssuanceService(implementation, idem, s.outbox, d.Store, options...),
		}
		reg.items = append(reg.items, meta)
	}
	sort.Slice(reg.items, func(i, j int) bool { return reg.items[i].ID < reg.items[j].ID })
	s.externalCAs = reg
	return reg, nil
}

func externalCATypeHasReceiverIdempotency(typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "awspca", "aws-pca", "gcpcas", "gcp-cas":
		return true
	default:
		return false
	}
}

func (r *externalCARegistry) ListExternalCAs(_ context.Context, tenantID string) ([]api.ExternalCA, error) {
	out := make([]api.ExternalCA, 0, len(r.items))
	for _, item := range r.items {
		entry := r.byID[item.ID]
		if entry.boundTo(tenantID) {
			item.RevokesManagedCertificates = item.Status == "available" && entry.canRevoke()
			item.Issues, item.Renews, item.ReadsStatus = true, true, true
			item.Revokes = entry.canRevoke()
			out = append(out, item)
		}
	}
	return out, nil
}

func (r *externalCARegistry) IssueExternalCA(ctx context.Context, tenantID, id, idempotencyKey, requestBinding string, req api.ExternalCAIssueRequest) (api.ExternalCAIssuedCertificate, error) {
	id = strings.TrimSpace(id)
	entry, ok := r.byID[id]
	if !ok {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: %s", api.ErrExternalCANotFound, id)
	}
	if !entry.boundTo(tenantID) {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: %s", api.ErrExternalCANotFound, id)
	}
	if tenantID == "" {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: missing tenant", api.ErrExternalCAInvalid)
	}
	if idempotencyKey == "" {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: missing idempotency key", api.ErrExternalCAInvalid)
	}
	if requestBinding == "" {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: missing authenticated request binding", api.ErrExternalCAInvalid)
	}
	if len(req.CSRDER) == 0 {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: csr_pem is required", api.ErrExternalCAInvalid)
	}
	if len(req.DNSNames) == 0 {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: dns_names is required", api.ErrExternalCAInvalid)
	}
	ttl := time.Duration(req.TTLSeconds) * time.Second
	if req.TTLSeconds < 0 {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: ttl_seconds cannot be negative", api.ErrExternalCAInvalid)
	}
	if err := refuseCompromisedCSRKey(ctx, r.store, tenantID, req.CSRDER); err != nil {
		return api.ExternalCAIssuedCertificate{}, err
	}
	neededBy, err := r.neededBy(ctx, tenantID, req)
	if err != nil {
		return api.ExternalCAIssuedCertificate{}, err
	}
	base := ca.ExternalIssueKey(idempotencyKey, id)
	orderKey, err := r.nextOrder(ctx, tenantID, base)
	if err != nil {
		return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: %w", api.ErrExternalCAUpstream, err)
	}
	// The same request while its order is still open is that order: asking
	// again must not make the CA sign one more certificate later.
	if orderKey == base && req.IdentityID == "" {
		if open, err := r.store.OpenExternalCAOrderKey(ctx, tenantID, id, requestBinding); err != nil {
			return api.ExternalCAIssuedCertificate{}, err
		} else if open != "" {
			orderKey = open
			base, _ = externalCAOrderBase(open)
		}
	}
	cert, err := entry.svc.Issue(ctx, ca.IssueRequest{
		TenantID:                tenantID,
		CSR:                     req.CSRDER,
		DNSNames:                req.DNSNames,
		TTL:                     ttl,
		ProfileName:             req.ProfileName,
		ReviewedProfileRevision: req.ProfileRevision,
		Protocol:                firstNonEmpty(req.Protocol, "api"),
		RequestedEKUs:           req.RequestedEKUs,
		RequestBinding:          requestBinding,
		// The caller states the CSR key's origin (the served route: requester);
		// a control-plane caller leaves it empty and records its own (A121).
		KeyOrigin:     req.KeyOrigin,
		OwnerID:       req.OwnerID,
		RenewsLeafDER: req.RenewsLeafDER,
		IdentityID:    req.IdentityID,
		NeededBy:      neededBy,
	}, orderKey)
	if err != nil {
		if errors.Is(err, store.ErrIdempotencyConflict) || errors.Is(err, orchestrator.ErrIdempotencyConflict) {
			return api.ExternalCAIssuedCertificate{}, orchestrator.ErrIdempotencyConflict
		}
		if errors.Is(err, ca.ErrExternalProfileRefused) {
			return api.ExternalCAIssuedCertificate{}, fmt.Errorf("%w: %s", api.ErrExternalCAInvalid, err)
		}
		if observed := ca.ExternalIssueObservation(err); observed != nil && ca.IsRefusedIssue(observed) {
			return api.ExternalCAIssuedCertificate{}, r.withAnswer(ctx, tenantID, base, refusedExternalIssue{observed})
		} else if observed != nil {
			return api.ExternalCAIssuedCertificate{}, r.withAnswer(ctx, tenantID, base, fmt.Errorf("%w: %w", api.ErrExternalCAUpstream, observed))
		}
		if errors.Is(err, ca.ErrExternalIssuePending) {
			return api.ExternalCAIssuedCertificate{}, r.withAnswer(ctx, tenantID, base, fmt.Errorf("%w: %w; the same request follows this order and returns the certificate once the CA has signed it, which is then also certificate %s",
				api.ErrExternalCAUpstream, ca.ErrExternalIssuePending, ca.ExternalCertificateID(tenantID, orderKey)))
		}
		if crypto.RefusedSubjectKey(err) {
			// Refused before any connector was called: the request's fault,
			// not the upstream's (owner decision, batch 11).
			return api.ExternalCAIssuedCertificate{}, err
		}
		return api.ExternalCAIssuedCertificate{}, r.withAnswer(ctx, tenantID, base, fmt.Errorf("%w: %s", api.ErrExternalCAUpstream, externalCAUpstreamDetail(err)))
	}
	if err := r.forgetAnswers(ctx, tenantID, req.IdentityID, orderKey); err != nil {
		return api.ExternalCAIssuedCertificate{}, err
	}
	return api.ExternalCAIssuedCertificate{
		CertificatePEM: string(cert.CertificatePEM),
		Serial:         cert.Serial,
		NotAfter:       cert.NotAfter,
		Issuer:         cert.Issuer,
	}, nil
}

// refusedExternalIssue answers a CA's final refusal as the request's fault. The observed
// error stays inside, so that a lifecycle job keeps its class from it.
type refusedExternalIssue struct{ observed error }

func (e refusedExternalIssue) Error() string {
	return api.ErrExternalCAInvalid.Error() + ": the CA refused the request and will not change its answer by waiting; " +
		"change what it names, then ask again with a new Idempotency-Key"
}

func (e refusedExternalIssue) Unwrap() []error { return []error{api.ErrExternalCAInvalid, e.observed} }

func (r *externalCARegistry) DeliverExternalCAIssue(ctx context.Context, m orchestrator.Message) error {
	var payload ca.ExternalIssuePayload
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return orchestrator.NoRequestSent(fmt.Errorf("server: decode external CA issue payload: %w", err))
	}
	entry, ok := r.byID[payload.AuthorityID]
	if !ok {
		// Nothing was sent: no authority is configured to send to.
		return orchestrator.NoRequestSent(fmt.Errorf("server: external CA outbox authority %q is not configured", payload.AuthorityID))
	}
	if !entry.boundTo(m.TenantID) {
		return orchestrator.NoRequestSent(fmt.Errorf("server: external CA outbox tenant is not bound to authority %q", payload.AuthorityID))
	}
	ctx = context.WithValue(ctx, externalCAOperationRefContextKey{}, m.IdempotencyKey)
	if m.VaultRecoverySHA256 != "" {
		if entry.meta.Type != "vaultpki" || entry.vaultRecovery == nil {
			return errors.New("server: original Vault verification is unavailable")
		}
		if err := refuseCompromisedCSRKey(ctx, r.store, m.TenantID, payload.CSR); err != nil {
			return err
		}
		// Route only by matching the protected grant to an exact proof.
		// Both worker paths reopen the evidence and check the binding again.
		v := entry.vaultRecovery
		original := ca.ProviderIdempotencyKey(m.IdempotencyKey)
		if payload.ProviderIdempotencyKey != "" && payload.ProviderIdempotencyKey != original {
			return vaultVerificationError{}
		}
		digest := crypto.SHA256Hex(m.Payload)
		first, e := v.inspect(vaultpki.SigningAuditReference(m.TenantID, original))
		if e == nil {
			if first.Outcome == "refused" && m.VaultRecoverySHA256 == store.VaultRecoveryBinding(store.VaultRefusalReceipt, digest, first.Digest) {
				return entry.svc.DeliverAfterVaultRefusal(ctx, m, v.verify)
			}
			if first.Outcome == "signed" && m.VaultRecoverySHA256 == store.VaultRecoveryBinding(store.VaultSignedReceipt, digest, first.Digest) {
				return entry.svc.DeliverVaultReadback(ctx, m, v.read)
			}
		}
		second := ca.ProviderIdempotencyKey(ca.VaultResubmissionKey(m.IdempotencyKey))
		retry, e := v.inspect(vaultpki.SigningAuditReference(m.TenantID, second))
		if e != nil || retry.Outcome != "signed" || m.VaultRecoverySHA256 != store.VaultRecoveryBinding(store.VaultSecondReceipt, digest, retry.Digest) {
			return vaultVerificationError{}
		}
		return entry.svc.DeliverVaultSecondReadback(ctx, m, v.readSecond)
	}
	ctx, health := watchReceiver(ctx)
	ctx, look := watchValidation(ctx, func(ctx context.Context, sentence string) error {
		return r.noteSentence(ctx, m, sentence)
	})
	orderErr := health.judge(entry.svc.DeliverExternalIssue(ctx, m))
	if orderErr != nil {
		if err := r.noteAnswer(ctx, m, orderErr, look.said(), health.unanswered(entry.endpoint)); err != nil {
			return errors.Join(orderErr, err)
		}
	}
	return orderErr
}

func externalCAIdentityRef(req ca.IssueRequest) string {
	for _, name := range req.DNSNames {
		if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
			return "dns:" + name
		}
	}
	if info, err := crypto.InspectCSR(req.CSR); err == nil {
		for _, name := range info.DNSNames {
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
				return "dns:" + name
			}
		}
	}
	return "csr-sha256:" + crypto.SHA256Hex(req.CSR)
}

func externalCAUpstreamDetail(err error) string {
	switch {
	case errors.Is(err, netsec.ErrSSRFBlocked):
		return "external CA upstream endpoint blocked by outbound network policy"
	case errors.Is(err, context.DeadlineExceeded):
		return "external CA upstream request timed out"
	case errors.Is(err, context.Canceled):
		return "external CA upstream request canceled"
	default:
		return "external CA upstream request failed"
	}
}
