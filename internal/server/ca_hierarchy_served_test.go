// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
	pcasissuer "trstctl.com/trstctl/internal/succession/issuer"
)

func TestCAIssueLeafRejectsUnrepresentableTTLBeforeAuthorityLookup(t *testing.T) {
	service := &caHierarchyService{}
	_, err := service.IssueLeaf(context.Background(), "tenant", "ca", api.CAIssueLeafRequest{
		CSRDER: []byte("request"), TTLSeconds: math.MaxInt64,
	})
	if !errors.Is(err, api.ErrCAHierarchyInvalid) {
		t.Fatalf("unrepresentable ttl error = %v, want invalid request before CA lookup", err)
	}
}

func TestServedManagedCALeafConsumesReviewedIssuanceAuthority(t *testing.T) {
	const profileName = "reviewed-managed-leaf"
	h := newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.RequiredApprovals = 1
		d.DefaultProfile = profileName
	})
	registerServedTenant(t, h, "Managed CA approval fixture")
	storeServerTestProfile(t, h.store, h.tenant, profileName, profile.CertificateProfile{
		Name: profileName, RequiresApproval: true,
		MaxValidity: profile.Duration(24 * time.Hour), AllowedProtocols: []string{"api"},
	})
	issuer := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "managed-leaf-issuer", []string{
		"issuers:write", "issuers:read", "certs:issue", "certs:read",
	})
	reviewer := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "managed-leaf-reviewer", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	rootSpec := map[string]any{
		"common_name": "reviewed managed CA", "max_path_len": 1,
		"ttl_seconds":           int64((30 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"svc.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, issuer, "create_root", "", rootSpec, 1, "managed-review-root-ceremony")
	approveCACeremony(t, h, reviewer, ceremony.ID, 1, "managed-review-root-decision")
	root := createRootCA(t, h, issuer, ceremony.ID, rootSpec, "managed-review-root-create")
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST",
		Bytes: hierarchyLeafCSR(t, "leaf.svc.example.test")}))
	issue := func(key string, ttl int64) (int, []byte) {
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", issuer, key,
			map[string]any{"csr_pem": csrPEM, "ttl_seconds": ttl})
	}
	firstCode, firstBody := issue("managed-review-leaf", 3600)
	if firstCode != http.StatusForbidden {
		t.Fatalf("reviewed issuance before approval = %d body=%s", firstCode, firstBody)
	}
	pending, err := h.store.ListOperationApprovals(t.Context(), h.tenant, store.ApprovalStatusPending, 10)
	if err != nil || len(pending) != 1 {
		t.Fatalf("managed leaf approval queue = (%d, %v), response=%s", len(pending), err, firstBody)
	}
	request := pending[0]
	if code, body := doBearer(t, h.ts, http.MethodGet,
		"/api/v1/approval-requests?status=pending", reviewer, "", nil); code != http.StatusOK ||
		!strings.Contains(string(body), request.ID) {
		t.Fatalf("reviewer queue omitted managed CA request = %d body=%s", code, body)
	} else {
		for _, fact := range []string{"reviewed managed CA", "leaf.svc.example.test", "1 hour"} {
			if !strings.Contains(string(body), fact) {
				t.Errorf("the reviewer is not shown %q: %s", fact, body)
			}
		}
	}
	if code, body := doBearer(t, h.ts, http.MethodPost,
		"/api/v1/approval-requests/"+request.ID+"/approvals", reviewer,
		"managed-review-decision", map[string]string{"intent_digest": request.IntentDigest}); code != http.StatusOK {
		t.Fatalf("review managed leaf = %d body=%s", code, body)
	}
	if code, body := issue("managed-review-leaf", 3600); code != http.StatusCreated {
		t.Fatalf("reviewed issuance = %d body=%s", code, body)
	}
	consumed, err := h.store.GetOperationApproval(t.Context(), h.tenant, request.ID)
	if err != nil || consumed.Status != store.ApprovalStatusConsumed || consumed.ConsumedEventID == "" {
		t.Fatalf("managed leaf approval consumption = (%+v, %v)", consumed, err)
	}
	event, found, err := h.log.EventByID(t.Context(), consumed.ConsumedEventID)
	if err != nil || !found || event.Type != projections.EventCAEndEntityIssued ||
		event.SchemaVersion != projections.CAEndEntityApprovedInventorySchemaVersion {
		t.Fatalf("reviewed leaf event = (%+v, %v, %v)", event, found, err)
	}
	var leaf projections.CAEndEntityInventoried
	if err := json.Unmarshal(event.Data, &leaf); err != nil || leaf.Approval == nil ||
		leaf.Approval.RequestID != request.ID || leaf.CAID != root.ID {
		t.Fatalf("reviewed leaf binding = (%+v, %v)", leaf, err)
	}
	if code, body := issue("managed-review-leaf-again", 3600); code != http.StatusForbidden {
		t.Fatalf("consumed authority accepted a second command = %d body=%s", code, body)
	}
}

func TestCASpecRejectsUnrepresentableTTL(t *testing.T) {
	err := validateCASpec(api.CASpec{CommonName: "CA", TTLSeconds: math.MaxInt64})
	if !errors.Is(err, api.ErrCAHierarchyInvalid) {
		t.Fatalf("unrepresentable CA lifetime error = %v, want invalid spec", err)
	}
}

func TestCASpecRequiresVisibleCommonName(t *testing.T) {
	if err := validateCASpec(api.CASpec{CommonName: "  "}); !errors.Is(err, api.ErrCAHierarchyInvalid) {
		t.Fatalf("blank CA common name error = %v, want invalid spec", err)
	}
}

func TestImportedCAParentRequiresExactNextCertificate(t *testing.T) {
	firstKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(firstKey.Destroy)
	secondKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secondKey.Destroy)
	profile := crypto.HierarchyCAProfile{CommonName: "registered root", MaxPathLen: 1, TTL: 24 * time.Hour}
	first, err := crypto.SelfSignedHierarchyCA(firstKey, profile)
	if err != nil {
		t.Fatal(err)
	}
	second, err := crypto.SelfSignedHierarchyCA(secondKey, profile)
	if err != nil {
		t.Fatal(err)
	}
	parent := store.CAAuthority{Status: "active", CertificatePEM: string(first.CertificatePEM)}
	if err := validateImportedCAParent(parent, [][]byte{second.CertificateDER, first.CertificateDER}); err != nil {
		t.Fatalf("exact registered parent rejected: %v", err)
	}
	if err := validateImportedCAParent(parent, [][]byte{second.CertificateDER, second.CertificateDER}); !errors.Is(err, api.ErrCAHierarchyInvalid) {
		t.Fatalf("different parent certificate = %v, want invalid", err)
	}
	if err := validateImportedCAParent(parent, [][]byte{first.CertificateDER}); !errors.Is(err, api.ErrCAHierarchyInvalid) {
		t.Fatalf("parent on imported root = %v, want invalid", err)
	}
	if err := validatePreparedCAIssuerParent(parent, [][]byte{first.CertificateDER}); err != nil {
		t.Fatalf("exact prepared issuer parent rejected: %v", err)
	}
	if err := validatePreparedCAIssuerParent(parent, [][]byte{second.CertificateDER}); !errors.Is(err, api.ErrCAHierarchyInvalid) {
		t.Fatalf("prepared issuer differs from registered parent = %v, want invalid", err)
	}
	parent.Status = "superseded"
	if err := validateImportedCAParent(parent, [][]byte{second.CertificateDER, first.CertificateDER}); !errors.Is(err, api.ErrCAHierarchyConflict) {
		t.Fatalf("superseded parent = %v, want conflict", err)
	}
	if err := validatePreparedCAIssuerParent(parent, [][]byte{first.CertificateDER}); !errors.Is(err, api.ErrCAHierarchyConflict) {
		t.Fatalf("superseded prepared issuer = %v, want conflict", err)
	}
}

func TestOfflineRootCeremonyPreviewBindsCertificateAlgorithmAndValidity(t *testing.T) {
	const tenantID = "11111111-1111-4111-8111-111111111111"
	service := &caHierarchyService{}
	profile := crypto.HierarchyCAProfile{
		CommonName: "Reviewed offline root", MaxPathLen: 1, TTL: 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{"offline.example.test"},
	}
	spec := api.CASpec{
		CommonName: profile.CommonName, MaxPathLen: profile.MaxPathLen,
		PermittedDNSDomains: profile.PermittedDNSDomains,
		TTLSeconds:          int64(profile.TTL.Seconds()), SignatureAlgorithm: "ECDSA-P256",
	}
	preview := func(cert string, reviewed api.CASpec) (api.CACeremonyPlanPreview, error) {
		return service.PreviewCeremony(context.Background(), tenantID, api.CACeremonyStartRequest{
			Operation: "import_offline_root", Threshold: 2,
			CertificatePEM: cert, Spec: reviewed,
		})
	}
	p256Key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p256Key.Destroy)
	p256, err := crypto.SelfSignedHierarchyCA(p256Key, profile)
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := preview(string(p256.CertificatePEM), spec); err != nil || !plan.Ready {
		t.Fatalf("matching offline root preview = %+v, %v; want ready", plan, err)
	}

	rsaKey, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rsaKey.Destroy)
	rsa, err := crypto.SelfSignedHierarchyCA(rsaKey, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := preview(string(rsa.CertificatePEM), spec); !errors.Is(err, api.ErrCAHierarchyInvalid) || !strings.Contains(err.Error(), "ECDSA-P256") {
		t.Fatalf("RSA root reviewed as ECDSA-P256 preview = %v; want algorithm refusal", err)
	}
	short := spec
	short.TTLSeconds = int64((30 * 24 * time.Hour).Seconds())
	if _, err := preview(string(p256.CertificatePEM), short); !errors.Is(err, api.ErrCAHierarchyInvalid) || !strings.Contains(err.Error(), "ttl_seconds") {
		t.Fatalf("one-year root reviewed with 30-day horizon preview = %v; want validity refusal", err)
	}
}

func TestManagedCARegulatedIssuanceRequiresIssuerStatusOrigin(t *testing.T) {
	service := &caHierarchyService{requireRevocationPointers: true}
	profile := crypto.LeafProfile{
		CRLDistributionPoints: []string{"https://built-in.example.test/crl"},
		OCSPServers:           []string{"https://built-in.example.test/ocsp"},
	}
	_, err := service.leafProfileForAuthority("11111111-1111-4111-8111-111111111111",
		store.CAAuthority{ID: "22222222-2222-4222-8222-222222222222"}, profile)
	if !errors.Is(err, api.ErrCAHierarchyInvalid) || !strings.Contains(err.Error(), "hierarchy_revocation_base_url") {
		t.Fatalf("regulated managed CA issuance without issuer status origin = %v, want actionable refusal", err)
	}
	service.requireRevocationPointers = false
	got, err := service.leafProfileForAuthority("11111111-1111-4111-8111-111111111111",
		store.CAAuthority{ID: "22222222-2222-4222-8222-222222222222"}, profile)
	if err != nil || len(got.CRLDistributionPoints) != 0 || len(got.OCSPServers) != 0 {
		t.Fatalf("standard managed CA inherited wrong issuer status pointers: %+v, %v", got, err)
	}
}

func TestCAAuthorityAppendSurvivesRolledBackInlineProjection(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := context.Background()
	ceremonyID, err := h.store.CreateKeyCeremony(ctx, h.tenant, "recovery-root", "opener", 1)
	if err != nil {
		t.Fatal(err)
	}
	notAfter := time.Now().UTC().Add(365 * 24 * time.Hour)
	expected := store.CAAuthority{
		ID: "1576505c-c130-474d-a80c-91fc9870a922", TenantID: h.tenant,
		CommonName: "Recovered root", Kind: "root", Status: "active",
		CertificatePEM: "-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n",
		SignerHandle:   "ca-recovered-root", Serial: "01", NotAfter: &notAfter, MaxPathLen: 1,
	}
	payload, err := json.Marshal(caAuthorityCreatedPayload(expected, ceremonyID, false, "", api.CAPossessionSelfSignature))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := h.log.Append(ctx, events.Event{Type: projections.EventCARootCreated, TenantID: h.tenant,
		SchemaVersion: projections.CAAuthorityCreatedEventSchemaVersion, Data: payload})
	if err != nil {
		t.Fatal(err)
	}
	originalErr := errors.New("injected SQL transaction rollback after event append")
	err = h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := projections.New(h.store).ApplyTx(ctx, tx, ev); err != nil {
			return err
		}
		return originalErr
	})
	if !errors.Is(err, originalErr) {
		t.Fatalf("injected rollback = %v", err)
	}
	before := servedEventCount(t, h, projections.EventCARootCreated)
	svc := &caHierarchyService{store: h.store}
	actual, err := svc.reconcileAppendedAuthority(ctx, h.tenant, ceremonyID, expected, ev, originalErr)
	if err != nil || actual.ID != expected.ID || actual.SignerHandle != expected.SignerHandle {
		t.Fatalf("reconcile appended authority = %+v, %v", actual, err)
	}
	ceremony, err := h.store.GetKeyCeremony(ctx, h.tenant, ceremonyID)
	if err != nil || ceremony.Status != "completed" {
		t.Fatalf("ceremony after recovery = %+v, %v", ceremony, err)
	}
	if after := servedEventCount(t, h, projections.EventCARootCreated); after != before {
		t.Fatalf("recovery appended a second CA event: %d -> %d", before, after)
	}
}

func TestServedCACeremonyPreviewIsExactEffectFreeAndSecretFree(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operatorToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-preview-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	rootSpec := map[string]any{
		"common_name":           "reviewed trust root",
		"max_path_len":          1,
		"ttl_seconds":           int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"preview.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	beforeAuthorities, err := h.store.ListCAAuthorities(context.Background(), h.tenant)
	if err != nil {
		t.Fatalf("ListCAAuthorities before preview: %v", err)
	}
	beforeEvents := servedEventCount(t, h, "ca.ceremony.started")

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operatorToken, "", map[string]any{
		"operation": "create_root",
		"threshold": 2,
		"spec":      rootSpec,
	})
	if code != http.StatusOK {
		t.Fatalf("preview CA ceremony = %d body=%s; want 200", code, body)
	}
	var preview struct {
		Capability             string         `json:"capability"`
		Operation              string         `json:"operation"`
		Ready                  bool           `json:"ready"`
		RequestFingerprint     string         `json:"request_fingerprint"`
		ApprovalThreshold      int            `json:"approval_threshold"`
		NormalizedSpec         map[string]any `json:"normalized_spec"`
		Changes                []string       `json:"changes"`
		Risks                  []string       `json:"risks"`
		VerificationSteps      []string       `json:"verification_steps"`
		PreviewWrites          []string       `json:"preview_writes"`
		PreviewExternalEffects []string       `json:"preview_external_effects"`
		SensitiveInputs        []string       `json:"sensitive_inputs"`
	}
	if err := json.Unmarshal(body, &preview); err != nil {
		t.Fatalf("decode CA ceremony preview: %v body=%s", err, body)
	}
	if preview.Capability != "F48" || preview.Operation != "create_root" || !preview.Ready || preview.RequestFingerprint == "" {
		t.Fatalf("CA ceremony preview identity = %+v", preview)
	}
	if preview.ApprovalThreshold != 2 || preview.NormalizedSpec["common_name"] != "reviewed trust root" {
		t.Fatalf("CA ceremony preview normalized request = %+v", preview)
	}
	if len(preview.Changes) == 0 || len(preview.Risks) == 0 || len(preview.VerificationSteps) == 0 {
		t.Fatalf("CA ceremony preview omits operator guidance: %+v", preview)
	}
	if preview.PreviewWrites == nil || len(preview.PreviewWrites) != 0 || preview.PreviewExternalEffects == nil || len(preview.PreviewExternalEffects) != 0 {
		t.Fatalf("CA ceremony preview is not explicitly effect-free: writes=%v external=%v", preview.PreviewWrites, preview.PreviewExternalEffects)
	}
	afterAuthorities, err := h.store.ListCAAuthorities(context.Background(), h.tenant)
	if err != nil {
		t.Fatalf("ListCAAuthorities after preview: %v", err)
	}
	if len(afterAuthorities) != len(beforeAuthorities) || servedEventCount(t, h, "ca.ceremony.started") != beforeEvents {
		t.Fatalf("preview changed durable state: authorities %d -> %d ceremony events %d -> %d",
			len(beforeAuthorities), len(afterAuthorities), beforeEvents, servedEventCount(t, h, "ca.ceremony.started"))
	}

	opaqueSignerReference := "signer-handle-must-not-leak"
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operatorToken, "", map[string]any{
		"operation":       "import_existing_ca",
		"threshold":       2,
		"certificate_pem": "not-a-certificate",
		"signer_handle":   opaqueSignerReference,
		"spec":            rootSpec,
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid certificate preview = %d body=%s; want 422 field-semantic refusal", code, body)
	}
	if strings.Contains(string(body), opaqueSignerReference) {
		t.Fatalf("preview error leaked signer handle: %s", body)
	}
	if servedEventCount(t, h, "ca.ceremony.started") != beforeEvents {
		t.Fatal("rejected preview wrote a ceremony event")
	}
}

func TestCAAuthorityCreateAppendFailureDoesNotCommit(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operatorToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "custodian", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	rootSpec := map[string]any{
		"common_name":         "append failure root",
		"ttl_seconds":         int64((365 * 24 * time.Hour).Seconds()),
		"signature_algorithm": "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, operatorToken, "create_root", "", rootSpec, 1, "append-failure-ceremony")
	approveCACeremony(t, h, approverToken, ceremony.ID, 1, "append-failure-approval")

	if err := h.log.Close(); err != nil {
		t.Fatalf("close event log: %v", err)
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/roots", operatorToken, "append-failure-create", map[string]any{
		"ceremony_id": ceremony.ID,
		"spec":        rootSpec,
	})
	if code == http.StatusCreated {
		t.Fatalf("root create succeeded with closed event log: body=%s", body)
	}

	authorities, err := h.store.ListCAAuthorities(context.Background(), h.tenant)
	if err != nil {
		t.Fatalf("ListCAAuthorities: %v", err)
	}
	if len(authorities) != 0 {
		t.Fatalf("append failure left durable CA authorities: %+v", authorities)
	}
	gotCeremony, err := h.store.GetKeyCeremony(context.Background(), h.tenant, ceremony.ID)
	if err != nil {
		t.Fatalf("GetKeyCeremony: %v", err)
	}
	if gotCeremony.Status != "pending" {
		t.Fatalf("append failure consumed ceremony: status=%q, want pending", gotCeremony.Status)
	}
	_, err = h.signer.Client().SignerForDualControlHandle(context.Background(), hierarchySignerHandle(ceremony.ID), signing.PurposeCASign, h.authz)
	if status.Code(err) != codes.NotFound {
		t.Fatalf("append failure left durable signer handle err=%v, want NotFound", err)
	}
}

func TestOfflineIntermediateCSRAppendFailureDestroysSigner(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operatorToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "custodian", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})

	offlineRootKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(offlineRootKey.Destroy)
	rootProfile := crypto.HierarchyCAProfile{
		CommonName:          "append failure offline root",
		MaxPathLen:          1,
		TTL:                 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{"offline-append.example.test"},
		EKUs:                []string{"serverAuth"},
	}
	offlineRoot, err := crypto.SelfSignedHierarchyCA(offlineRootKey, rootProfile)
	if err != nil {
		t.Fatalf("create offline root fixture: %v", err)
	}
	rootSpec := map[string]any{
		"common_name":           rootProfile.CommonName,
		"max_path_len":          rootProfile.MaxPathLen,
		"ttl_seconds":           int64(rootProfile.TTL.Seconds()),
		"permitted_dns_domains": rootProfile.PermittedDNSDomains,
		"extended_key_usages":   rootProfile.EKUs,
		"signature_algorithm":   "ecdsa-p256",
	}
	rootCeremony := createCACeremonyWithCertificate(t, h, operatorToken, "import_offline_root", string(offlineRoot.CertificatePEM), rootSpec, 1, "offline-append-root-ceremony")
	approveCACeremony(t, h, approverToken, rootCeremony.ID, 1, "offline-append-root-approval")
	root := importOfflineRootCA(t, h, operatorToken, rootCeremony.ID, string(offlineRoot.CertificatePEM), rootSpec, "offline-append-root-import")

	interSpec := map[string]any{
		"common_name":           "append failure offline intermediate",
		"max_path_len":          0,
		"ttl_seconds":           int64((30 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"offline-append.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	interCeremony := createCACeremony(t, h, operatorToken, "create_offline_intermediate", root.ID, interSpec, 1, "offline-append-intermediate-ceremony")
	approveCACeremony(t, h, approverToken, interCeremony.ID, 1, "offline-append-intermediate-approval")

	if err := h.log.Close(); err != nil {
		t.Fatalf("close event log: %v", err)
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/offline-intermediates/csr", operatorToken, "offline-append-intermediate-csr", map[string]any{
		"ceremony_id": interCeremony.ID,
		"spec":        interSpec,
	})
	if code == http.StatusCreated {
		t.Fatalf("offline intermediate CSR succeeded with closed event log: body=%s", body)
	}
	gotCeremony, err := h.store.GetKeyCeremony(context.Background(), h.tenant, interCeremony.ID)
	if err != nil {
		t.Fatalf("GetKeyCeremony: %v", err)
	}
	if gotCeremony.Status != "pending" {
		t.Fatalf("append failure consumed offline intermediate ceremony: status=%q, want pending", gotCeremony.Status)
	}
	_, err = h.signer.Client().SignerForDualControlHandle(context.Background(), hierarchySignerHandle(interCeremony.ID), signing.PurposeCASign, h.authz)
	if status.Code(err) != codes.NotFound {
		t.Fatalf("append failure left offline intermediate signer handle err=%v, want NotFound", err)
	}
}

func TestDestroyedOfflineIntermediateSignerRequiresFreshCeremony(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	handle := hierarchySignerHandle("destroyed-csr-ceremony")
	signer, created, err := h.srv.caHierarchy.createOrBindSigner(context.Background(), h.tenant, handle, crypto.ECDSAP256)
	if err != nil || !created {
		t.Fatalf("create ceremony signer = %v, created=%t", err, created)
	}
	if err := signer.Destroy(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, _, err = h.srv.caHierarchy.createOrBindSigner(context.Background(), h.tenant, handle, crypto.ECDSAP256)
	if !errors.Is(err, api.ErrCAHierarchyConflict) || !strings.Contains(err.Error(), "new ceremony") {
		t.Fatalf("destroyed handle retry = %v; want actionable ceremony conflict", err)
	}
	fresh, created, err := h.srv.caHierarchy.createOrBindSigner(context.Background(), h.tenant, hierarchySignerHandle("fresh-csr-ceremony"), crypto.ECDSAP256)
	if err != nil || !created || fresh == nil {
		t.Fatalf("fresh ceremony signer = %v, created=%t", err, created)
	}
}

func TestExternalIntermediateCSRAppendFailureDoesNotConsumeCeremony(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operatorToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "custodian", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	rootSpec := map[string]any{
		"common_name":           "append failure served root",
		"max_path_len":          1,
		"ttl_seconds":           int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"external-append.example.test"},
		"signature_algorithm":   "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operatorToken, "create_root", "", rootSpec, 1, "external-append-root-ceremony")
	approveCACeremony(t, h, approverToken, rootCeremony.ID, 1, "external-append-root-approval")
	root := createRootCA(t, h, operatorToken, rootCeremony.ID, rootSpec, "external-append-root-create")

	externalKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(externalKey.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "append failure external intermediate",
	}, externalKey)
	if err != nil {
		t.Fatalf("create external intermediate CSR: %v", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	interSpec := map[string]any{
		"common_name":           "append failure external intermediate",
		"max_path_len":          0,
		"ttl_seconds":           int64((24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"external-append.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
	}
	interCeremony := createCACeremonyWithCSR(t, h, operatorToken, root.ID, csrPEM, interSpec, 1, "external-append-intermediate-ceremony")
	approveCACeremony(t, h, approverToken, interCeremony.ID, 1, "external-append-intermediate-approval")

	if err := h.log.Close(); err != nil {
		t.Fatalf("close event log: %v", err)
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", operatorToken, "external-append-intermediate-csr", map[string]any{
		"ceremony_id": interCeremony.ID,
		"csr_pem":     csrPEM,
		"spec":        interSpec,
	})
	if code == http.StatusCreated {
		t.Fatalf("external intermediate CSR succeeded with closed event log: body=%s", body)
	}
	gotCeremony, err := h.store.GetKeyCeremony(context.Background(), h.tenant, interCeremony.ID)
	if err != nil {
		t.Fatalf("GetKeyCeremony: %v", err)
	}
	if gotCeremony.Status != "pending" {
		t.Fatalf("append failure consumed external intermediate ceremony: status=%q, want pending", gotCeremony.Status)
	}
}

func TestServedCAHierarchyCeremonyAndLeafIssuance(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()}, func(d *Deps) {
		d.HierarchyRevocationBaseURL = "https://status.example.test"
		d.LeafProfile.CRLDistributionPoints = []string{"https://built-in.example.test/crl"}
		d.LeafProfile.OCSPServers = []string{"https://built-in.example.test/ocsp"}
	})
	registerServedTenant(t, h, "Operating tenant fixture")
	openerToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-operator", []string{
		"issuers:write", "issuers:read", "certs:issue", "certs:read", "identities:write",
	})
	approverOne := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "custodian-one", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverTwo := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "custodian-two", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})

	rootSpec := map[string]any{
		"common_name":           "trstctl customer root",
		"max_path_len":          1,
		"ttl_seconds":           int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"svc.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, openerToken, "create_root", "", rootSpec, 2, "root-ceremony")
	if review := rootCeremony.Review; review == nil || review.Operation != "create_root" || review.CommonName != "trstctl customer root" ||
		review.KeyAlgorithm != "ecdsa-p256" || review.TTLSeconds != int64((365*24*time.Hour).Seconds()) ||
		review.MaxPathLen == nil || *review.MaxPathLen != 1 || !slices.Equal(review.PermittedDNSDomains, []string{"svc.example.test"}) {
		t.Fatalf("a custodian cannot see what the root ceremony asks for: %+v", review)
	}

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/roots", openerToken, "root-before-quorum", map[string]any{
		"ceremony_id": rootCeremony.ID,
		"spec":        rootSpec,
	})
	if code != http.StatusConflict || !strings.Contains(string(body), "quorum") {
		t.Fatalf("root before quorum = %d body=%s; want 409 quorum problem", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+rootCeremony.ID+"/approvals", openerToken, "root-self-approval", nil)
	if code != http.StatusConflict {
		t.Fatalf("root self-approval = %d body=%s; want 409 separation-of-duties refusal", code, body)
	}
	if !bytes.Contains(body, []byte("another custodian")) || bytes.Contains(body, []byte("store:")) || bytes.Contains(body, []byte("api:")) {
		t.Errorf("self-approval must give a next step without exposing implementation errors: %s", body)
	}
	approveCACeremony(t, h, approverOne, rootCeremony.ID, 1, "root-approval-one")
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/roots", openerToken, "root-one-approval", map[string]any{
		"ceremony_id": rootCeremony.ID,
		"spec":        rootSpec,
	})
	if code != http.StatusConflict || !strings.Contains(string(body), "quorum") {
		t.Fatalf("root after one approval = %d body=%s; want 409 quorum problem", code, body)
	}
	approveCACeremony(t, h, approverTwo, rootCeremony.ID, 2, "root-approval-two")
	root := createRootCA(t, h, openerToken, rootCeremony.ID, rootSpec, "root-create")
	if root.Kind != "root" || root.CommonName != rootSpec["common_name"] || root.CertificatePEM == "" || root.SignerHandle == "" {
		t.Fatalf("root response = %+v; want root with certificate and signer handle", root)
	}
	if root.PossessionProof != "self_signature" {
		t.Fatalf("root possession = %q; want self_signature", root.PossessionProof)
	}

	interSpec := map[string]any{
		"common_name":           "trstctl customer issuing intermediate",
		"ttl_seconds":           int64((180 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"svc.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	interCeremony := createCACeremony(t, h, openerToken, "create_intermediate", root.ID, interSpec, 2, "intermediate-ceremony")
	if review := interCeremony.Review; review == nil || review.Parent != "trstctl customer root" || review.CommonName != "trstctl customer issuing intermediate" {
		t.Fatalf("a custodian cannot see the parent of the intermediate: %+v", review)
	}
	approveCACeremony(t, h, approverOne, interCeremony.ID, 1, "intermediate-approval-one")
	approveCACeremony(t, h, approverTwo, interCeremony.ID, 2, "intermediate-approval-two")
	inter := createIntermediateCA(t, h, openerToken, interCeremony.ID, root.ID, interSpec, "intermediate-create")
	if inter.Kind != "intermediate" || inter.ParentID == nil || *inter.ParentID != root.ID || inter.SignerHandle == "" {
		t.Fatalf("intermediate response = %+v; want child of root with signer handle", inter)
	}
	// eMudhra, Part 4: the new key answered a fresh challenge before it was certified.
	if inter.PossessionProof != "signer_challenge" {
		t.Fatalf("intermediate possession = %q; want signer_challenge", inter.PossessionProof)
	}

	client := h.signer.Client()
	leafSigner, err := client.GenerateKey(context.Background(), crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate leaf key in signer: %v", err)
	}
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "leaf.svc.example.test",
		DNSNames:   []string{"leaf.svc.example.test"},
	}, leafSigner)
	if err != nil {
		t.Fatalf("create CSR: %v", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/issue", openerToken, "hierarchy-leaf-issue", map[string]any{
		"csr_pem":     csrPEM,
		"ttl_seconds": int64((24 * time.Hour).Seconds()),
	})
	if code != http.StatusCreated {
		t.Fatalf("issue hierarchy leaf = %d body=%s; want 201", code, body)
	}
	var issued struct {
		CertificatePEM string `json:"certificate_pem"`
		Serial         string `json:"serial"`
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.CertificatePEM == "" || issued.Serial == "" {
		t.Fatalf("decode issued leaf: %v body=%s", err, body)
	}
	leafDER := caCertDER(t, []byte(issued.CertificatePEM))
	if err := crypto.VerifyLeafSignedByCA(leafDER, caCertDER(t, []byte(inter.CertificatePEM))); err != nil {
		t.Fatalf("leaf was not signed by served hierarchy intermediate: %v", err)
	}
	info, err := certinfo.Inspect(leafDER)
	if err != nil {
		t.Fatalf("inspect leaf: %v", err)
	}
	if info.Subject != "CN=leaf.svc.example.test" || len(info.DNSNames) != 1 || info.DNSNames[0] != "leaf.svc.example.test" {
		t.Fatalf("leaf identity = subject %q DNS %v; want hierarchy-issued leaf.svc.example.test", info.Subject, info.DNSNames)
	}
	if want := "https://status.example.test/crl/" + h.tenant + "/authorities/" + inter.ID; len(info.CRLDistributionPoints) != 1 || info.CRLDistributionPoints[0] != want {
		t.Fatalf("managed CA leaf CRL pointer = %v, want exact issuer %s", info.CRLDistributionPoints, want)
	}
	if want := "https://status.example.test/ocsp/" + h.tenant + "/authorities/" + inter.ID; len(info.OCSPServers) != 1 || info.OCSPServers[0] != want {
		t.Fatalf("managed CA leaf OCSP pointer = %v, want exact issuer %s", info.OCSPServers, want)
	}
	inventoried, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, info.SHA256Fingerprint)
	if err != nil {
		t.Fatalf("managed CA leaf missing from exact-revocation inventory: %v", err)
	}
	if inventoried.ID == "" || inventoried.Serial != info.SerialNumber || inventoried.Issuer != info.Issuer ||
		inventoried.Subject != info.Subject || inventoried.Source != "issued" ||
		inventoried.KeyOrigin != "requester" || inventoried.IssuanceEventID == "" ||
		len(inventoried.CertificateDER) == 0 {
		t.Fatalf("managed CA inventory omitted signed identity, issuer or custody: %+v", inventoried)
	}
	if _, err := h.store.GetCertificateByFingerprint(t.Context(), "11111111-1111-4111-8111-111111111112", info.SHA256Fingerprint); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("another tenant read the managed CA leaf: %v", err)
	}
	if rec, found, err := h.store.LookupIssuedCert(context.Background(), h.tenant, inter.ID, store.StoredSerial(issued.Serial)); err != nil {
		t.Fatalf("lookup hierarchy issued serial: %v", err)
	} else if !found || rec.Revoked() {
		t.Fatalf("hierarchy issued serial row = found %v %+v, want active ca_issued_certs row", found, rec)
	}
	managedIDs, err := h.store.ManagedCAAuthoritiesWithIssuedCerts(t.Context(), h.tenant)
	if err != nil || len(managedIDs) != 1 || managedIDs[0] != inter.ID {
		t.Fatalf("managed CA CRL scheduler authorities = %v, %v; want exact issuing intermediate", managedIDs, err)
	}

	// The served endpoint returned a verified leaf. Its immutable issuance fact
	// must be available to usage reconciliation as well as the CA serial index.
	var mintFacts int
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT count(*) FROM certificate_metadata_receipts
			WHERE tenant_id=$1 AND issuance_status='mint' AND issuance_fingerprint=$2`,
			h.tenant, info.SHA256Fingerprint).Scan(&mintFacts)
	}); err != nil {
		t.Fatal(err)
	}
	if mintFacts != 1 {
		t.Errorf("served hierarchy leaf has %d immutable mint facts, want 1 for the independently verified certificate", mintFacts)
	}
	// B5-4: each signer-backed authority queued one publication at its creation
	// (root, intermediate) so its responder exists before any leaf; the
	// issuance adds exactly one more.
	if intents := exactRevocationOutboxCount(t, h); intents != 3 {
		t.Fatalf("managed CA creation and issuance queued %d signed-CRL intents, want three (two creations, one issuance)", intents)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("publish initial managed CA CRL from the durable outbox: %v", err)
	}

	storedInter, err := h.store.GetCAAuthority(context.Background(), h.tenant, inter.ID)
	if err != nil {
		t.Fatalf("load hierarchy intermediate: %v", err)
	}
	hierarchySvc := h.srv.buildCAHierarchyService(Deps{
		Store: h.store, Log: h.log, Signer: h.signer, LeafProfile: h.srv.leafProfile,
	}).(*caHierarchyService)
	caSigner, err := hierarchySvc.signerForAuthority(context.Background(), storedInter)
	if err != nil {
		t.Fatalf("hierarchy CA signer: %v", err)
	}
	ocspSigner, err := h.srv.provisionOCSPResponderSigner(context.Background(), h.signer.Client(), inter.ID)
	if err != nil {
		t.Fatalf("hierarchy OCSP signer: %v", err)
	}
	interDER := caCertDER(t, []byte(inter.CertificatePEM))
	revoc := newRevocationService(h.store, h.log, h.srv.proj, inter.ID, caSigner, interDER, ocspSigner)
	reqDER, err := crypto.BuildOCSPRequestForSerial(interDER, issued.Serial)
	if err != nil {
		t.Fatalf("build hierarchy OCSP request: %v", err)
	}
	{
		response, err := http.Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + inter.ID)
		if err != nil {
			t.Fatalf("read initial public managed CA CRL: %v", err)
		}
		der, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("initial public managed CA CRL = HTTP %d read %v", response.StatusCode, readErr)
		}
		parsed, err := crypto.ParseCRL(der, interDER)
		if err != nil || serialListed(parsed.RevokedSerials, issued.Serial) {
			t.Fatalf("initial signed managed CA CRL revoked an active leaf: %+v, %v", parsed, err)
		}
		response, err = http.Post(h.ts.URL+"/ocsp/"+h.tenant+"/authorities/"+inter.ID,
			"application/ocsp-request", bytes.NewReader(reqDER))
		if err != nil {
			t.Fatalf("read initial public managed CA OCSP: %v", err)
		}
		der, readErr = io.ReadAll(io.LimitReader(response.Body, 1<<20))
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("initial public managed CA OCSP = HTTP %d read %v", response.StatusCode, readErr)
		}
		status, err := crypto.ParseOCSPResponse(der, interDER)
		if err != nil || status.Status != crypto.OCSPGood || !serialListed([]string{status.Serial}, issued.Serial) {
			t.Fatalf("initial signed managed CA OCSP did not report exact active leaf: %+v, %v", status, err)
		}
	}
	goodDER, err := revoc.respondOCSP(context.Background(), h.tenant, reqDER)
	if err != nil {
		t.Fatalf("hierarchy OCSP before revoke: %v", err)
	}
	good, err := crypto.ParseOCSPResponse(goodDER, interDER)
	if err != nil {
		t.Fatalf("parse hierarchy OCSP before revoke: %v", err)
	}
	if good.Status != crypto.OCSPGood {
		t.Fatalf("hierarchy OCSP status before revoke = %q, want good", good.Status)
	}
	for name, altered := range map[string]store.Certificate{
		"different serial":      func() store.Certificate { c := inventoried; c.Serial = "01"; return c }(),
		"different fingerprint": func() store.Certificate { c := inventoried; c.Fingerprint = strings.Repeat("0", 64); return c }(),
		"different tenant": func() store.Certificate {
			c := inventoried
			c.TenantID = "11111111-1111-4111-8111-111111111112"
			return c
		}(),
	} {
		if _, err := h.srv.certificateRevocationAuthority(t.Context(), altered); !errors.Is(err, orchestrator.ErrCertificateRevocationUnsupported) {
			t.Fatalf("%s was accepted as the managed leaf's revocation authority: %v", name, err)
		}
	}
	statusCode, revokeBody := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", openerToken,
		"hierarchy-exact-leaf-revoke", map[string]any{"certificate_ids": []string{inventoried.ID}, "reason": "keyCompromise"})
	if statusCode != http.StatusOK || !strings.Contains(string(revokeBody), `"total_revoked":1`) {
		t.Fatalf("public managed CA leaf revocation = HTTP %d %s, want one exact revoked leaf", statusCode, revokeBody)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatalf("publish managed CA revocation from the durable outbox: %v", err)
	}
	if count := exactRevocationOutboxCount(t, h); count != 4 {
		t.Fatalf("managed CA creation, initial and revoked publication intents = %d, want exactly four", count)
	}
	response, err := http.Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + inter.ID)
	if err != nil {
		t.Fatalf("read public managed CA CRL: %v", err)
	}
	publicCRL, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/pkix-crl" {
		t.Fatalf("public managed CA CRL = HTTP %d type %q read %v", response.StatusCode, response.Header.Get("Content-Type"), readErr)
	}
	publicCRLInfo, err := crypto.ParseCRL(publicCRL, interDER)
	if err != nil || !serialListed(publicCRLInfo.RevokedSerials, issued.Serial) {
		t.Fatalf("public managed CA CRL omitted exact revoked serial: %+v, %v", publicCRLInfo, err)
	}
	statusCode, distributionBody := doBearer(t, h.ts, http.MethodGet, "/api/v1/revocation/crls", openerToken, "", nil)
	if statusCode != http.StatusOK {
		t.Fatalf("managed CA CRL distribution API = HTTP %d %s", statusCode, distributionBody)
	}
	var distributions struct {
		Items []struct {
			CAID    string `json:"ca_id"`
			FullURL string `json:"full_url"`
		} `json:"items"`
	}
	if err := json.Unmarshal(distributionBody, &distributions); err != nil {
		t.Fatalf("decode managed CA distribution: %v", err)
	}
	var managedURL string
	for _, item := range distributions.Items {
		if item.CAID == inter.ID {
			managedURL = item.FullURL
		}
	}
	if managedURL != "/crl/"+h.tenant+"/authorities/"+inter.ID {
		t.Fatalf("managed CA distribution points at wrong issuer: %q", managedURL)
	}
	response, err = http.Post(h.ts.URL+"/ocsp/"+h.tenant+"/authorities/"+inter.ID, "application/ocsp-request", bytes.NewReader(reqDER))
	if err != nil {
		t.Fatalf("read public managed CA OCSP: %v", err)
	}
	publicOCSP, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/ocsp-response" {
		t.Fatalf("public managed CA OCSP = HTTP %d type %q read %v", response.StatusCode, response.Header.Get("Content-Type"), readErr)
	}
	publicStatus, err := crypto.ParseOCSPResponse(publicOCSP, interDER)
	if err != nil || publicStatus.Status != crypto.OCSPRevoked || !serialListed([]string{publicStatus.Serial}, issued.Serial) {
		t.Fatalf("public managed CA OCSP omitted exact revoked serial: %+v, %v", publicStatus, err)
	}
	response, err = http.Get(h.ts.URL + "/crl/11111111-1111-4111-8111-111111111112/authorities/" + inter.ID)
	if err != nil {
		t.Fatalf("cross-tenant managed CA CRL request: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-tenant managed CA CRL = HTTP %d, want 404", response.StatusCode)
	}
	if rec, found, err := h.store.LookupIssuedCert(context.Background(), h.tenant, inter.ID, store.StoredSerial(issued.Serial)); err != nil {
		t.Fatalf("lookup revoked hierarchy serial: %v", err)
	} else if !found || !rec.Revoked() {
		t.Fatalf("revoked hierarchy serial row = found %v %+v, want revoked ca_issued_certs row", found, rec)
	}
	revokedDER, err := revoc.respondOCSP(context.Background(), h.tenant, reqDER)
	if err != nil {
		t.Fatalf("hierarchy OCSP after revoke: %v", err)
	}
	revoked, err := crypto.ParseOCSPResponse(revokedDER, interDER)
	if err != nil {
		t.Fatalf("parse hierarchy OCSP after revoke: %v", err)
	}
	if revoked.Status != crypto.OCSPRevoked {
		t.Fatalf("hierarchy OCSP status after revoke = %q, want revoked", revoked.Status)
	}
	crlDER, err := revoc.generateCRL(context.Background(), h.tenant)
	if err != nil {
		t.Fatalf("generate hierarchy CRL: %v", err)
	}
	crlInfo, err := crypto.ParseCRL(crlDER, interDER)
	if err != nil {
		t.Fatalf("parse hierarchy CRL: %v", err)
	}
	if !serialListed(crlInfo.RevokedSerials, issued.Serial) {
		t.Fatalf("hierarchy CRL revoked serials = %v, want %s", crlInfo.RevokedSerials, issued.Serial)
	}
	if !h.hasEvent(t, "ca.root.created") || !h.hasEvent(t, "ca.intermediate.created") || !h.hasEvent(t, "ca.endentity.issued") {
		t.Fatal("hierarchy create/issue events were not recorded")
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("managed CA inventory and responder rebuild: %v", err)
	}
	replayed, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, info.SHA256Fingerprint)
	if err != nil || replayed.ID != inventoried.ID || replayed.IssuanceEventID != inventoried.IssuanceEventID {
		t.Fatalf("rebuild changed the exact managed leaf inventory identity: %+v, %v", replayed, err)
	}
	if rec, found, err := h.store.LookupIssuedCert(t.Context(), h.tenant, inter.ID, store.StoredSerial(issued.Serial)); err != nil || !found || !rec.Revoked() {
		t.Fatalf("rebuild lost the authority's revoked serial: found=%v record=%+v error=%v", found, rec, err)
	}
	pcasExtension, err := pcasissuer.AuthorityEpochExtension("int20-served-issuer", 2, 7)
	if err != nil {
		t.Fatal(err)
	}
	// The leaf above was revoked for keyCompromise, so its key is now recorded
	// as compromised in this tenant and no path certifies it again (batch 11):
	// the PCAS leaf needs a fresh key.
	pcasKey, err := client.GenerateKey(context.Background(), crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate PCAS leaf key in signer: %v", err)
	}
	pcasCSRDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "leaf.svc.example.test",
		DNSNames:   []string{"leaf.svc.example.test"},
	}, pcasKey)
	if err != nil {
		t.Fatalf("create PCAS CSR: %v", err)
	}
	if _, err := h.srv.caHierarchy.IssuePCASLeaf(t.Context(), h.tenant,
		inter.SignerHandle, caCertDER(t, []byte(inter.CertificatePEM)), csrDER,
		time.Hour, pcasExtension); !crypto.RefusedSubjectKey(err) {
		t.Fatalf("PCAS issuance for the key revoked for keyCompromise = %v; want it refused", err)
	}
	pcasLeafDER, err := h.srv.caHierarchy.IssuePCASLeaf(t.Context(), h.tenant,
		inter.SignerHandle, caCertDER(t, []byte(inter.CertificatePEM)), pcasCSRDER,
		time.Hour, pcasExtension)
	if err != nil {
		t.Fatalf("managed CA refused the PCAS extension through its authorized signer path: %v", err)
	}
	if err := crypto.VerifyLeafSignedByCA(pcasLeafDER, caCertDER(t, []byte(inter.CertificatePEM))); err != nil {
		t.Fatalf("PCAS leaf signature: %v", err)
	}
	issuerID, epoch, rotation, err := pcasissuer.ParseAuthorityEpoch(pcasLeafDER)
	if err != nil || issuerID != "int20-served-issuer" || epoch != 2 || rotation != 7 {
		t.Fatalf("PCAS leaf tuple = %q/%d/%d, err=%v", issuerID, epoch, rotation, err)
	}
	pcasInfo, err := certinfo.Inspect(pcasLeafDER)
	if err != nil {
		t.Fatal(err)
	}
	pcasInventory, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, pcasInfo.SHA256Fingerprint)
	if err != nil || pcasInventory.IssuanceEventID == "" || pcasInventory.KeyOrigin != "requester" {
		t.Fatalf("PCAS managed CA leaf missing tenant-bound source inventory: %+v err=%v", pcasInventory, err)
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("PCAS managed CA leaf cold projection rebuild: %v", err)
	}
	pcasReplayed, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, pcasInfo.SHA256Fingerprint)
	if err != nil || pcasReplayed.IssuanceEventID != pcasInventory.IssuanceEventID {
		t.Fatalf("PCAS leaf source inventory did not survive replay: %+v err=%v", pcasReplayed, err)
	}
	if _, err := h.store.GetCertificateByFingerprint(t.Context(), "11111111-1111-4111-8111-111111111112", pcasInfo.SHA256Fingerprint); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("another tenant read the PCAS managed CA leaf: %v", err)
	}
	if _, err := h.srv.caHierarchy.IssuePCASLeaf(t.Context(), h.tenant,
		inter.SignerHandle, caCertDER(t, []byte(root.CertificatePEM)), csrDER,
		time.Hour, pcasExtension); err == nil {
		t.Fatal("PCAS leaf accepted a different public CA certificate for the bound handle")
	}
}

func TestServedCARotationWithoutDowntimeCAPCA03(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-rotation-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-rotation-approver", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})

	rootSpec := map[string]any{
		"common_name":           "rotation root",
		"max_path_len":          1,
		"ttl_seconds":           int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"rotation.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "rotation-root-ceremony")
	approveCACeremony(t, h, approver, rootCeremony.ID, 1, "rotation-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "rotation-root-create")

	intermediateSpec := map[string]any{
		"common_name":           "rotation issuing intermediate",
		"ttl_seconds":           int64((180 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"rotation.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	oldCeremony := createCACeremony(t, h, operator, "create_intermediate", root.ID, intermediateSpec, 1, "rotation-old-ceremony")
	approveCACeremony(t, h, approver, oldCeremony.ID, 1, "rotation-old-approval")
	oldCA := createIntermediateCA(t, h, operator, oldCeremony.ID, root.ID, intermediateSpec, "rotation-old-create")

	successorSpec := map[string]any{
		"common_name":           "rotation issuing intermediate v2",
		"ttl_seconds":           int64((180 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"rotation.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	successorCeremony := createCACeremony(t, h, operator, "create_intermediate", root.ID, successorSpec, 1, "rotation-successor-ceremony")
	approveCACeremony(t, h, approver, successorCeremony.ID, 1, "rotation-successor-approval")
	successorCA := createIntermediateCA(t, h, operator, successorCeremony.ID, root.ID, successorSpec, "rotation-successor-create")

	before := issueHierarchyLeaf(t, h, operator, oldCA.ID, "before.rotation.example.test", "rotation-old-before")
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(before.CertificatePEM)), caCertDER(t, []byte(oldCA.CertificatePEM))); err != nil {
		t.Fatalf("pre-rotation leaf did not chain to predecessor: %v", err)
	}
	beforeRotationEvents := servedEventCount(t, h, "ca.authority.rotated")
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+oldCA.ID+"/rotate/preview", operator, "", map[string]any{
		"successor_id": successorCA.ID,
		"reason":       "CAP-CA-03 zero-downtime overlap",
	})
	if code != http.StatusOK {
		t.Fatalf("preview CA rotation = %d body=%s; want 200", code, body)
	}
	var rotationPreview struct {
		Capability             string            `json:"capability"`
		Operation              string            `json:"operation"`
		Ready                  bool              `json:"ready"`
		RequestFingerprint     string            `json:"request_fingerprint"`
		Predecessor            servedCAAuthority `json:"predecessor"`
		Successor              servedCAAuthority `json:"successor"`
		PreviewWrites          []string          `json:"preview_writes"`
		PreviewExternalEffects []string          `json:"preview_external_effects"`
	}
	if err := json.Unmarshal(body, &rotationPreview); err != nil {
		t.Fatalf("decode CA rotation preview: %v body=%s", err, body)
	}
	if rotationPreview.Capability != "F48" || rotationPreview.Operation != "rotate_ca" || !rotationPreview.Ready || rotationPreview.RequestFingerprint == "" ||
		rotationPreview.Predecessor.ID != oldCA.ID || rotationPreview.Successor.ID != successorCA.ID {
		t.Fatalf("CA rotation preview identity = %+v", rotationPreview)
	}
	if rotationPreview.PreviewWrites == nil || len(rotationPreview.PreviewWrites) != 0 || rotationPreview.PreviewExternalEffects == nil || len(rotationPreview.PreviewExternalEffects) != 0 {
		t.Fatalf("CA rotation preview is not explicitly effect-free: writes=%v external=%v", rotationPreview.PreviewWrites, rotationPreview.PreviewExternalEffects)
	}
	unchangedOld, err := h.store.GetCAAuthority(context.Background(), h.tenant, oldCA.ID)
	if err != nil {
		t.Fatalf("load predecessor after preview: %v", err)
	}
	unchangedSuccessor, err := h.store.GetCAAuthority(context.Background(), h.tenant, successorCA.ID)
	if err != nil {
		t.Fatalf("load successor after preview: %v", err)
	}
	if unchangedOld.Status != "active" || unchangedSuccessor.Status != "active" || servedEventCount(t, h, "ca.authority.rotated") != beforeRotationEvents {
		t.Fatalf("rotation preview changed state: predecessor=%q successor=%q events=%d->%d", unchangedOld.Status, unchangedSuccessor.Status, beforeRotationEvents, servedEventCount(t, h, "ca.authority.rotated"))
	}

	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+oldCA.ID+"/rotate", operator, "rotation-activate-cap-ca-03", map[string]any{
		"successor_id": successorCA.ID,
		"reason":       "CAP-CA-03 zero-downtime overlap",
	})
	if code != http.StatusOK {
		t.Fatalf("activate CA rotation = %d body=%s; want 200", code, body)
	}
	var rotation struct {
		Predecessor     servedCAAuthority `json:"predecessor"`
		Successor       servedCAAuthority `json:"successor"`
		IssuePath       string            `json:"issue_path"`
		ActiveIssuePath string            `json:"active_issue_path"`
		OverlapIssuers  []struct {
			AuthorityID string `json:"authority_id"`
			Role        string `json:"role"`
			Status      string `json:"status"`
			IssuePath   string `json:"issue_path"`
		} `json:"overlap_issuers"`
	}
	if err := json.Unmarshal(body, &rotation); err != nil {
		t.Fatalf("decode CA rotation: %v body=%s", err, body)
	}
	if rotation.Predecessor.Status != "superseded" || rotation.Successor.Status != "active" {
		t.Fatalf("rotation statuses = predecessor %q successor %q; want superseded/active", rotation.Predecessor.Status, rotation.Successor.Status)
	}
	if rotation.Successor.ReplacesID == nil || *rotation.Successor.ReplacesID != oldCA.ID {
		t.Fatalf("successor replaces_id = %v; want predecessor %s", rotation.Successor.ReplacesID, oldCA.ID)
	}
	storedPredecessor, err := h.store.GetCAAuthority(context.Background(), h.tenant, oldCA.ID)
	if err != nil {
		t.Fatalf("load projected predecessor: %v", err)
	}
	storedSuccessor, err := h.store.GetCAAuthority(context.Background(), h.tenant, successorCA.ID)
	if err != nil {
		t.Fatalf("load projected successor: %v", err)
	}
	if storedPredecessor.Status != "superseded" {
		t.Fatalf("projected predecessor status = %q; want superseded", storedPredecessor.Status)
	}
	if storedSuccessor.ReplacesID == nil || *storedSuccessor.ReplacesID != oldCA.ID {
		t.Fatalf("projected successor replaces_id = %v; want predecessor %s", storedSuccessor.ReplacesID, oldCA.ID)
	}
	if rotation.IssuePath != "/api/v1/ca/authorities/"+oldCA.ID+"/issue" || rotation.ActiveIssuePath != "/api/v1/ca/authorities/"+successorCA.ID+"/issue" {
		t.Fatalf("rotation paths = %q / %q; want predecessor and successor issue paths", rotation.IssuePath, rotation.ActiveIssuePath)
	}
	if len(rotation.OverlapIssuers) != 2 {
		t.Fatalf("overlap issuers = %+v; want predecessor and successor", rotation.OverlapIssuers)
	}

	throughStableOldURL := issueHierarchyLeaf(t, h, operator, oldCA.ID, "after.rotation.example.test", "rotation-old-after")
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(throughStableOldURL.CertificatePEM)), caCertDER(t, []byte(successorCA.CertificatePEM))); err != nil {
		t.Fatalf("post-rotation leaf from predecessor URL did not chain to successor: %v", err)
	}
	throughSuccessorURL := issueHierarchyLeaf(t, h, operator, successorCA.ID, "direct.rotation.example.test", "rotation-successor-direct")
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(throughSuccessorURL.CertificatePEM)), caCertDER(t, []byte(successorCA.CertificatePEM))); err != nil {
		t.Fatalf("post-rotation leaf from successor URL did not chain to successor: %v", err)
	}
	managedIDs, err := h.store.ManagedCAAuthoritiesWithIssuedCerts(t.Context(), h.tenant)
	if err != nil || !slices.Contains(managedIDs, oldCA.ID) || !slices.Contains(managedIDs, successorCA.ID) {
		t.Fatalf("CRL scheduler dropped a superseded or successor authority: ids=%v err=%v", managedIDs, err)
	}
	if _, err := h.srv.regenerateDueManagedCRLs(t.Context()); err != nil {
		t.Fatalf("refresh managed CA CRLs across rotation: %v", err)
	}
	for _, issuer := range []servedCAAuthority{oldCA, successorCA} {
		response, err := http.Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + issuer.ID)
		if err != nil {
			t.Fatalf("read rotated authority CRL %s: %v", issuer.ID, err)
		}
		crlDER, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("rotated authority CRL %s = HTTP %d read %v", issuer.ID, response.StatusCode, readErr)
		}
		if _, err := crypto.ParseCRL(crlDER, caCertDER(t, []byte(issuer.CertificatePEM))); err != nil {
			t.Fatalf("rotated authority CRL %s has no valid issuer signature: %v", issuer.ID, err)
		}
	}
	if !h.hasEvent(t, "ca.authority.rotated") || !h.hasEvent(t, "ca.endentity.issued") {
		t.Fatal("CA rotation did not record rotation and issuance audit events")
	}
}

func TestServedCARekeyCAPCA06(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-rekey-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-rekey-approver", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})

	rootSpec := map[string]any{
		"common_name":           "rekey root",
		"max_path_len":          1,
		"ttl_seconds":           int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"rekey.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "rekey-root-ceremony")
	approveCACeremony(t, h, approver, rootCeremony.ID, 1, "rekey-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "rekey-root-create")

	intermediateSpec := map[string]any{
		"common_name":           "rekey issuing intermediate",
		"ttl_seconds":           int64((180 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"rekey.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	interCeremony := createCACeremony(t, h, operator, "create_intermediate", root.ID, intermediateSpec, 1, "rekey-intermediate-ceremony")
	approveCACeremony(t, h, approver, interCeremony.ID, 1, "rekey-intermediate-approval")
	oldCA := createIntermediateCA(t, h, operator, interCeremony.ID, root.ID, intermediateSpec, "rekey-intermediate-create")

	before := issueHierarchyLeaf(t, h, operator, oldCA.ID, "before.rekey.example.test", "rekey-before")
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(before.CertificatePEM)), caCertDER(t, []byte(oldCA.CertificatePEM))); err != nil {
		t.Fatalf("pre-rekey leaf did not chain to original CA: %v", err)
	}

	rekeyTTL := int64((90 * 24 * time.Hour).Seconds())
	rekeyReason := "CAP-CA-06 planned CA certificate renewal and re-key"
	rekeySpec := map[string]any{
		"common_name": "rekey issuing intermediate", "ttl_seconds": rekeyTTL,
		"permitted_dns_domains": []string{"rekey.example.test"},
		"extended_key_usages":   []string{"serverAuth"}, "max_path_len": 0,
		"signature_algorithm": "ecdsa-p256",
	}
	previewCode, previewBody := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", map[string]any{
		"operation": "rekey_ca", "authority_id": oldCA.ID, "threshold": 1,
		"spec": rekeySpec, "reason": rekeyReason,
	})
	if previewCode != http.StatusOK || !bytes.Contains(previewBody, []byte(`"ttl_seconds":7776000`)) ||
		!bytes.Contains(previewBody, []byte(`"signature_algorithm":"ecdsa-p256"`)) || !bytes.Contains(previewBody, []byte(rekeyReason)) {
		t.Fatalf("exact re-key preview = %d body=%s", previewCode, previewBody)
	}
	for _, tc := range []struct {
		name   string
		spec   map[string]any
		reason string
	}{
		{"missing lifetime and profile", map[string]any{"common_name": "rekey issuing intermediate"}, rekeyReason},
		{"missing reason", rekeySpec, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", map[string]any{
				"operation": "rekey_ca", "authority_id": oldCA.ID, "threshold": 1,
				"spec": tc.spec, "reason": tc.reason,
			})
			if code != http.StatusUnprocessableEntity {
				t.Fatalf("inexact re-key preview = %d body=%s; want 422", code, body)
			}
		})
	}
	rekeyCeremony := createCARekeyCeremony(t, h, operator, oldCA.ID, rekeySpec, rekeyReason, 1, "rekey-ceremony")
	approveCACeremony(t, h, approver, rekeyCeremony.ID, 1, "rekey-approval")
	for _, tc := range []struct {
		name   string
		ttl    int64
		reason string
	}{
		{"changed lifetime", rekeyTTL + 86400, rekeyReason},
		{"changed reason", rekeyTTL, "different reason"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+oldCA.ID+"/rekey", operator, "rekey-refuse-"+tc.name, map[string]any{
				"ceremony_id": rekeyCeremony.ID, "ttl_seconds": tc.ttl, "reason": tc.reason,
			})
			if code != http.StatusConflict {
				t.Fatalf("changed reviewed re-key plan = %d body=%s; want 409", code, body)
			}
		})
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+oldCA.ID+"/rekey", operator, "rekey-activate-cap-ca-06", map[string]any{
		"ceremony_id": rekeyCeremony.ID,
		"ttl_seconds": rekeyTTL,
		"reason":      rekeyReason,
	})
	if code != http.StatusCreated {
		t.Fatalf("re-key CA authority = %d body=%s; want 201", code, body)
	}
	var rotation struct {
		Predecessor     servedCAAuthority `json:"predecessor"`
		Successor       servedCAAuthority `json:"successor"`
		IssuePath       string            `json:"issue_path"`
		ActiveIssuePath string            `json:"active_issue_path"`
	}
	if err := json.Unmarshal(body, &rotation); err != nil {
		t.Fatalf("decode CA re-key: %v body=%s", err, body)
	}
	if rotation.Predecessor.Status != "superseded" || rotation.Successor.Status != "active" {
		t.Fatalf("re-key statuses = predecessor %q successor %q; want superseded/active", rotation.Predecessor.Status, rotation.Successor.Status)
	}
	if rotation.Successor.ID == oldCA.ID || rotation.Successor.SignerHandle == oldCA.SignerHandle || rotation.Successor.CertificatePEM == oldCA.CertificatePEM {
		t.Fatalf("re-key successor did not get fresh authority material: old=%+v successor=%+v", oldCA, rotation.Successor)
	}
	if rotation.Successor.ReplacesID == nil || *rotation.Successor.ReplacesID != oldCA.ID {
		t.Fatalf("successor replaces_id = %v; want predecessor %s", rotation.Successor.ReplacesID, oldCA.ID)
	}
	if rotation.IssuePath != "/api/v1/ca/authorities/"+oldCA.ID+"/issue" || rotation.ActiveIssuePath != "/api/v1/ca/authorities/"+rotation.Successor.ID+"/issue" {
		t.Fatalf("re-key paths = %q / %q; want stable predecessor and active successor paths", rotation.IssuePath, rotation.ActiveIssuePath)
	}
	storedPredecessor, err := h.store.GetCAAuthority(context.Background(), h.tenant, oldCA.ID)
	if err != nil {
		t.Fatalf("load projected re-key predecessor: %v", err)
	}
	storedSuccessor, err := h.store.GetCAAuthority(context.Background(), h.tenant, rotation.Successor.ID)
	if err != nil {
		t.Fatalf("load projected re-key successor: %v", err)
	}
	if storedPredecessor.Status != "superseded" || storedSuccessor.ReplacesID == nil || *storedSuccessor.ReplacesID != oldCA.ID {
		t.Fatalf("projected re-key state = predecessor %+v successor %+v", storedPredecessor, storedSuccessor)
	}

	throughStableOldURL := issueHierarchyLeaf(t, h, operator, oldCA.ID, "after.rekey.example.test", "rekey-old-after")
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(throughStableOldURL.CertificatePEM)), caCertDER(t, []byte(rotation.Successor.CertificatePEM))); err != nil {
		t.Fatalf("post-rekey leaf from predecessor URL did not chain to fresh CA: %v", err)
	}
	throughSuccessorURL := issueHierarchyLeaf(t, h, operator, rotation.Successor.ID, "direct.rekey.example.test", "rekey-successor-direct")
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(throughSuccessorURL.CertificatePEM)), caCertDER(t, []byte(rotation.Successor.CertificatePEM))); err != nil {
		t.Fatalf("post-rekey leaf from successor URL did not chain to fresh CA: %v", err)
	}
	if !h.hasEvent(t, "ca.authority.rekeyed") || !h.hasEvent(t, "ca.endentity.issued") {
		t.Fatal("CA re-key did not record re-key and issuance audit events")
	}
}

func TestServedCAHierarchySignsExternalIntermediateCSRRequiresCeremony(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	token := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "spire-upstream-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approver := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "spire-upstream-approver", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverTwo := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "spire-upstream-approver-two", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	certsIssueOnly := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "leaf-issuer", []string{
		"certs:issue",
	})

	rootSpec := map[string]any{
		"common_name":           "trstctl SPIRE upstream root",
		"max_path_len":          1,
		"ttl_seconds":           int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.org"},
		"signature_algorithm":   "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, token, "create_root", "", rootSpec, 1, "spire-root-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "spire-root-approval")
	root := createRootCA(t, h, token, ceremony.ID, rootSpec, "spire-root-create")

	spireCAKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(spireCAKey.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: "SPIRE Server CA",
	}, spireCAKey)
	if err != nil {
		t.Fatalf("create SPIRE intermediate CSR: %v", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	intermediateSpec := map[string]any{
		"common_name":           "SPIRE Server CA",
		"max_path_len":          0,
		"ttl_seconds":           int64((24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.org"},
		"extended_key_usages":   []string{"serverAuth"},
	}
	issueBody := map[string]any{
		"csr_pem": csrPEM,
		"spec":    intermediateSpec,
	}

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", certsIssueOnly, "spire-intermediate-csr-certs-only", issueBody)
	if code != http.StatusForbidden {
		t.Fatalf("certs:issue-only external intermediate CSR = %d body=%s; want 403 issuers:write", code, body)
	}

	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", token, "spire-intermediate-csr-no-ceremony", issueBody)
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "ceremony_id") {
		t.Fatalf("external intermediate CSR without ceremony = %d body=%s; want 422 ceremony_id", code, body)
	}

	intermediateCeremony := createCACeremonyWithCSR(t, h, token, root.ID, csrPEM, intermediateSpec, 2, "spire-intermediate-csr-ceremony")
	issueBody["ceremony_id"] = intermediateCeremony.ID

	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", token, "spire-intermediate-csr-before-quorum", issueBody)
	if code != http.StatusConflict || !strings.Contains(string(body), "quorum") {
		t.Fatalf("external intermediate CSR before quorum = %d body=%s; want 409 quorum problem", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+intermediateCeremony.ID+"/approvals", token, "spire-intermediate-csr-self-approval", nil)
	if code != http.StatusConflict {
		t.Fatalf("external intermediate CSR self-approval = %d body=%s; want 409 separation-of-duties refusal", code, body)
	}
	approveCACeremony(t, h, approver, intermediateCeremony.ID, 1, "spire-intermediate-csr-approval-one")

	mismatchedSpec := map[string]any{
		"common_name":           "SPIRE Server CA",
		"max_path_len":          0,
		"ttl_seconds":           int64((24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"wrong.example.org"},
		"extended_key_usages":   []string{"serverAuth"},
	}
	mismatchedCeremony := createCACeremonyWithCSR(t, h, token, root.ID, csrPEM, mismatchedSpec, 1, "spire-intermediate-csr-mismatch-ceremony")
	approveCACeremony(t, h, approver, mismatchedCeremony.ID, 1, "spire-intermediate-csr-mismatch-approval")
	mismatchedBody := map[string]any{
		"ceremony_id": mismatchedCeremony.ID,
		"csr_pem":     csrPEM,
		"spec":        intermediateSpec,
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", token, "spire-intermediate-csr-purpose-mismatch", mismatchedBody)
	if code != http.StatusConflict || !strings.Contains(string(body), "purpose") {
		t.Fatalf("external intermediate CSR purpose mismatch = %d body=%s; want 409 purpose mismatch", code, body)
	}

	approveCACeremony(t, h, approverTwo, intermediateCeremony.ID, 2, "spire-intermediate-csr-approval-two")
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", token, "spire-intermediate-csr", issueBody)
	if code != http.StatusCreated {
		t.Fatalf("sign external intermediate CSR = %d body=%s; want 201", code, body)
	}
	var issued struct {
		CertificatePEM string `json:"certificate_pem"`
		Serial         string `json:"serial"`
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.CertificatePEM == "" || issued.Serial == "" {
		t.Fatalf("decode issued intermediate: %v body=%s", err, body)
	}
	childDER := caCertDER(t, []byte(issued.CertificatePEM))
	if err := crypto.VerifyLeafSignedByCA(childDER, caCertDER(t, []byte(root.CertificatePEM))); err != nil {
		t.Fatalf("SPIRE intermediate did not verify against trstctl root: %v", err)
	}
	info, err := certinfo.Inspect(childDER)
	if err != nil {
		t.Fatalf("inspect issued SPIRE intermediate: %v", err)
	}
	if !info.IsCA {
		t.Fatal("issued SPIRE authority is not a CA certificate")
	}
	if !h.hasEvent(t, "ca.intermediate_csr.issued") {
		t.Fatal("no ca.intermediate_csr.issued event was recorded for the served SPIRE path")
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", token, "spire-intermediate-csr-replay-new-idem", issueBody)
	if code != http.StatusConflict || !strings.Contains(string(body), "pending") {
		t.Fatalf("external intermediate CSR ceremony replay = %d body=%s; want 409 consumed ceremony", code, body)
	}
}

func TestServedCAHierarchyOfflineRootWorkflow(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "offline-root-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverOne := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "offline-root-custodian-one", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverTwo := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "offline-root-custodian-two", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})

	offlineRootKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(offlineRootKey.Destroy)
	rootProfile := crypto.HierarchyCAProfile{
		CommonName:          "offline airgapped root",
		MaxPathLen:          1,
		TTL:                 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{"offline.example.test"},
		EKUs:                []string{"serverAuth"},
	}
	offlineRoot, err := crypto.SelfSignedHierarchyCA(offlineRootKey, rootProfile)
	if err != nil {
		t.Fatalf("create offline root fixture: %v", err)
	}
	rootPEM := string(offlineRoot.CertificatePEM)
	rootSpec := map[string]any{
		"common_name":           rootProfile.CommonName,
		"max_path_len":          rootProfile.MaxPathLen,
		"ttl_seconds":           int64(rootProfile.TTL.Seconds()),
		"permitted_dns_domains": rootProfile.PermittedDNSDomains,
		"extended_key_usages":   rootProfile.EKUs,
		"signature_algorithm":   "ecdsa-p256",
	}
	rootCeremony := createCACeremonyWithCertificate(t, h, operator, "import_offline_root", rootPEM, rootSpec, 2, "offline-root-ceremony")

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/offline-roots", operator, "offline-root-before-quorum", map[string]any{
		"ceremony_id":     rootCeremony.ID,
		"certificate_pem": rootPEM,
		"spec":            rootSpec,
	})
	if code != http.StatusConflict || !strings.Contains(string(body), "quorum") {
		t.Fatalf("offline root import before quorum = %d body=%s; want 409 quorum problem", code, body)
	}
	approveCACeremony(t, h, approverOne, rootCeremony.ID, 1, "offline-root-approval-one")
	approveCACeremony(t, h, approverTwo, rootCeremony.ID, 2, "offline-root-approval-two")
	root := importOfflineRootCA(t, h, operator, rootCeremony.ID, rootPEM, rootSpec, "offline-root-import")
	if root.Kind != "root" || root.SignerHandle != "" || root.CertificatePEM == "" {
		t.Fatalf("offline root = %+v; want imported public root with no signer handle", root)
	}
	targetKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(targetKey.Destroy)
	target, err := crypto.SelfSignedHierarchyCA(targetKey, crypto.HierarchyCAProfile{
		CommonName: "offline cross-sign preview target", MaxPathLen: 0,
		TTL: 90 * 24 * time.Hour, PermittedDNSDomains: []string{"offline.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	validCross, err := crypto.CrossSignHierarchyCA(offlineRoot.CertificateDER, offlineRootKey, target.CertificateDER)
	if err != nil {
		t.Fatal(err)
	}
	previewInput := map[string]any{
		"operation": "import_offline_cross_sign", "authority_id": root.ID,
		"target_certificate_pem": string(target.CertificatePEM), "cross_certificate_pem": string(validCross.CertificatePEM),
		"threshold": 2,
	}
	beforeCrossPreviewEvents := servedEventCount(t, h, "ca.ceremony.started")
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", previewInput)
	if code != http.StatusOK || !bytes.Contains(body, []byte(`"ready":true`)) {
		t.Fatalf("valid offline cross-sign preview = %d body=%s; want ready", code, body)
	}
	previewInput["cross_certificate_pem"] = string(target.CertificatePEM)
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", previewInput)
	if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("not signed by the declared issuer")) {
		t.Fatalf("invalid offline cross-sign preview = %d body=%s; want signature refusal before ceremony", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "offline-cross-invalid-ceremony", previewInput)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid offline cross-sign ceremony = %d body=%s; want refusal before custodian work", code, body)
	}
	if servedEventCount(t, h, "ca.ceremony.started") != beforeCrossPreviewEvents {
		t.Fatal("offline cross-sign preview changed durable ceremony state")
	}
	invalidRekeyInput := map[string]any{
		"operation": "rekey_offline_root", "authority_id": root.ID,
		"certificate_pem": string(target.CertificatePEM), "cross_certificate_pem": string(target.CertificatePEM),
		"reverse_cross_certificate_pem": rootPEM, "reason": "reject self-signed cross-certificates",
		"threshold": 2,
		"spec": map[string]any{
			"common_name": "offline cross-sign preview target", "max_path_len": 0,
			"ttl_seconds":           int64((90 * 24 * time.Hour).Seconds()),
			"permitted_dns_domains": []string{"offline.example.test"}, "signature_algorithm": "ECDSA-P256",
		},
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", invalidRekeyInput)
	if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("new-by-previous cross-certificate")) {
		t.Fatalf("invalid offline root re-key preview = %d body=%s; want cross-signature refusal before ceremony", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "offline-rekey-invalid-ceremony", invalidRekeyInput)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid offline re-key ceremony = %d body=%s; want refusal before custodian work", code, body)
	}
	if servedEventCount(t, h, "ca.ceremony.started") != beforeCrossPreviewEvents {
		t.Fatal("offline re-key preview changed durable ceremony state")
	}

	leafCSRDER := hierarchyLeafCSR(t, "root-hotpath.offline.example.test")
	leafCSRPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: leafCSRDER}))
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", operator, "offline-root-hotpath-issue", map[string]any{
		"csr_pem":     leafCSRPEM,
		"ttl_seconds": int64((24 * time.Hour).Seconds()),
	})
	if code != http.StatusConflict || !strings.Contains(string(body), "offline root") || !strings.Contains(string(body), "intermediate") {
		t.Fatalf("offline root hot-path leaf issue = %d body=%s; want 409 with the signer-held intermediate recovery path", code, body)
	}

	interSpec := map[string]any{
		"common_name":           "offline issuing intermediate",
		"max_path_len":          0,
		"ttl_seconds":           int64((30 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"offline.example.test"},
		"extended_key_usages":   []string{"serverAuth"},
		"signature_algorithm":   "ecdsa-p256",
	}
	for _, attempt := range []struct {
		name string
		body map[string]any
	}{
		{"managed intermediate", map[string]any{
			"operation": "create_intermediate", "parent_id": root.ID,
			"threshold": 2, "spec": interSpec,
		}},
		{"external intermediate CSR", map[string]any{
			"operation": "issue_intermediate_csr", "parent_id": root.ID,
			"threshold": 2, "spec": interSpec, "csr_pem": leafCSRPEM,
		}},
		{"online cross-sign", map[string]any{
			"operation": "cross_sign_ca", "authority_id": root.ID,
			"threshold": 2, "target_certificate_pem": string(target.CertificatePEM),
		}},
	} {
		t.Run(attempt.name+" rejects offline issuer before approval", func(t *testing.T) {
			before := servedEventCount(t, h, "ca.ceremony.started")
			for _, endpoint := range []string{"/api/v1/ca/ceremonies/preview", "/api/v1/ca/ceremonies"} {
				idem := ""
				if endpoint == "/api/v1/ca/ceremonies" {
					idem = "offline-parent-" + strings.ReplaceAll(attempt.name, " ", "-")
				}
				code, body := doBearer(t, h.ts, http.MethodPost, endpoint, operator,
					idem, attempt.body)
				if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("offline")) {
					t.Fatalf("%s %s = %d body=%s; want actionable 422 before approvals", attempt.name, endpoint, code, body)
				}
			}
			if servedEventCount(t, h, "ca.ceremony.started") != before {
				t.Fatal("refused offline issuer operation started a custodian ceremony")
			}
		})
	}
	interCeremony := createCACeremony(t, h, operator, "create_offline_intermediate", root.ID, interSpec, 2, "offline-intermediate-ceremony")
	approveCACeremony(t, h, approverOne, interCeremony.ID, 1, "offline-intermediate-approval-one")
	approveCACeremony(t, h, approverTwo, interCeremony.ID, 2, "offline-intermediate-approval-two")
	csr := createOfflineIntermediateCSR(t, h, operator, root.ID, interCeremony.ID, interSpec, "offline-intermediate-csr")
	if csr.SignerHandle == "" || csr.ParentID != root.ID || csr.CSRPem == "" {
		t.Fatalf("offline intermediate CSR = %+v; want signer handle, parent id, and CSR PEM", csr)
	}
	csrDER := csrDERFromPEMForTest(t, csr.CSRPem)
	csrInfo, err := crypto.InspectCSR(csrDER)
	if err != nil {
		t.Fatalf("inspect offline intermediate CSR: %v", err)
	}
	if csrInfo.CommonName != interSpec["common_name"] {
		t.Fatalf("offline intermediate CSR CN = %q, want %q", csrInfo.CommonName, interSpec["common_name"])
	}
	offlineIntermediate, err := crypto.SignIntermediateHierarchyCAFromCSR(offlineRoot.CertificateDER, offlineRootKey, csrDER, crypto.HierarchyCAProfile{
		CommonName:          "offline issuing intermediate",
		MaxPathLen:          0,
		TTL:                 30 * 24 * time.Hour,
		PermittedDNSDomains: []string{"offline.example.test"},
		EKUs:                []string{"serverAuth"},
	})
	if err != nil {
		t.Fatalf("offline-sign intermediate CSR: %v", err)
	}
	inter := importOfflineIntermediateCA(t, h, operator, root.ID, interCeremony.ID, string(offlineIntermediate.CertificatePEM), interSpec, "offline-intermediate-import")
	if inter.Kind != "intermediate" || inter.ParentID == nil || *inter.ParentID != root.ID || inter.SignerHandle != csr.SignerHandle {
		t.Fatalf("offline intermediate = %+v; want child of offline root bound to CSR signer handle %q", inter, csr.SignerHandle)
	}
	rekeyInput := map[string]any{
		"operation": "rekey_ca", "authority_id": inter.ID, "threshold": 2,
		"spec": interSpec, "reason": "replace offline-root-signed intermediate",
	}
	beforeRekeyCeremonies := servedEventCount(t, h, "ca.ceremony.started")
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", rekeyInput)
	if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("offline parent")) {
		t.Fatalf("offline-parent online re-key preview = %d body=%s; want actionable 422 before approvals", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "offline-parent-rekey-start", rekeyInput)
	if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("offline parent")) {
		t.Fatalf("offline-parent online re-key start = %d body=%s; want actionable 422 before approvals", code, body)
	}
	if servedEventCount(t, h, "ca.ceremony.started") != beforeRekeyCeremonies {
		t.Fatal("refused offline-parent re-key started a custodian ceremony")
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/rekey", operator,
		"offline-parent-rekey-direct", map[string]any{
			"ceremony_id": "00000000-0000-4000-8000-000000000001",
			"ttl_seconds": interSpec["ttl_seconds"],
			"reason":      "replace offline-root-signed intermediate",
		})
	if code != http.StatusUnprocessableEntity || !bytes.Contains(body, []byte("offline parent")) {
		t.Fatalf("offline-parent online re-key activation = %d body=%s; want refusal before signer claim", code, body)
	}

	leafCSRDER = hierarchyLeafCSR(t, "leaf.offline.example.test")
	leafCSRPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: leafCSRDER}))
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/issue", operator, "offline-intermediate-leaf", map[string]any{
		"csr_pem":     leafCSRPEM,
		"ttl_seconds": int64((24 * time.Hour).Seconds()),
	})
	if code != http.StatusCreated {
		t.Fatalf("issue leaf from offline-root intermediate = %d body=%s; want 201", code, body)
	}
	var issued struct {
		CertificatePEM string `json:"certificate_pem"`
		Serial         string `json:"serial"`
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.CertificatePEM == "" || issued.Serial == "" {
		t.Fatalf("decode offline-root leaf: %v body=%s", err, body)
	}
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(issued.CertificatePEM)), caCertDER(t, []byte(inter.CertificatePEM))); err != nil {
		t.Fatalf("offline-root intermediate did not sign served leaf: %v", err)
	}
	if !h.hasEvent(t, "ca.root.created") || !h.hasEvent(t, "ca.intermediate_csr.issued") || !h.hasEvent(t, "ca.intermediate.created") || !h.hasEvent(t, "ca.endentity.issued") {
		t.Fatal("offline-root workflow did not emit the expected CA hierarchy events")
	}
}

func TestServedCAHierarchyImportsExistingSignerBackedChain(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "byo-ca-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverOne := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "byo-ca-custodian-one", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverTwo := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "byo-ca-custodian-two", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})

	externalRootKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(externalRootKey.Destroy)
	rootProfile := crypto.HierarchyCAProfile{
		CommonName:          "customer existing root",
		MaxPathLen:          1,
		TTL:                 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{"imported.example.test"},
		EKUs:                []string{"serverAuth"},
	}
	externalRoot, err := crypto.SelfSignedHierarchyCA(externalRootKey, rootProfile)
	if err != nil {
		t.Fatalf("create external root fixture: %v", err)
	}
	rootSpec := map[string]any{
		"common_name": rootProfile.CommonName, "max_path_len": rootProfile.MaxPathLen,
		"ttl_seconds":           int64(rootProfile.TTL.Seconds()),
		"permitted_dns_domains": rootProfile.PermittedDNSDomains,
		"extended_key_usages":   rootProfile.EKUs,
		"signature_algorithm":   "ecdsa-p256",
	}
	rootCeremony := createCACeremonyWithCertificate(t, h, operator, "import_offline_root",
		string(externalRoot.CertificatePEM), rootSpec, 2, "byo-ca-root-ceremony")
	approveCACeremony(t, h, approverOne, rootCeremony.ID, 1, "byo-ca-root-approval-one")
	approveCACeremony(t, h, approverTwo, rootCeremony.ID, 2, "byo-ca-root-approval-two")
	registeredRoot := importOfflineRootCA(t, h, operator, rootCeremony.ID,
		string(externalRoot.CertificatePEM), rootSpec, "byo-ca-root-import")

	client := h.signer.Client()
	importedHandle := "imported-existing-intermediate"
	importedSigner, err := client.GenerateOwnedDualControlCAKeyHandle(context.Background(), h.tenant, crypto.ECDSAP256, importedHandle, h.authz)
	if err != nil {
		t.Fatalf("pre-provision imported CA signer handle: %v", err)
	}
	wrongHandle := "imported-existing-wrong"
	wrongSigner, err := client.GenerateOwnedDualControlCAKeyHandle(context.Background(), h.tenant, crypto.ECDSAP256, wrongHandle, h.authz)
	if err != nil || wrongSigner == nil {
		t.Fatalf("pre-provision wrong signer handle: %v", err)
	}
	interProfile := crypto.HierarchyCAProfile{
		CommonName:          "customer existing issuing ca",
		MaxPathLen:          0,
		TTL:                 30 * 24 * time.Hour,
		PermittedDNSDomains: []string{"imported.example.test"},
		EKUs:                []string{"serverAuth"},
	}
	existingIntermediate, err := crypto.SignIntermediateHierarchyCA(externalRoot.CertificateDER, externalRootKey, importedSigner.Public(), interProfile)
	if err != nil {
		t.Fatalf("create externally signed intermediate fixture: %v", err)
	}
	chainPEM := string(existingIntermediate.CertificatePEM) + string(externalRoot.CertificatePEM)
	interSpec := map[string]any{
		"common_name":           interProfile.CommonName,
		"max_path_len":          interProfile.MaxPathLen,
		"ttl_seconds":           int64(interProfile.TTL.Seconds()),
		"permitted_dns_domains": interProfile.PermittedDNSDomains,
		"extended_key_usages":   interProfile.EKUs,
		"signature_algorithm":   "ecdsa-p256",
	}

	wrongCeremony := createImportExistingCACeremony(t, h, operator, chainPEM, wrongHandle, interSpec, 1, "byo-ca-wrong-ceremony")
	approveCACeremony(t, h, approverOne, wrongCeremony.ID, 1, "byo-ca-wrong-approval")
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/imported", operator, "byo-ca-wrong-import", map[string]any{
		"ceremony_id":     wrongCeremony.ID,
		"certificate_pem": chainPEM,
		"signer_handle":   wrongHandle,
		"spec":            interSpec,
	})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "public key") {
		t.Fatalf("import existing CA with wrong signer = %d body=%s; want 422 public-key mismatch", code, body)
	}

	ceremony := createImportExistingCACeremony(t, h, operator, chainPEM, importedHandle, interSpec, 2, "byo-ca-ceremony", registeredRoot.ID)
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/imported", operator, "byo-ca-before-quorum", map[string]any{
		"ceremony_id":     ceremony.ID,
		"certificate_pem": chainPEM,
		"signer_handle":   importedHandle,
		"parent_id":       registeredRoot.ID,
		"spec":            interSpec,
	})
	if code != http.StatusConflict || !strings.Contains(string(body), "quorum") {
		t.Fatalf("import existing CA before quorum = %d body=%s; want 409 quorum problem", code, body)
	}
	approveCACeremony(t, h, approverOne, ceremony.ID, 1, "byo-ca-approval-one")
	approveCACeremony(t, h, approverTwo, ceremony.ID, 2, "byo-ca-approval-two")
	imported := importExistingCA(t, h, operator, ceremony.ID, chainPEM, importedHandle, interSpec, "byo-ca-import", registeredRoot.ID)
	if imported.Kind != "intermediate" || imported.SignerHandle != importedHandle || imported.CommonName != interProfile.CommonName {
		t.Fatalf("imported CA = %+v; want signer-backed existing intermediate", imported)
	}
	if imported.ParentID == nil || *imported.ParentID != registeredRoot.ID {
		t.Fatalf("imported CA parent = %+v, want exact registered root %s", imported.ParentID, registeredRoot.ID)
	}
	const neighborTenant = "22222222-2222-4222-8222-222222222222"
	registerServedTenantID(t, h, neighborTenant, "existing-CA neighbor")
	neighborOperator := seedServedAPIToken(t, context.Background(), h.store, neighborTenant, "neighbor-ca-operator", []string{"issuers:write", "issuers:read"})
	neighborCustodianOne := seedServedAPIToken(t, context.Background(), h.store, neighborTenant, "neighbor-ca-custodian-one", []string{"issuers:write", "issuers:read"})
	neighborCustodianTwo := seedServedAPIToken(t, context.Background(), h.store, neighborTenant, "neighbor-ca-custodian-two", []string{"issuers:write", "issuers:read"})
	neighborCeremony := createImportExistingCACeremony(t, h, neighborOperator, chainPEM, importedHandle, interSpec, 2, "byo-ca-neighbor-ceremony")
	approveCACeremony(t, h, neighborCustodianOne, neighborCeremony.ID, 1, "byo-ca-neighbor-approval-one")
	approveCACeremony(t, h, neighborCustodianTwo, neighborCeremony.ID, 2, "byo-ca-neighbor-approval-two")
	beforeNeighborImport := servedEventCount(t, h, projections.EventCAAuthorityImported)
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/imported", neighborOperator, "byo-ca-neighbor-import", map[string]any{
		"ceremony_id": neighborCeremony.ID, "certificate_pem": chainPEM,
		"signer_handle": importedHandle, "spec": interSpec,
	})
	if code != http.StatusConflict {
		t.Fatalf("neighbor tenant imported another tenant's signer handle = %d body=%s; want 409", code, body)
	}
	if got := servedEventCount(t, h, projections.EventCAAuthorityImported); got != beforeNeighborImport {
		t.Fatalf("neighbor import appended %d authority events after pre-append refusal; want %d", got, beforeNeighborImport)
	}
	if strings.Contains(imported.CertificatePEM, "PRIVATE KEY") || strings.Count(imported.CertificatePEM, "BEGIN CERTIFICATE") != 2 {
		t.Fatalf("imported CA certificate response leaked key material or lost chain: %q", imported.CertificatePEM)
	}

	leafCSRDER := hierarchyLeafCSR(t, "leaf.imported.example.test")
	leafCSRPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: leafCSRDER}))
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+imported.ID+"/issue", operator, "byo-ca-leaf", map[string]any{
		"csr_pem":     leafCSRPEM,
		"ttl_seconds": int64((24 * time.Hour).Seconds()),
	})
	if code != http.StatusCreated {
		t.Fatalf("issue leaf from imported existing CA = %d body=%s; want 201", code, body)
	}
	var issued struct {
		CertificatePEM string `json:"certificate_pem"`
		Serial         string `json:"serial"`
	}
	if err := json.Unmarshal(body, &issued); err != nil || issued.CertificatePEM == "" || issued.Serial == "" {
		t.Fatalf("decode imported-CA leaf: %v body=%s", err, body)
	}
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(issued.CertificatePEM)), caCertDER(t, []byte(imported.CertificatePEM))); err != nil {
		t.Fatalf("imported existing CA did not sign served leaf: %v", err)
	}
	if !h.hasEvent(t, "ca.authority.imported") || !h.hasEvent(t, "ca.endentity.issued") {
		t.Fatal("imported existing CA workflow did not emit the expected events")
	}
}

func TestServedCAExistingImportPreparesDurableCSR(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "existing-prep-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	approverOne := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "existing-prep-custodian-one", []string{"issuers:write", "issuers:read"})
	approverTwo := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "existing-prep-custodian-two", []string{"issuers:write", "issuers:read"})
	rootKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rootKey.Destroy)
	root, err := crypto.SelfSignedHierarchyCA(rootKey, crypto.HierarchyCAProfile{
		CommonName: "existing prep issuer", MaxPathLen: 1, TTL: 365 * 24 * time.Hour,
		PermittedDNSDomains: []string{"prepared.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string]any{
		"common_name": "prepared importing CA", "max_path_len": 0,
		"ttl_seconds":           int64((30 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"prepared.example.test"},
		"signature_algorithm":   "ecdsa-p256",
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", map[string]any{
		"operation": "prepare_existing_ca", "threshold": 2,
		"certificate_pem": string(root.CertificatePEM), "spec": spec,
	})
	if code != http.StatusOK || !bytes.Contains(body, []byte(`"ready":true`)) {
		t.Fatalf("prepare existing CA preview = %d body=%s; want reviewed ready plan", code, body)
	}
	ceremony := createCACeremonyWithCertificate(t, h, operator, "prepare_existing_ca", string(root.CertificatePEM), spec, 2, "existing-prep-ceremony")
	preparationBody := map[string]any{"ceremony_id": ceremony.ID, "certificate_pem": string(root.CertificatePEM), "spec": spec}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/imported/csr", operator, "existing-prep-before-quorum", preparationBody)
	if code != http.StatusConflict {
		t.Fatalf("prepare before quorum = %d body=%s; want 409", code, body)
	}
	approveCACeremony(t, h, approverOne, ceremony.ID, 1, "existing-prep-approval-one")
	approveCACeremony(t, h, approverTwo, ceremony.ID, 2, "existing-prep-approval-two")
	beforePreparation := servedEventCount(t, h, projections.EventCAIntermediateCSRIssued)
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/authorities/imported/csr/"+ceremony.ID, operator, "", nil)
	if code != http.StatusNotFound || servedEventCount(t, h, projections.EventCAIntermediateCSRIssued) != beforePreparation {
		t.Fatalf("read before preparation = %d body=%s; want 404 with no event append", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/imported/csr", operator, "existing-prep-csr-first", preparationBody)
	if code != http.StatusCreated {
		t.Fatalf("prepare approved CA CSR = %d body=%s; want 201", code, body)
	}
	var prepared api.CAExistingImportCSR
	if err := json.Unmarshal(body, &prepared); err != nil || prepared.CSRPem == "" || prepared.SignerHandle == "" || prepared.IssuerSHA256 == "" {
		t.Fatalf("decode prepared CA CSR: %v %+v", err, prepared)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/authorities/imported/csr/"+ceremony.ID, operator, "", nil)
	if code != http.StatusOK {
		t.Fatalf("read prepared CA CSR = %d body=%s; want 200", code, body)
	}
	var readback api.CAExistingImportCSR
	if err := json.Unmarshal(body, &readback); err != nil || readback != prepared {
		t.Fatalf("CSR readback differs: %v got=%+v want=%+v", err, readback, prepared)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/imported/csr", operator, "existing-prep-csr-retry", preparationBody)
	if code != http.StatusCreated {
		t.Fatalf("prepare retry = %d body=%s; want 201", code, body)
	}
	var retried api.CAExistingImportCSR
	if err := json.Unmarshal(body, &retried); err != nil || retried != prepared {
		t.Fatalf("CSR retry differs: %v got=%+v want=%+v", err, retried, prepared)
	}
	if got := servedEventCount(t, h, projections.EventCAIntermediateCSRIssued); got != beforePreparation+1 {
		t.Fatalf("CSR retry appended %d preparation events; want one after %d", got, beforePreparation)
	}
	csrBlock, _ := pem.Decode([]byte(prepared.CSRPem))
	if csrBlock == nil {
		t.Fatal("prepared CSR is not PEM")
	}
	signed, err := crypto.SignIntermediateHierarchyCAFromCSR(root.CertificateDER, rootKey, csrBlock.Bytes, crypto.HierarchyCAProfile{
		CommonName: "prepared importing CA", MaxPathLen: 0, TTL: 30 * 24 * time.Hour,
		PermittedDNSDomains: []string{"prepared.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	chain := string(signed.CertificatePEM) + string(root.CertificatePEM)
	imported := importExistingCA(t, h, operator, ceremony.ID, chain, prepared.SignerHandle, spec, "existing-prep-import")
	if imported.Kind != "intermediate" || imported.ParentID != nil || imported.SignerHandle != prepared.SignerHandle {
		t.Fatalf("prepared authority = %+v", imported)
	}
	issued := issueHierarchyLeaf(t, h, operator, imported.ID, "leaf.prepared.example.test", "existing-prep-leaf")
	if err := crypto.VerifyLeafSignedByCA(caCertDER(t, []byte(issued.CertificatePEM)), caCertDER(t, []byte(imported.CertificatePEM))); err != nil {
		t.Fatalf("prepared imported CA did not serve leaf: %v", err)
	}
}

func TestServedCAExistingImportPendingCSRReadDoesNotPublish(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "pending-csr-reader", []string{"issuers:read"})
	const ceremonyID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	handle := hierarchySignerHandle(ceremonyID)
	if err := h.store.ClaimCASignerHandle(t.Context(), h.tenant, ceremonyID, handle); err != nil {
		t.Fatal(err)
	}
	receipt := store.CASignerPreparation{
		TenantID: h.tenant, CeremonyID: ceremonyID, Handle: handle,
		IssuerSHA256: strings.Repeat("a", 64), Purpose: "prepare-existing-ca:pending",
		CSRPEM: "public CSR", EventID: "ca-existing-import-csr-" + ceremonyID,
		EventTime: time.Now().UTC().Truncate(time.Microsecond), EventActor: []byte(`null`),
		EventPayload: []byte(`{"ca_id":"pending"}`),
	}
	prepared, err := h.store.ReserveCASignerPreparation(t.Context(), receipt)
	if err != nil {
		t.Fatal(err)
	}
	before := servedEventCount(t, h, projections.EventCAIntermediateCSRIssued)
	code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/authorities/imported/csr/"+ceremonyID, operator, "", nil)
	if code != http.StatusConflict || !bytes.Contains(body, []byte("pending")) {
		t.Fatalf("pending CSR read = %d body=%s; want 409 pending", code, body)
	}
	if got := servedEventCount(t, h, projections.EventCAIntermediateCSRIssued); got != before {
		t.Fatalf("GET appended %d CSR events; want %d", got, before)
	}
	var artifact bytes.Buffer
	if _, err := backup.WritePostgresStateAtCut(t.Context(), h.store, &artifact, 0); err != nil {
		t.Fatalf("back up pending CA signer preparation: %v", err)
	}
	restored := newServerTestStore(t)
	if _, err := backup.RestorePostgresState(t.Context(), restored, bytes.NewReader(artifact.Bytes())); err != nil {
		t.Fatalf("restore pending CA signer preparation: %v", err)
	}
	got, err := restored.GetCASignerPreparation(t.Context(), h.tenant, ceremonyID, handle)
	if err != nil || got.Status != "pending" || got.EventID != prepared.EventID ||
		!bytes.Equal(got.EventActor, prepared.EventActor) ||
		!bytes.Equal(got.EventPayload, prepared.EventPayload) {
		t.Fatalf("pending CA signer preparation changed across backup and restore: status=%q event_id=%q actor_equal=%t payload_equal=%t err=%v",
			got.Status, got.EventID, bytes.Equal(got.EventActor, prepared.EventActor),
			bytes.Equal(got.EventPayload, prepared.EventPayload), err)
	}
}

type servedCACeremony struct {
	RecordedApprovals *int                  `json:"recorded_approvals"`
	SoleOperator      bool                  `json:"sole_operator"`
	Review            *api.CACeremonyReview `json:"review"`
	ID                string                `json:"id"`
	Purpose           string                `json:"purpose"`
	Threshold         int                   `json:"threshold"`
	Status            string                `json:"status"`
	Approvals         int                   `json:"approvals"`
	QuorumMet         bool                  `json:"quorum_met"`
}

type servedCAAuthority struct {
	ID             string  `json:"id"`
	ParentID       *string `json:"parent_id"`
	CommonName     string  `json:"common_name"`
	Kind           string  `json:"kind"`
	Status         string  `json:"status"`
	CertificatePEM string  `json:"certificate_pem"`
	SignerHandle   string  `json:"signer_handle"`
	ReplacesID     *string `json:"replaces_id"`
	// PossessionProof is how the creating call established possession of
	// the key (eMudhra, Part 4).
	PossessionProof string `json:"possession_proof"`
}

type servedCAIssuedLeaf struct {
	CertificatePEM string `json:"certificate_pem"`
	Serial         string `json:"serial"`
}

type servedCAIntermediateCSR struct {
	CeremonyID   string `json:"ceremony_id"`
	ParentID     string `json:"parent_id"`
	CSRPem       string `json:"csr_pem"`
	SignerHandle string `json:"signer_handle"`
}

func createCACeremony(t *testing.T, h *servedHarness, token, operation, parentID string, spec map[string]any, threshold int, idem string) servedCACeremony {
	t.Helper()
	body := map[string]any{"operation": operation, "threshold": threshold, "spec": spec}
	if parentID != "" {
		body["parent_id"] = parentID
	}
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", token, idem, body)
	if code != http.StatusCreated {
		t.Fatalf("create %s ceremony = %d body=%s; want 201", operation, code, raw)
	}
	var got servedCACeremony
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" || got.Threshold != threshold || got.Status != "pending" {
		t.Fatalf("decode %s ceremony: %v got=%+v body=%s", operation, err, got, raw)
	}
	return got
}

func createCACeremonyWithCertificate(t *testing.T, h *servedHarness, token, operation, certificatePEM string, spec map[string]any, threshold int, idem string) servedCACeremony {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", token, idem, map[string]any{
		"operation":       operation,
		"certificate_pem": certificatePEM,
		"threshold":       threshold,
		"spec":            spec,
	})
	if code != http.StatusCreated {
		t.Fatalf("create %s ceremony = %d body=%s; want 201", operation, code, raw)
	}
	var got servedCACeremony
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" || got.Threshold != threshold || got.Status != "pending" {
		t.Fatalf("decode %s ceremony: %v got=%+v body=%s", operation, err, got, raw)
	}
	return got
}

func createImportExistingCACeremony(t *testing.T, h *servedHarness, token, certificatePEM, signerHandle string, spec map[string]any, threshold int, idem string, parentID ...string) servedCACeremony {
	t.Helper()
	body := map[string]any{
		"operation":       "import_existing_ca",
		"certificate_pem": certificatePEM,
		"signer_handle":   signerHandle,
		"threshold":       threshold,
		"spec":            spec,
	}
	if len(parentID) != 0 {
		body["parent_id"] = parentID[0]
	}
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", token, idem, body)
	if code != http.StatusCreated {
		t.Fatalf("create import_existing_ca ceremony = %d body=%s; want 201", code, raw)
	}
	var got servedCACeremony
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" || got.Threshold != threshold || got.Status != "pending" {
		t.Fatalf("decode import_existing_ca ceremony: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func createCACeremonyWithCSR(t *testing.T, h *servedHarness, token, parentID, csrPEM string, spec map[string]any, threshold int, idem string) servedCACeremony {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", token, idem, map[string]any{
		"operation": "issue_intermediate_csr",
		"parent_id": parentID,
		"csr_pem":   csrPEM,
		"threshold": threshold,
		"spec":      spec,
	})
	if code != http.StatusCreated {
		t.Fatalf("create issue_intermediate_csr ceremony = %d body=%s; want 201", code, raw)
	}
	var got servedCACeremony
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" || got.Threshold != threshold || got.Status != "pending" {
		t.Fatalf("decode issue_intermediate_csr ceremony: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func createCARekeyCeremony(t *testing.T, h *servedHarness, token, authorityID string, spec map[string]any, reason string, threshold int, idem string) servedCACeremony {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", token, idem, map[string]any{
		"operation":    "rekey_ca",
		"authority_id": authorityID,
		"threshold":    threshold,
		"spec":         spec,
		"reason":       reason,
	})
	if code != http.StatusCreated {
		t.Fatalf("create rekey_ca ceremony = %d body=%s; want 201", code, raw)
	}
	var got servedCACeremony
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" || got.Threshold != threshold || got.Status != "pending" {
		t.Fatalf("decode rekey_ca ceremony: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func importExistingCA(t *testing.T, h *servedHarness, token, ceremonyID, certificatePEM, signerHandle string, spec map[string]any, idem string, parentID ...string) servedCAAuthority {
	t.Helper()
	body := map[string]any{
		"ceremony_id":     ceremonyID,
		"certificate_pem": certificatePEM,
		"signer_handle":   signerHandle,
		"spec":            spec,
	}
	if len(parentID) != 0 {
		body["parent_id"] = parentID[0]
	}
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/imported", token, idem, body)
	if code != http.StatusCreated {
		t.Fatalf("import existing CA = %d body=%s; want 201", code, raw)
	}
	var got servedCAAuthority
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" {
		t.Fatalf("decode imported existing CA: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func issueHierarchyLeaf(t *testing.T, h *servedHarness, token, authorityID, dnsName, idem string) servedCAIssuedLeaf {
	t.Helper()
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, dnsName)}))
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+authorityID+"/issue", token, idem, map[string]any{
		"csr_pem":     csrPEM,
		"ttl_seconds": int64((24 * time.Hour).Seconds()),
	})
	if code != http.StatusCreated {
		t.Fatalf("issue hierarchy leaf from %s = %d body=%s; want 201", authorityID, code, raw)
	}
	var got servedCAIssuedLeaf
	if err := json.Unmarshal(raw, &got); err != nil || got.CertificatePEM == "" || got.Serial == "" {
		t.Fatalf("decode issued hierarchy leaf: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func importOfflineRootCA(t *testing.T, h *servedHarness, token, ceremonyID, certificatePEM string, spec map[string]any, idem string) servedCAAuthority {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/offline-roots", token, idem, map[string]any{
		"ceremony_id":     ceremonyID,
		"certificate_pem": certificatePEM,
		"spec":            spec,
	})
	if code != http.StatusCreated {
		t.Fatalf("import offline root CA = %d body=%s; want 201", code, raw)
	}
	var got servedCAAuthority
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" {
		t.Fatalf("decode offline root CA: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func createOfflineIntermediateCSR(t *testing.T, h *servedHarness, token, parentID, ceremonyID string, spec map[string]any, idem string) servedCAIntermediateCSR {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+parentID+"/offline-intermediates/csr", token, idem, map[string]any{
		"ceremony_id": ceremonyID,
		"spec":        spec,
	})
	if code != http.StatusCreated {
		t.Fatalf("create offline intermediate CSR = %d body=%s; want 201", code, raw)
	}
	var got servedCAIntermediateCSR
	if err := json.Unmarshal(raw, &got); err != nil || got.CSRPem == "" || got.SignerHandle == "" {
		t.Fatalf("decode offline intermediate CSR: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func importOfflineIntermediateCA(t *testing.T, h *servedHarness, token, parentID, ceremonyID, certificatePEM string, spec map[string]any, idem string) servedCAAuthority {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+parentID+"/offline-intermediates", token, idem, map[string]any{
		"ceremony_id":     ceremonyID,
		"certificate_pem": certificatePEM,
		"spec":            spec,
	})
	if code != http.StatusCreated {
		t.Fatalf("import offline intermediate CA = %d body=%s; want 201", code, raw)
	}
	var got servedCAAuthority
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" {
		t.Fatalf("decode offline intermediate CA: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func approveCACeremony(t *testing.T, h *servedHarness, token, ceremonyID string, wantApprovals int, idem string) {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/"+ceremonyID+"/approvals", token, idem, nil)
	if code != http.StatusOK {
		t.Fatalf("approve ceremony %s = %d body=%s; want 200", ceremonyID, code, raw)
	}
	var got servedCACeremony
	if err := json.Unmarshal(raw, &got); err != nil || got.Approvals != wantApprovals {
		t.Fatalf("decode approval count: %v got=%+v body=%s", err, got, raw)
	}
	if got.RecordedApprovals == nil || *got.RecordedApprovals != wantApprovals || got.SoleOperator {
		t.Fatalf("independent approval record disagrees with %d approvals: %s", wantApprovals, raw)
	}
	// A ceremony stays pending until its operation runs, so the answer has to
	// say when no further approval is needed.
	if want := got.Status == "pending" && got.Approvals >= got.Threshold; got.QuorumMet != want {
		t.Fatalf("approval %d of %d reads quorum_met=%t; want %t", got.Approvals, got.Threshold, got.QuorumMet, want)
	}
}

func hierarchyLeafCSR(t *testing.T, dnsName string) []byte {
	t.Helper()
	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(leafKey.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: dnsName,
		DNSNames:   []string{dnsName},
	}, leafKey)
	if err != nil {
		t.Fatalf("create hierarchy leaf CSR: %v", err)
	}
	return csrDER
}

func csrDERFromPEMForTest(t *testing.T, csrPEM string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("CSR PEM = %q, want CERTIFICATE REQUEST block", csrPEM)
	}
	return block.Bytes
}

func createRootCA(t *testing.T, h *servedHarness, token, ceremonyID string, spec map[string]any, idem string) servedCAAuthority {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/roots", token, idem, map[string]any{
		"ceremony_id": ceremonyID,
		"spec":        spec,
	})
	if code != http.StatusCreated {
		t.Fatalf("create root CA = %d body=%s; want 201", code, raw)
	}
	var got servedCAAuthority
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" {
		t.Fatalf("decode root CA: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

func createIntermediateCA(t *testing.T, h *servedHarness, token, ceremonyID, parentID string, spec map[string]any, idem string) servedCAAuthority {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/intermediates", token, idem, map[string]any{
		"ceremony_id": ceremonyID,
		"parent_id":   parentID,
		"spec":        spec,
	})
	if code != http.StatusCreated {
		t.Fatalf("create intermediate CA = %d body=%s; want 201", code, raw)
	}
	var got servedCAAuthority
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" {
		t.Fatalf("decode intermediate CA: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

// A25: an offline root may carry any key algorithm the import path can verify,
// the reviewed label must name the key the certificate actually carries, and a
// CA the served signer would mint stays bound to ECDSA-P256.
func TestServedOfflineRootImportReviewsAnyVerifiableKeyAlgorithm(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "offline-root-p384-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	p384, err := crypto.GenerateLockedKey(crypto.ECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p384.Destroy)
	rootProfile := crypto.HierarchyCAProfile{CommonName: "offline p384 root", MaxPathLen: 1, TTL: 365 * 24 * time.Hour, SignatureAlgorithm: "ecdsa-p384"}
	root, err := crypto.SelfSignedHierarchyCA(p384, rootProfile)
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string]any{
		"common_name": rootProfile.CommonName, "max_path_len": rootProfile.MaxPathLen,
		"ttl_seconds": int64(rootProfile.TTL.Seconds()), "signature_algorithm": "ECDSA-P384",
	}
	ceremony := createCACeremonyWithCertificate(t, h, operator, "import_offline_root", string(root.CertificatePEM), spec, 2, "offline-root-p384-ceremony")
	if ceremony.ID == "" {
		t.Fatal("a P-384 offline root must start its import ceremony")
	}

	mismatch := map[string]any{}
	for k, v := range spec {
		mismatch[k] = v
	}
	mismatch["signature_algorithm"] = "ecdsa-p256"
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "offline-root-p384-mismatch", map[string]any{
		"operation": "import_offline_root", "threshold": 2, "certificate_pem": string(root.CertificatePEM), "spec": mismatch,
	})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "does not match") {
		t.Fatalf("P-384 root reviewed as P-256 = %d %s; want 422 naming the mismatch", code, body)
	}

	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "signer-root-p384", map[string]any{
		"operation": "create_root", "threshold": 2, "spec": map[string]any{
			"common_name": "signer p384 root", "max_path_len": 1, "ttl_seconds": 86400 * 365, "signature_algorithm": "ecdsa-p384",
		},
	})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "cannot be created here") ||
		!strings.Contains(string(body), "ecdsa-p256 (the default) or ML-DSA") {
		t.Fatalf("signer-backed root with P-384 = %d %s; want 422 naming what a created CA may use", code, body)
	}
}

// A ceremony that needs more people than can approve now is refused, and its review says why.
// With the second person there, it opens.
func TestServedCACeremonySaysWhenItNeedsMorePeopleThanAreKnown(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	operatorToken := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "ca-custodian-operator", []string{
		"issuers:write", "issuers:read", "certs:issue",
	})
	member := func(n int) {
		t.Helper()
		if err := h.store.WithTenant(context.Background(), h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(context.Background(),
				`INSERT INTO tenant_members (tenant_id, subject, display_name, roles, source, status, created_at, updated_at)
				 VALUES ($1, 'person-' || $2::int, 'Person ' || $2::int, ARRAY['admin'], 'test', 'active', now(), now())`, h.tenant, n)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	member(1)
	spec := map[string]any{
		"common_name": "two people root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"people.example.test"}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	const want = "1 can approve this now (person-1)"
	command := map[string]any{"operation": "create_root", "threshold": 2, "spec": spec}
	var preview struct {
		Ready bool     `json:"ready"`
		Risks []string `json:"risks"`
	}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operatorToken, "", command)
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.Ready || len(preview.Risks) == 0 || !strings.Contains(preview.Risks[0], want) {
		t.Fatalf("preview = %d %s; want not ready, with who can approve first", code, body)
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operatorToken, "custodians-three", command)
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), want) {
		t.Fatalf("ceremony = %d %s; want it refused with who can approve", code, body)
	}
	member(2)
	var ceremony struct {
		Status string `json:"status"`
		Notice string `json:"notice"`
	}
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operatorToken, "custodians-four", command)
	if code != http.StatusCreated || json.Unmarshal(body, &ceremony) != nil || ceremony.Status != "pending" || ceremony.Notice != "" {
		t.Fatalf("ceremony with enough people = %d %s; want it open without a notice", code, body)
	}
}
