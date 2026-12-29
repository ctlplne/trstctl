// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	gouuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

// The crypto inventory as a CycloneDX 1.6 CBOM (Q3): one signed document
// scanners and agencies can ingest, mapped from the same inventory
// GET /api/v1/cbom/assets serves, with the certificates, host keys, crypto
// libraries and observed handshakes beside it (Q3-L2). The BOM carries its own
// enveloped JSF signature (Q3-L1), which the isolated signer makes over the
// BOM's RFC 8785 form, so the BOM alone verifies after any reformatting; the
// audit evidence key also signs the exact document bytes as a JWS beside it,
// so the export verifies offline with the published keys.

type cbomCycloneDXExportResponse struct {
	SpecVersion string          `json:"spec_version"`
	Components  int             `json:"components"`
	BOM         json.RawMessage `json:"bom"`
	BOMSHA256   string          `json:"bom_sha256"`
	SignedBOM   string          `json:"signed_bom"`
	PublicJWKS  json.RawMessage `json:"public_jwks"`
}

// CBOMExportSupplementer adds to the CycloneDX export what the CBOM
// inventory does not hold (Q3-L2): the certificates the certificate
// inventory holds for its certificate keys, and the host keys, crypto
// libraries and observed handshakes agents reported.
type CBOMExportSupplementer interface {
	CycloneDXSupplement(ctx context.Context, tenantID string, assets []cbom.CycloneDXAsset) (cbom.CycloneDXSupplement, error)
}

func (a *API) cbomCycloneDXRoutes() []route {
	version := param{name: "spec_version", typ: "string", desc: "CycloneDX JSON version, 1.6 (default) or 1.7"}
	return []route{
		{method: "GET", path: "/api/v1/cbom/application/export", opID: "exportApplicationCoverage",
			summary: "Export a signed CycloneDX application snapshot with the selected review, membership changes, gaps and latest stored readings",
			handler: a.exportApplicationCoverage, query: []param{{name: "application_id", typ: "string", required: true, desc: "Application named by the reviewed service list"}, {name: "review_id", typ: "string", required: true, desc: "Exact saved review to compare against the latest readings"}, version},
			resSchema: "CBOMCycloneDXExport", successCode: "200", perm: authz.RiskRead, alsoRequires: additionalTenantPermissions(authz.RiskRead, applicationCatalogPermissions(false))},
		{method: "GET", path: "/api/v1/cbom/application", opID: "getApplicationEstate",
			summary: "Read the certificate identities and listener evidence assigned to one application by its owners",
			handler: a.readApplicationEstate, query: []param{{name: "application_id", typ: "string", required: true, desc: "Exact application ID recorded on the owner"}, {name: "review_id", typ: "string", desc: "Compare current evidence to this earlier inventory instead of the active one"}},
			resSchema: "ApplicationEstate", successCode: "200", perm: authz.RiskRead, alsoRequires: additionalTenantPermissions(authz.RiskRead, applicationCatalogPermissions(false))},
		{method: "POST", path: "/api/v1/cbom/application/tickets", opID: "syncApplicationTicket", summary: "Synchronize one reviewed application ticket through an operator-approved binding", handler: a.syncApplicationTicket, reqSchema: "ApplicationTicketSelection", resSchema: "ApplicationTicketStatus", successCode: "202", mutation: true, perm: authz.IncidentsWrite, alsoRequires: additionalTenantPermissions(authz.IncidentsWrite, applicationCatalogPermissions(true))},
		{method: "GET", path: "/api/v1/cbom/application/tickets", opID: "getApplicationTicketSync", summary: "Inspect the ticket delivery and download the exact inventory revision generated from readback", handler: a.readApplicationTicket, query: []param{{name: "request_id", typ: "string", required: true, desc: "Ticket synchronization request ID"}}, resSchema: "ApplicationTicketStatus", successCode: "200", perm: authz.RiskRead, alsoRequires: additionalTenantPermissions(authz.RiskRead, applicationCatalogPermissions(false))},
		{method: "POST", path: "/api/v1/cbom/application/reviews", opID: "reviewApplicationCatalog",
			summary: "Keep a reviewed service list as the expected inventory for an application",
			handler: a.reviewApplicationCatalog, query: []param{{name: "catalog_sha256", typ: "string", required: true, desc: "Original file digest returned by the comparison"}, {name: "previous_review_id", typ: "string", desc: "Current review ID, required when replacing a saved inventory"}},
			reqSchema: "ApplicationCatalog", resSchema: "ApplicationCatalogReview", successCode: "200", mutation: true, perm: authz.OwnersWrite, alsoRequires: additionalTenantPermissions(authz.OwnersWrite, applicationCatalogPermissions(true))},
		{method: "POST", path: "/api/v1/cbom/application/compare", opID: "compareApplicationEstate",
			summary: "Compare an independent application catalog with a current inventory snapshot without changing membership",
			handler: a.readApplicationEstate, readOnly: true, reqSchema: "ApplicationCatalog", resSchema: "ApplicationEstate", successCode: "200", perm: authz.RiskRead, alsoRequires: additionalTenantPermissions(authz.RiskRead, applicationCatalogPermissions(false))},
		{method: "GET", path: "/api/v1/identities/{id}/application/cbom", opID: "exportApplicationCBOM",
			summary: "Export one identity's current and previous certificate evidence and reviewed listener readings as a signed CycloneDX 1.6 or 1.7 CBOM",
			handler: a.exportApplicationCBOM, query: []param{version}, pathParams: []param{pathString("id", "identity ID")}, resSchema: "CBOMCycloneDXExport", successCode: "200", perm: authz.RiskRead,
			alsoRequires: requiredTenantPermissions(authz.IdentitiesRead, authz.CertsRead, authz.ConnectorsRead)},
		{method: "GET", path: "/api/v1/cbom/export/cyclonedx", opID: "exportCBOMCycloneDX",
			summary: "Export the crypto inventory as a signed CycloneDX 1.6 or 1.7 CBOM",
			handler: a.exportCBOMCycloneDX, query: []param{version}, resSchema: "CBOMCycloneDXExport", successCode: "200", perm: authz.RiskRead},
	}
}

func (a *API) exportSpec(w http.ResponseWriter, r *http.Request) (string, bool) {
	values, has := r.URL.Query()["spec_version"]
	if !has {
		return cbom.CycloneDXSpecVersion, true
	}
	if len(values) != 1 || !cbom.SupportedExportVersion(values[0]) {
		a.writeError(w, errStatus(http.StatusBadRequest, "Choose one CycloneDX spec_version, 1.6 or 1.7."))
		return "", false
	}
	return values[0], true
}

func (a *API) exportCBOMCycloneDX(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	version, ok := a.exportSpec(w, r)
	if !ok {
		return
	}
	if a.cbom == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "CBOM inventory is not configured"))
		return
	}
	if a.pqcCampaignSigner == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "CBOM export signing is not configured"))
		return
	}
	inventory, err := a.cbom.Inventory(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.cbomCoverageForReader(r, tenantID, &inventory); err != nil {
		a.writeError(w, err)
		return
	}
	principal, err := a.principal(r)
	scope := authz.Scope{TenantID: tenantID}
	content := CBOMContent{Certificates: a.canReadCBOMCertificates(r, tenantID),
		Owners: err == nil && principal.Can(authz.OwnersRead, scope) && a.checkABAC(r.Context(), r, principal, authz.OwnersRead, scope) == nil}
	document, err := a.cbomDocument(r.Context(), tenantID, inventory, content, version)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeSignedCBOM(w, document)
}

// CBOMContent says which parts of the inventory a CycloneDX document may carry:
// the certificate inventory's keys, and who owns a certificate.
type CBOMContent struct {
	Certificates bool
	Owners       bool
}

// CBOMExportPager reads what CBOMExportSupplementer reads, a page at a time and
// without its bounds.
type CBOMExportPager interface {
	ExportCertificates(ctx context.Context, tenantID string, assets []cbom.CycloneDXAsset) ([]cbom.CycloneDXCertificate, error)
	ExportFindingPages(ctx context.Context, tenantID string, size int, emit func(cbom.CycloneDXSupplement) error) error
}

const cbomExportPage = 2000

// CBOMPages passes the components of the whole inventory to emit, a page at a
// time, for a licensed route that sends it on. The free export stops at its
// bounds; this one reads everything. The caller has decided what it may carry.
func (a *API) CBOMPages(ctx context.Context, tenantID string, content CBOMContent, emit func([]cbom.CycloneDXAssetJS) error) error {
	pager, ok := a.cbom.(CBOMExportPager)
	if !ok || a.store == nil {
		return errStatus(http.StatusServiceUnavailable, "CBOM inventory is not configured")
	}
	send := func(assets []cbom.CycloneDXAsset, extra cbom.CycloneDXSupplement) error {
		if !content.Owners {
			withoutOwners(extra.Certificates)
		}
		return emit(cbom.CycloneDXWith(assets, extra, cbom.CycloneDXMeta{SpecVersion: cbom.CycloneDXSpecVersion}).Components)
	}
	certificatePage := func(assets []cbom.CycloneDXAsset) error {
		certificates, err := pager.ExportCertificates(ctx, tenantID, assets)
		if err != nil {
			return err
		}
		return send(assets, cbom.CycloneDXSupplement{Certificates: certificates})
	}
	for after := ""; ; {
		page, err := a.store.CryptoAssetsPage(ctx, tenantID, after, cbomExportPage)
		if err != nil {
			return err
		}
		items := CBOMInventoryFromAssets(page).Items
		assets := make([]cbom.CycloneDXAsset, 0, len(items))
		for _, item := range items {
			assets = append(assets, cbomExportAsset(item, content))
		}
		if len(assets) > 0 {
			if err := certificatePage(assets); err != nil {
				return err
			}
		}
		if len(page) < cbomExportPage {
			break
		}
		after = page[len(page)-1].ID
	}
	for after, more := "", content.Certificates; more; {
		keys, next, err := a.store.CBOMCertificateKeysPage(ctx, tenantID, after, cbomExportPage)
		if err != nil {
			return err
		}
		if assets := cbomInventoryKeyAssets(tenantID, keys); len(assets) > 0 {
			if err := certificatePage(assets); err != nil {
				return err
			}
		}
		if more = next; more {
			after = keys[len(keys)-1].CertificateID
		}
	}
	return pager.ExportFindingPages(ctx, tenantID, cbomExportPage, func(extra cbom.CycloneDXSupplement) error { return send(nil, extra) })
}

func cbomExportAsset(item CBOMAsset, content CBOMContent) cbom.CycloneDXAsset {
	supplier := item.supplier
	if supplier != nil && supplier.Certificate != nil && !content.Certificates {
		supplier = nil
	}
	return cbom.CycloneDXAsset{
		ID: item.ID, Supplier: supplier, Kind: item.Kind, Location: item.Location, Algorithm: item.Algorithm, KeyBits: item.KeyBits,
		Protocol: item.Protocol, Cipher: item.Cipher, Library: item.Library, CertificateFingerprint: item.CertificateFingerprint,
		Strength: item.Strength, QuantumVulnerable: item.QuantumVulnerable, OutOfPolicy: item.OutOfPolicy,
		Reasons: item.Reasons, MigrationTarget: item.MigrationTarget,
		ConfigSource: item.ConfigSource, ProductVersion: item.ProductVersion,
		Facts: cbomItemFacts(item),
	}
}

// cbomInventoryKeyAssets are the public keys that the certificate inventory
// retains, as assets.
func cbomInventoryKeyAssets(tenantID string, keys []store.CBOMCertificateKey) []cbom.CycloneDXAsset {
	var assets []cbom.CycloneDXAsset
	for _, key := range keys {
		if key.Evidence != "verified_leaf" && key.Evidence != store.CBOMEvidenceRecordedFacts {
			continue
		}
		class := cbom.ClassifyKey(key.Algorithm, key.KeyBits, cbom.DefaultPolicy())
		assets = append(assets, cbom.CycloneDXAsset{
			ID:   store.StableCryptoAssetID(tenantID, "inventory-certificate:"+key.Fingerprint),
			Kind: string(cbom.AssetCertKey), Location: "certificate-inventory/" + key.CertificateID,
			Algorithm: key.Algorithm, KeyBits: key.KeyBits, CertificateFingerprint: key.Fingerprint,
			FromCertificateInventory: true,
			Facts:                    cbom.AssetFacts{Evidence: cbom.EvidenceRecorded},
			Strength:                 string(class.Strength), QuantumVulnerable: class.QuantumVulnerable, OutOfPolicy: class.OutOfPolicy, Reasons: class.Reasons,
		})
	}
	return assets
}

func withoutOwners(certificates []cbom.CycloneDXCertificate) {
	for i := range certificates {
		f := &certificates[i].Facts
		f.Owner, f.Application, f.BusinessUnit, f.Environment = "", "", "", ""
	}
}

func (a *API) cbomDocument(ctx context.Context, tenantID string, inventory CBOMInventoryResponse, content CBOMContent, version string) (cbom.CycloneDXBOM, error) {
	assets := make([]cbom.CycloneDXAsset, 0, len(inventory.Items))
	for _, item := range inventory.Items {
		assets = append(assets, cbomExportAsset(item, content))
	}
	inventoryTruncated := false
	if content.Certificates {
		keys, more, err := a.store.CBOMCertificateKeysPage(ctx, tenantID, "", store.MaxCBOMExportFindingsPerKind)
		if err != nil {
			return cbom.CycloneDXBOM{}, err
		}
		inventoryTruncated = more
		assets = append(assets, cbomInventoryKeyAssets(tenantID, keys)...)
	}
	var extra cbom.CycloneDXSupplement
	var err error
	if supplementer, ok := a.cbom.(CBOMExportSupplementer); ok {
		if extra, err = supplementer.CycloneDXSupplement(ctx, tenantID, assets); err != nil {
			return cbom.CycloneDXBOM{}, err
		}
	}
	if !content.Owners {
		withoutOwners(extra.Certificates)
	}
	if inventory.TLSCoverageTruncated {
		if extra.CutAt == nil {
			extra.CutAt = map[string]int{}
		}
		extra.CutAt["tls_endpoints"] = store.MaxCBOMExportFindingsPerKind
	}
	if inventoryTruncated {
		if extra.CutAt == nil {
			extra.CutAt = map[string]int{}
		}
		extra.CutAt["inventory_certificate_records"] = store.MaxCBOMExportFindingsPerKind
	}
	document := cbom.CycloneDXWith(assets, extra, cbom.CycloneDXMeta{
		SpecVersion: version, SerialUUID: gouuid.NewString(), GeneratedAt: time.Now().UTC(), ToolVersion: buildinfo.Version(),
	})
	if err := document.AddTLSCoverage(inventory.TLSCoverage); err != nil {
		return cbom.CycloneDXBOM{}, err
	}
	return document, nil
}

func (a *API) writeSignedCBOM(w http.ResponseWriter, document cbom.CycloneDXBOM) {
	jwks, err := a.pqcCampaignSigner.PublicJWKS()
	if err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "publish the CBOM export verifier: "+err.Error()))
		return
	}
	bom, err := embedCBOMSignature(a.pqcCampaignSigner, jwks, &document)
	if err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "sign the CBOM export: "+err.Error()))
		return
	}
	signed, err := a.pqcCampaignSigner.SignArtifact(jose.ArtifactCBOMCycloneDX, bom)
	if err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "sign the CBOM export: "+err.Error()))
		return
	}
	a.writeJSON(w, http.StatusOK, cbomCycloneDXExportResponse{
		SpecVersion: document.SpecVersion, Components: len(document.Components), BOM: bom,
		BOMSHA256: "sha256:" + crypto.SHA256Hex(bom), SignedBOM: signed, PublicJWKS: json.RawMessage(jwks),
	})
}

// embedCBOMSignature adds the BOM's enveloped JSF signature (Q3-L1): the
// signature object names the audit evidence key (RS256, its kid and public
// key), the signer signs the BOM's canonical form with it, and the value goes
// in. The result is checked against the published key before it is served.
func embedCBOMSignature(signer PQCCampaignClosureSigner, jwks []byte, document *cbom.CycloneDXBOM) ([]byte, error) {
	template, err := jose.JSFTemplateFromJWKS(jwks)
	if err != nil {
		return nil, err
	}
	document.Signature = &cbom.CycloneDXSignature{Algorithm: template.Algorithm, KeyID: template.KeyID,
		PublicKey: &cbom.CycloneDXSignatureKey{Kty: template.PublicKey.Kty, N: template.PublicKey.N, E: template.PublicKey.E}}
	unsigned, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	value, err := signer.SignArtifact(jose.ArtifactCBOMCycloneDXJSF, unsigned)
	if err != nil {
		return nil, err
	}
	document.Signature.Value = value
	bom, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	keys, err := jose.ParseJWKSet(jwks)
	if err != nil {
		return nil, err
	}
	if _, err := keys.VerifyJSF(bom); err != nil {
		return nil, fmt.Errorf("the BOM's embedded signature does not verify: %w", err)
	}
	return bom, nil
}

func cbomItemFacts(item CBOMAsset) cbom.AssetFacts {
	facts := cbom.AssetFacts{ObservedBy: item.ObservedBy, Evidence: cbom.EvidenceObserved}
	if item.ObservedAt != nil {
		facts.LastObserved = *item.ObservedAt
	}
	switch {
	case item.Kind == string(cbom.AssetImportedKey) || item.supplier != nil:
		facts.Evidence = cbom.EvidenceImported
	case item.ConfigSource == cbom.ConfigSourceDefault:
		facts.Evidence = cbom.EvidenceInferred
	}
	return facts
}
