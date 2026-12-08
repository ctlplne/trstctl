// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	decommission "trstctl.com/trstctl/internal/decommission"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/decommission/release"
	decstore "trstctl.com/trstctl/internal/decommission/store"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantview"
)

// C0543, M0067: a release ceremony opened before the upgrade (a version 2
// purpose, with the mint's stream position in it) still verifies and completes
// with the version 2 release event after the switch to version 4 purposes; a
// ceremony opened after it names its events by ID alone, its review still shows
// the tenant's own form of the positions, and the retained history of both
// folds to the same checklist the signer sees.
func TestServedReleaseCeremonyOpenedBeforeTheUpgradeCompletesAndANewOneNamesEventsByID(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.Store.WithExtraMigrations(decstore.MigrationsFS())
		if err := d.Store.Migrate(t.Context()); err != nil {
			t.Fatalf("VDEC migrations: %v", err)
		}
		runtime, err := decommission.NewRuntime(decommission.RuntimeConfig{Store: d.Store, Log: d.Log})
		if err != nil {
			t.Fatal(err)
		}
		d.LicensedAPIOptionsFactory = runtime.APIOptionsFactory
		d.LicensedProjectionOptions = append(d.LicensedProjectionOptions, runtime.ProjectionOptions...)
	})
	was := release.ReferenceReleaseEnabled
	t.Cleanup(func() { release.ReferenceReleaseEnabled = was })
	release.ReferenceReleaseEnabled = false

	operator := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "release-operator",
		[]string{"issuers:write", "issuers:read", "certs:issue", "keys:write", "keys:read"})
	first := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "release-custodian-one", []string{"issuers:write", "issuers:read"})
	second := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "release-custodian-two", []string{"issuers:write", "issuers:read"})
	rootSpec := map[string]any{
		"common_name": "reference release root", "max_path_len": 1,
		"ttl_seconds":           int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"release.example.test"}, "signature_algorithm": "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "ref-release-root-ceremony")
	approveCACeremony(t, h, first, rootCeremony.ID, 1, "ref-release-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "ref-release-root-create")

	type leaf struct {
		id, sha string
		mint    events.Event
	}
	issue := func(name string) leaf {
		csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, name+".release.example.test")}))
		status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", operator,
			"ref-release-leaf-"+name, map[string]any{"csr_pem": csr, "ttl_seconds": 1})
		if status != http.StatusCreated {
			t.Fatalf("issue %s = %d: %s", name, status, body)
		}
		var issued servedCAIssuedLeaf
		if err := json.Unmarshal(body, &issued); err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect([]byte(issued.CertificatePEM))
		if err != nil {
			t.Fatal(err)
		}
		out := leaf{sha: info.SHA256Fingerprint}
		if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
			if e.Type != projections.EventCAEndEntityIssued || e.TenantID != h.tenant {
				return nil
			}
			var mint projections.CAEndEntityInventoried
			if err := json.Unmarshal(e.Data, &mint); err != nil {
				return err
			}
			if mint.Serial == info.SerialNumber {
				out.id, out.mint = mint.ID, e
			}
			return nil
		}); err != nil || out.id == "" {
			t.Fatalf("read the mint of %s: %v", name, err)
		}
		return out
	}
	before, after := issue("before"), issue("after")
	if err := h.srv.proj.ProjectCatchUp(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2500 * time.Millisecond)

	start := func(l leaf, key string) servedCACeremony {
		request := map[string]any{"operation": "release_managed_ca_leaf", "authority_id": root.ID,
			"dependent_id": l.id, "expected_certificate_sha256": l.sha,
			"reason": depstate.ReleaseReasonExpiredRequesterCustody, "risk_accepted": true, "threshold": 2}
		status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, key, request)
		var c servedCACeremony
		if status != http.StatusCreated || json.Unmarshal(body, &c) != nil || c.ID == "" {
			t.Fatalf("start release ceremony = %d: %s", status, body)
		}
		approveCACeremony(t, h, first, c.ID, 1, key+"-first")
		approveCACeremony(t, h, second, c.ID, 2, key+"-second")
		return c
	}
	url := "/api/v1/ca/keys/" + root.ID + "/dependencies/release"
	execute := func(l leaf, c servedCACeremony, key string) (int, []byte) {
		return doBearer(t, h.ts, http.MethodPost, url, operator, key, map[string]any{
			"certificate_id": l.id, "expected_certificate_sha256": l.sha, "ceremony_id": c.ID,
			"reason": depstate.ReleaseReasonExpiredRequesterCustody, "risk_accepted": true})
	}

	// Opened before the upgrade: a version 2 purpose.
	old := start(before, "ref-release-old")
	var storedPurpose string
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT purpose FROM ca_key_ceremonies WHERE tenant_id=$1 AND id=$2`, h.tenant, old.ID).Scan(&storedPurpose)
	}); err != nil || release.PurposeVersionOf(storedPurpose) != release.PurposeV2 {
		t.Fatalf("ceremony opened before the switch: purpose %q err=%v", storedPurpose, err)
	}

	// The switch flips (the upgrade). The in-flight ceremony completes.
	release.ReferenceReleaseEnabled = true
	status, body := execute(before, old, "ref-release-old-execute")
	if status != http.StatusOK || !strings.Contains(string(body), `"status":"released"`) {
		t.Fatalf("a ceremony opened before the upgrade did not complete = %d: %s", status, body)
	}
	var receipt struct {
		ReleaseEventID string `json:"release_event_id"`
	}
	if err := json.Unmarshal(body, &receipt); err != nil || receipt.ReleaseEventID == "" {
		t.Fatalf("receipt: %v %s", err, body)
	}
	legacyEvent, found, err := h.log.EventByID(t.Context(), receipt.ReleaseEventID)
	if err != nil || !found || legacyEvent.Type != depstate.TypeDependencyReleased || legacyEvent.SchemaVersion != depstate.SchemaV2 {
		t.Fatalf("in-flight release event: found=%v event=%+v err=%v", found, legacyEvent, err)
	}

	// Opened after the upgrade: a version 4 purpose and no position in any byte
	// a tenant reads, with the review shown in the tenant's own form.
	fresh := start(after, "ref-release-new")
	status, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/ceremonies/"+fresh.ID, first, "", nil)
	if status != http.StatusOK || strings.Contains(string(body), "release-managed-ca-leaf-v2") ||
		strings.Contains(string(body), "release-managed-ca-leaf-v3") || !strings.Contains(string(body), "release-managed-ca-leaf-v4") {
		t.Fatalf("new ceremony is not at version 4 = %d: %s", status, body)
	}
	var shown struct {
		Purpose       string `json:"purpose"`
		ReleaseReview *struct {
			SourceEventID  string `json:"source_event_id"`
			SourceSequence uint64 `json:"source_sequence"`
		} `json:"release_review"`
	}
	if err := json.Unmarshal(body, &shown); err != nil || shown.ReleaseReview == nil {
		t.Fatalf("decode ceremony: %v %s", err, body)
	}
	if strings.Contains(shown.Purpose, "sequence") || shown.ReleaseReview.SourceEventID != after.mint.ID ||
		shown.ReleaseReview.SourceSequence == 0 || shown.ReleaseReview.SourceSequence == after.mint.Sequence {
		t.Fatalf("version 4 review: %+v (raw position %d)", shown, after.mint.Sequence)
	}
	if back, ok := tenantview.Unmask(h.tenant, tenantview.StreamPosition, shown.ReleaseReview.SourceSequence); !ok || back != after.mint.Sequence {
		t.Fatalf("the shown position does not lead back to the mint: %d %v", back, ok)
	}

	// The real Execute path: first-writer row at schema 4, event, projection.
	status, body = execute(after, fresh, "ref-release-new-execute")
	if status != http.StatusOK || !strings.Contains(string(body), `"status":"released"`) {
		t.Fatalf("a version 4 ceremony did not execute = %d: %s", status, body)
	}
	if err := json.Unmarshal(body, &receipt); err != nil || receipt.ReleaseEventID == "" {
		t.Fatalf("receipt: %v %s", err, body)
	}
	v4Event, found, err := h.log.EventByID(t.Context(), receipt.ReleaseEventID)
	if err != nil || !found || v4Event.SchemaVersion != depstate.SchemaV4 || strings.Contains(string(v4Event.Data), "sequence") {
		t.Fatalf("version 4 release event: found=%v event=%+v err=%v", found, v4Event, err)
	}
	var rowVersion int
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT event_schema_version FROM ca_ceremony_effect_commands WHERE tenant_id=$1 AND ceremony_id=$2`, h.tenant, fresh.ID).Scan(&rowVersion)
	}); err != nil || rowVersion != 4 {
		t.Fatalf("first-writer row schema = %d err=%v", rowVersion, err)
	}
	state, found, err := decstore.New(h.store).FetchKeyState(t.Context(), h.tenant, root.ID)
	if err != nil || !found || len(state.Unaccounted()) != 0 {
		t.Fatalf("both releases are not accounted: state=%+v found=%t err=%v", state, found, err)
	}
	// The server's projector replays the mixed history (versions 2 and 4) too.
	if err := h.srv.proj.ProjectCatchUp(t.Context(), h.log); err != nil {
		t.Fatalf("the mixed history did not replay: %v", err)
	}
	// And the signer's fold over the retained events agrees.
	var history []events.Event
	if err := h.log.Replay(t.Context(), 0, func(e events.Event) error {
		if e.TenantID == h.tenant {
			history = append(history, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	folded, err := depstate.Fold(history)
	if err != nil {
		t.Fatalf("the signer's fold refuses the mixed history: %v", err)
	}
	if got, ok := folded.Lookup(h.tenant, root.ID); !ok || len(got.Unaccounted()) != 0 || len(got.Released) != 2 {
		t.Fatalf("the signer's fold differs: %+v", got)
	}
}
