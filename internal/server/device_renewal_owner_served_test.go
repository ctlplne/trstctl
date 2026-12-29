// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/protocols/cmp"
)

// Use the same ownership command an operator would use. The new certificate
// must acquire responsibility through issuance, without a second assignment.
func assignDeviceOwner(t *testing.T, h *servedHarness, der []byte, name string) string {
	t.Helper()
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "device-operator-"+name, "owners:write", "certs:read")
	owner := servedCreateID(t, h, admin, "person-"+name, "/api/v1/owners", map[string]any{"kind": "user", "name": name, "application_id": "sensors", "environment": "qa"})
	row, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, crypto.SHA256Hex(der))
	if err != nil {
		t.Fatal(err)
	}
	code, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/ownership/assignments", admin, "assign-"+name, map[string]any{
		"owner_id": owner, "inventory_ids": []string{"certificate/" + row.ID}, "reason": "Device coverage transferred to the on-call engineer.",
	})
	if code != http.StatusOK {
		t.Fatalf("assign device owner HTTP %d", code)
	}
	checkDeviceOwner(t, h, der, owner)
	return owner
}

func checkDeviceOwner(t *testing.T, h *servedHarness, der []byte, want string) {
	t.Helper()
	row, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, crypto.SHA256Hex(der))
	if err != nil {
		t.Fatal(err)
	}
	if want == "" {
		if row.OwnerID != nil {
			t.Fatal("unrelated certificate inherited a device owner")
		}
		return
	}
	if row.OwnerID == nil || *row.OwnerID != want {
		t.Fatalf("%s certificate lacks the exact expected device owner", row.EnrollmentProtocol)
	}
}

func TestServedCMPDeviceOwnerFollowsOnlyTheAuthenticatedRenewal(t *testing.T) {
	const cn = "actuator.example.test"
	names := []string{cn, "spare.example.test"}
	boot, deviceKey, csr := newSCEPClientWithChallengeDNS(t, cn, "", names)
	defer clear(deviceKey)
	h := newOperatingServedHarness(t, config.Protocols{CMP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}, CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, boot)})
	issuer := h.srv.newProtocolIssuer()
	issue := func(id string, request []byte) []byte {
		t.Helper()
		leaf, err := issuer.IssueProtocolLeaf(t.Context(), h.tenant, "est", id, request, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	previous := issue("est-owned-device", csr)
	owner := assignDeviceOwner(t, h, previous, "Riley")
	// A second registration has exactly the same subject and SANs, and a
	// different key. It cannot confer or receive the first device's owner.
	_, otherKey, otherCSR := newSCEPClientWithChallengeDNS(t, cn, "", names)
	defer clear(otherKey)
	other := issue("est-other-device", otherCSR)
	checkDeviceOwner(t, h, other, "")
	mount := func(ra bool) http.Handler {
		t.Helper()
		sp := &servedProtocols{}
		cfg := config.Protocols{CMP: config.ProtocolToggle{Enabled: true, TenantID: h.tenant},
			CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, caCertDER(t, h.caPEM)),
			CMPAllowRAEnrollment:     ra, CMPRenewalEnrollmentProtocols: []string{"cmp", "est"}}
		if err := h.srv.buildServedCMP(cfg, h.tenant, issuer, nil, sp); err != nil {
			t.Fatal(err)
		}
		return tenantCtxHandler(sp.cmp, func(ctx context.Context) context.Context { return cmp.WithTenant(ctx, sp.cmpTenant) })
	}
	direct := mount(false)
	renew := func(handler http.Handler, cert, key, req []byte, id string) []byte {
		t.Helper()
		msg, err := crypto.BuildCMPRequest(req, cert, key, []byte(id), []byte("nonce-"+id))
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/cmp", bytes.NewReader(msg)))
		if rec.Code != http.StatusOK {
			t.Fatalf("device %s returned HTTP %d", id, rec.Code)
		}
		der, err := crypto.ParseCMPResponse(rec.Body.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	_, nextKey, nextCSR := newSCEPClientWithChallengeDNS(t, cn, "", []string{names[1], cn})
	defer clear(nextKey)
	// Authorization to issue a subset of names, or to issue for other
	// parties as an RA, is insufficient evidence of owner continuity.
	_, narrowKey, narrowCSR := newSCEPClientWithChallengeDNS(t, cn, "", []string{cn})
	clear(narrowKey)
	reduced := renew(direct, previous, deviceKey, narrowCSR, "narrow-device")
	delegated := renew(mount(true), previous, deviceKey, nextCSR, "delegated-device")
	independent := renew(direct, other, otherKey, nextCSR, "independent-device")
	for _, cert := range [][]byte{reduced, delegated, independent} {
		checkDeviceOwner(t, h, cert, "")
	}
	successor := renew(direct, previous, deviceKey, nextCSR, "renew-device-01")
	checkDeviceOwner(t, h, successor, owner)
	// The authenticated renewal proves which certificate the new one replaces, so the older one is
	// superseded now and the two link to each other.
	oldRow, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, crypto.SHA256Hex(previous))
	if err != nil {
		t.Fatal(err)
	}
	newRow, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, crypto.SHA256Hex(successor))
	if err != nil {
		t.Fatal(err)
	}
	if oldRow.Status != "superseded" || newRow.ReplacesID == nil || *newRow.ReplacesID != oldRow.ID {
		t.Fatalf("predecessor status %q, successor replaces %v; want superseded and %s", oldRow.Status, newRow.ReplacesID, oldRow.ID)
	}
	replacement := assignDeviceOwner(t, h, successor, "Jordan")
	if replay := renew(direct, previous, deviceKey, nextCSR, "renew-device-01"); !bytes.Equal(replay, successor) {
		t.Fatal("retried enrollment issued again")
	}
	checkDeviceOwner(t, h, successor, replacement)
	_, thirdKey, thirdCSR := newSCEPClientWithChallengeDNS(t, cn, "", names)
	clear(thirdKey)
	third := renew(direct, successor, nextKey, thirdCSR, "renew-device-02")
	checkDeviceOwner(t, h, third, replacement)
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	checkDeviceOwner(t, h, previous, owner)
	checkDeviceOwner(t, h, successor, replacement)
	checkDeviceOwner(t, h, third, replacement)
	for _, cert := range [][]byte{other, reduced, delegated, independent} {
		checkDeviceOwner(t, h, cert, "")
	}
}

// A profile that names a team gives every certificate it issues to a client that enrolls by
// itself that team as owner, and the profile that applied is recorded on the certificate.
func TestServedProfileDefaultOwnerAndRecordedProfile(t *testing.T) {
	const cn = "sensor.example.test"
	_, key, csr := newSCEPClientWithChallengeDNS(t, cn, "", []string{cn})
	defer clear(key)
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	team, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "Network Devices", "netops@example.test")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(map[string]any{
		"allowed_protocols": []string{"est"}, "allowed_dns_suffixes": []string{"example.test"},
		"allowed_key_algorithms": []string{"RSA"}, "max_validity": "24h", "default_owner_id": team.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.orch.CreateProfile(ctx, h.tenant, "devices", spec); err != nil {
		t.Fatal(err)
	}
	leaf, err := h.srv.newProtocolIssuer().issueProtocolLeafForProfile(ctx, h.tenant, "est", "est-fleet-1", csr, time.Hour, custody.OriginRequester, "devices")
	if err != nil {
		t.Fatal(err)
	}
	checkDeviceOwner(t, h, leaf, team.ID)
	row, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, crypto.SHA256Hex(leaf))
	if err != nil {
		t.Fatal(err)
	}
	if row.IssuanceProfile != "devices" || !row.IssuedByTrstctl() {
		t.Fatalf("recorded profile %q, issued by trstctl %v; want devices and true", row.IssuanceProfile, row.IssuedByTrstctl())
	}
	if err := h.srv.proj.Rebuild(ctx, h.log); err != nil {
		t.Fatal(err)
	}
	checkDeviceOwner(t, h, leaf, team.ID)
	if row, err = h.store.GetCertificateByFingerprint(ctx, h.tenant, crypto.SHA256Hex(leaf)); err != nil || row.IssuanceProfile != "devices" {
		t.Fatalf("after a rebuild the profile is %q (%v); want devices", row.IssuanceProfile, err)
	}
}
