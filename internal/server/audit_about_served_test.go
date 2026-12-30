// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/crypto/jose"
)

type auditAboutSite struct {
	name, identityID, targetID string
	certificateIDs             []string
	fingerprints               []string
}

type auditAboutPage struct {
	Events []struct {
		Sequence uint64          `json:"sequence"`
		Type     string          `json:"type"`
		Data     json.RawMessage `json:"data"`
	} `json:"events"`
	Count int          `json:"count"`
	About *audit.About `json:"about"`
}

// An auditor asks for everything about one name. The records that name the
// site's certificate or identity only by ID are in the answer, those of
// another site are not, and the signed export states the selection and verifies
// offline.
func TestServedAuditAboutSelectsEverythingAboutOneName(t *testing.T) {
	const accessKey, secretKey = "AKIDABOUT", "ABOUTSecretKeyForSigV4Only" // #nosec G101 -- fabricated test-only credential (CWE-798)
	provider := acmtest.New(accessKey, secretKey)
	t.Cleanup(provider.Close)
	registry := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(provider.Client()) })
	registry.Register(acm.New("us-east-1", acm.Credentials{AccessKeyID: accessKey, SecretAccessKey: []byte(secretKey)}, acm.WithEndpoint(provider.URL())))
	auditKey, err := jose.GenerateRSASigningKey("audit-about")
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleRenewBefore = 31 * 24 * time.Hour
		d.ConnectorRegistry = registry
		d.AuditSigningKey = auditKey
	})
	tok := seedScopedToken(t, h.store, h.tenant,
		"owners:read", "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue", "certs:revoke",
		"connectors:read", "connectors:write", "lifecycle:read", "secrets:read", "audit:read")

	call := func(method, path string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReq(t, h, method, path, tok, body)
		if status != want {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, status, want, raw)
		}
		return raw
	}
	var owner struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "about-owner"}, http.StatusCreated), &owner); err != nil {
		t.Fatal(err)
	}
	// Issue and deploy one site: a target, an identity bound to it, issued and
	// delivered by the connector.
	newSite := func(name string) *auditAboutSite {
		t.Helper()
		var target, identity struct {
			ID string `json:"id"`
		}
		arn := "arn:aws:acm:us-east-1:123456789012:certificate/" + strings.ReplaceAll(name, ".", "-")
		raw := call(http.MethodPost, "/api/v1/connectors/targets", map[string]any{
			"name": arn, "connector": "aws-acm",
			"config": map[string]any{"region": "us-east-1", "access_key_id": accessKey, "secret_access_key_ref": "secret://connectors/aws-acm/access-key"},
		}, http.StatusCreated)
		if err := json.Unmarshal(raw, &target); err != nil {
			t.Fatal(err)
		}
		raw = call(http.MethodPost, "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": owner.ID}, http.StatusCreated)
		if err := json.Unmarshal(raw, &identity); err != nil {
			t.Fatal(err)
		}
		call(http.MethodPost, "/api/v1/identities/"+identity.ID+"/connector-target", map[string]any{"target_id": target.ID}, http.StatusOK)
		call(http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", map[string]any{"to": "issued", "reason": "about"}, http.StatusOK)
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		return &auditAboutSite{name: name, identityID: identity.ID, targetID: target.ID}
	}
	first, second := newSite("site01.web.test"), newSite("site02.web.test")
	sites := []*auditAboutSite{first, second}

	// Renew both, then revoke every certificate of both by ID.
	leaf, err := h.store.ListActiveIssuedCertificatesForIdentity(t.Context(), h.tenant, owner.ID, first.name)
	if err != nil || len(leaf) == 0 || leaf[0].NotAfter == nil {
		t.Fatalf("issued certificate: %+v %v", leaf, err)
	}
	if queued, err := h.srv.runLifecycleOnceAt(t.Context(), leaf[0].NotAfter.Add(-12*time.Hour)); err != nil || queued != 2 {
		t.Fatalf("scheduled renewals = %d, %v; want 2", queued, err)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, site := range sites {
		certs, err := h.store.ListActiveIssuedCertificatesForIdentity(t.Context(), h.tenant, owner.ID, site.name)
		if err != nil || len(certs) == 0 {
			t.Fatalf("certificates of %s: %+v %v", site.name, certs, err)
		}
		for _, c := range certs {
			site.certificateIDs = append(site.certificateIDs, c.ID)
			site.fingerprints = append(site.fingerprints, c.Fingerprint)
		}
		call(http.MethodPost, "/api/v1/certificates/bulk-revoke", map[string]any{"certificate_ids": site.certificateIDs, "reason": "cessationOfOperation"}, http.StatusOK)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}

	ask := func(token, query string) (auditAboutPage, string) {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?limit=10000&"+query, token, nil)
		if status != http.StatusOK {
			t.Fatalf("audit events %s = %d: %s", query, status, raw)
		}
		var page auditAboutPage
		if err := json.Unmarshal(raw, &page); err != nil {
			t.Fatal(err)
		}
		return page, string(raw)
	}
	has := func(page auditAboutPage, eventType string) bool {
		for _, e := range page.Events {
			if e.Type == eventType {
				return true
			}
		}
		return false
	}
	mentionsSite := func(raw string, site *auditAboutSite) bool {
		for _, text := range append([]string{site.name, site.identityID, site.targetID}, append(site.certificateIDs, site.fingerprints...)...) {
			if strings.Contains(strings.ToLower(raw), strings.ToLower(text)) {
				return true
			}
		}
		return false
	}

	// The text search misses what names the site only by ID.
	byText, _ := ask(tok, "q="+url.QueryEscape(first.name))
	if has(byText, "certificate.revocation.batch.applied") || has(byText, "identity.renewing") {
		t.Fatal("the text search found records that do not contain the name; the test no longer shows the gap it closes")
	}

	about, raw := ask(tok, "about="+url.QueryEscape(first.name))
	for _, want := range []string{"certificate.revocation.batch.applied", "identity.renewing", "identity.issued", "connector.delivery.recorded"} {
		if !has(about, want) {
			t.Errorf("selection about %s lacks %s", first.name, want)
		}
	}
	if mentionsSite(raw, second) {
		t.Fatalf("selection about %s holds records of %s: %s", first.name, second.name, raw)
	}
	if about.About == nil || about.About.Matched != "name" || about.About.Rule != audit.AboutRule || about.About.IdentifierCount == 0 {
		t.Fatalf("statement = %+v", about.About)
	}
	// The same selection by identity ID, certificate ID and fingerprint.
	for _, id := range []string{first.identityID, first.certificateIDs[0], first.fingerprints[0]} {
		page, raw := ask(tok, "about="+url.QueryEscape(id))
		if !has(page, "identity.renewing") && !has(page, "certificate.revocation.batch.applied") || mentionsSite(raw, second) {
			t.Fatalf("selection about %s: %d records, mentions the second site: %v", id, page.Count, mentionsSite(raw, second))
		}
	}
	// Nothing known is an empty answer, not an error.
	none, _ := ask(tok, "about=unknown.web.test")
	if none.Count != 0 || none.About == nil || none.About.Matched != "none" || none.About.Note == "" {
		t.Fatalf("unknown name = %+v", none)
	}

	// Another tenant resolves none of this tenant's objects.
	const otherTenant = "22222222-2222-2222-2222-222222222222"
	registerServedTenantID(t, h, otherTenant, "other")
	otherTok := seedScopedToken(t, h.store, otherTenant, "audit:read")
	for _, q := range []string{first.name, first.identityID, first.certificateIDs[0], first.fingerprints[0]} {
		page, raw := ask(otherTok, "about="+url.QueryEscape(q))
		if page.Count != 0 || page.About == nil || page.About.Matched != "none" || page.About.IdentifierCount != 0 {
			t.Fatalf("another tenant's selection about %s = %s", q, raw)
		}
	}

	// The signed export states the selection and verifies offline.
	status, exported := secretsReq(t, h, http.MethodGet, "/api/v1/audit/export?about="+url.QueryEscape(first.name), tok, nil)
	if status != http.StatusOK {
		t.Fatalf("export = %d: %s", status, exported)
	}
	_, keysRaw := secretsReq(t, h, http.MethodGet, "/api/v1/audit/verification-keys", tok, nil)
	keys, err := jose.ParseJWKSet(keysRaw)
	if err != nil {
		t.Fatal(err)
	}
	result, err := auditanchor.VerifyArtifact(exported, auditanchor.VerificationOptions{Format: auditanchor.FormatJWS, AuditKeys: keys, AllowUnanchoredJWS: true})
	if err != nil {
		t.Fatalf("offline verification: %v", err)
	}
	stated := result.About
	if stated == nil || stated.Asked != first.name || stated.Matched != "name" || stated.IdentifierCount != about.About.IdentifierCount ||
		stated.IdentifiersDigest != about.About.IdentifiersDigest || result.RecordCount != about.Count {
		t.Fatalf("signed statement = %+v, records %d; page said %+v with %d records", stated, result.RecordCount, about.About, about.Count)
	}
	listed := strings.Join(stated.Identifiers, " ")
	for _, want := range append([]string{first.identityID, first.targetID}, first.certificateIDs...) {
		if !strings.Contains(listed, strings.ToLower(want)) {
			t.Errorf("signed statement does not name %s", want)
		}
	}
	for _, other := range append([]string{second.identityID, second.targetID}, second.certificateIDs...) {
		if strings.Contains(listed, strings.ToLower(other)) {
			t.Errorf("signed statement names %s of the other site", other)
		}
	}

	// Retiring the destination must not change a fixed historical selection.
	before, _ := ask(tok, "about="+first.identityID)
	var through uint64
	for _, event := range before.Events {
		through = max(through, event.Sequence)
	}
	if through == 0 || !has(before, "deployment_target.upserted") || !has(before, "connector.delivery.recorded") {
		t.Fatalf("need target and delivery evidence before closure, sequence %d", through)
	}
	if status, body, closed := closeSitesAs(t, h, tok, "audit-about-close", false, first.identityID); status != http.StatusOK || len(closed.Items) != 1 || closed.Items[0].Result != "closed" {
		t.Fatalf("close site: %d %.240s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	call(http.MethodGet, "/api/v1/connectors/targets/"+first.targetID, nil, http.StatusNotFound)
	for key, expected := range map[string]auditAboutPage{first.name: about, first.identityID: before} {
		query := "about=" + url.QueryEscape(key) + "&as_of=" + strconv.FormatUint(through, 10)
		after, raw := ask(tok, query)
		if after.About == nil || after.About.IdentifiersDigest != expected.About.IdentifiersDigest ||
			!reflect.DeepEqual(after.Events, expected.Events) || mentionsSite(raw, second) {
			t.Errorf("closed %s history has %d events, want the same %d events with the same identifiers", key, after.Count, expected.Count)
		}
		signed := call(http.MethodGet, "/api/v1/audit/export?"+query, nil, http.StatusOK)
		receipt, err := auditanchor.VerifyArtifact(signed, auditanchor.VerificationOptions{Format: auditanchor.FormatJWS, AuditKeys: keys, AllowUnanchoredJWS: true})
		if err != nil || receipt.About == nil || receipt.About.IdentifiersDigest != expected.About.IdentifiersDigest || receipt.RecordCount != expected.Count {
			t.Errorf("signed history for %s changed after close, want %d records (%v)", key, expected.Count, err)
		}
		if other, _ := ask(otherTok, query); other.Count != 0 || other.About == nil || other.About.IdentifierCount != 0 {
			t.Errorf("other tenant saw history for retired site %s", key)
		}
	}
}
