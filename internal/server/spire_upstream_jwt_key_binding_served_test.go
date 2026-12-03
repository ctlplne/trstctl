// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// seedJWTKeyStandingApproval records an upstream standing approval the way
// its grant event projects it: for the principal, at the authority, for one
// trust domain, valid for the duration (a negative duration is already over).
func seedJWTKeyStandingApproval(t *testing.T, h *servedHarness, tenant, principal, caID, trustDomain string, validFor time.Duration) string {
	t.Helper()
	ctx := context.Background()
	id := uuid.NewString()
	granted := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
	expires := time.Now().Add(validFor).UTC().Truncate(time.Microsecond)
	err := h.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return h.store.ApplyCAUpstreamStandingApprovalGrantedTx(ctx, tx, store.CAUpstreamStandingApproval{
			TenantID: tenant, ID: id, CAID: caID, Principal: principal, TrustDomain: trustDomain,
			Spec: json.RawMessage(`{}`), MaxTTLSeconds: 3600, CeremonyID: "n0025-" + id, GrantedBy: "n0025-custodian",
			GrantedAt: granted, ExpiresAt: expires, EventSequence: 1,
		})
	})
	if err != nil {
		t.Fatalf("seed the standing approval for %s: %v", principal, err)
	}
	return id
}

type servedJWTKeyItem struct {
	KeyID       string     `json:"key_id"`
	TrustDomain string     `json:"trust_domain"`
	PublishedBy string     `json:"published_by"`
	ApprovalID  string     `json:"approval_id"`
	ExpiresAt   *time.Time `json:"expires_at"`
}

func servedJWTKeyIDs(t *testing.T, raw []byte) map[string]servedJWTKeyItem {
	t.Helper()
	var listed struct {
		Items []servedJWTKeyItem `json:"items"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		t.Fatalf("decode the key list: %v\n%s", err, raw)
	}
	out := map[string]servedJWTKeyItem{}
	for _, item := range listed.Items {
		out[item.KeyID] = item
	}
	return out
}

// TestServedSPIREJWTKeysAreBoundToTheirTrustDomainN0025 is N0025: one token
// with issuers:write can no longer plant a JWT authority in every SPIRE bundle
// of the tenant. A key is published under the caller's upstream standing
// approval and takes its trust domain from it; a caller without one, or at
// another authority, is refused; each SPIRE server reads only its own trust
// domain's keys while an operator sees all with the trust domain shown; an
// expiry is required, in the future and bounded; a publisher and a trust
// domain have a live-key cap; and a revoked key leaves the served set for good.
func TestServedSPIREJWTKeysAreBoundToTheirTrustDomainN0025(t *testing.T) {
	ctx := context.Background()
	h := newOperatingServedHarness(t, config.Protocols{})
	scopes := []string{"issuers:write", "issuers:read"}
	dev := seedServedAPIToken(t, ctx, h.store, h.tenant, "n0025-spire-dev", scopes)
	prod := seedServedAPIToken(t, ctx, h.store, h.tenant, "n0025-spire-prod", scopes)
	rogue := seedServedAPIToken(t, ctx, h.store, h.tenant, "n0025-rogue", scopes)
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "n0025-operator", scopes)
	caDev, caProd := uuid.NewString(), uuid.NewString()
	devApproval := seedJWTKeyStandingApproval(t, h, h.tenant, "n0025-spire-dev", caDev, "dev.test", 48*time.Hour)
	seedJWTKeyStandingApproval(t, h, h.tenant, "n0025-spire-prod", caProd, "prod.test", 48*time.Hour)

	newKey := func() []byte {
		k, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return k.Public().DER
	}
	counter := 0
	publish := func(token, ca, kid string, key []byte, expires time.Time, extra map[string]any) (int, []byte) {
		t.Helper()
		counter++
		body := map[string]any{"ca_authority_id": ca, "key_id": kid, "public_key": key}
		if !expires.IsZero() {
			body["expires_at"] = expires.UTC().Format(time.RFC3339)
		}
		for k, v := range extra {
			body[k] = v
		}
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/spiffe/upstream-jwt-keys", token, fmt.Sprintf("n0025-publish-%d", counter), body)
	}
	soon := time.Now().Add(time.Hour)
	devKey, prodKey := newKey(), newKey()

	// No standing approval, no publication; neither at another's authority.
	if code, raw := publish(rogue, caDev, "rogue-key", newKey(), soon, nil); code != http.StatusForbidden {
		t.Fatalf("a token with no standing approval published: %d %s", code, raw)
	}
	if code, raw := publish(dev, caProd, "dev-at-prod", newKey(), soon, nil); code != http.StatusForbidden {
		t.Fatalf("a token published at an authority it holds no approval at: %d %s", code, raw)
	}
	// The request cannot choose the trust domain.
	code, raw := publish(dev, caDev, "dev-key", devKey, soon, map[string]any{"trust_domain": "prod.test"})
	if code == http.StatusOK {
		if got := servedJWTKeyIDs(t, raw)["dev-key"]; got.TrustDomain != "dev.test" || got.ApprovalID != devApproval || got.PublishedBy != "n0025-spire-dev" {
			t.Fatalf("a published key = %+v, want dev.test under approval %s by the dev token", got, devApproval)
		}
	} else if code != http.StatusBadRequest {
		t.Fatalf("publish with a trust_domain in the body = %d %s", code, raw)
	} else if code, raw = publish(dev, caDev, "dev-key", devKey, soon, nil); code != http.StatusOK {
		t.Fatalf("publish the dev key = %d %s", code, raw)
	}
	if code, raw := publish(prod, caProd, "prod-key", prodKey, soon, nil); code != http.StatusOK {
		t.Fatalf("publish the prod key = %d %s", code, raw)
	}

	// The expiry is required, in the future, bounded, and inside the approval.
	for name, expires := range map[string]time.Time{
		"none": {}, "past": time.Now().Add(-time.Minute), "over 30 days": time.Now().Add(31 * 24 * time.Hour), "past the approval": time.Now().Add(49 * time.Hour),
	} {
		kid := "dev-bad-expiry-" + name
		if name == "past the approval" {
			// Inside 30 days but beyond the approval's 48 hours.
			expires = time.Now().Add(72 * time.Hour)
		}
		if code, raw := publish(dev, caDev, kid, newKey(), expires, nil); code != http.StatusBadRequest {
			t.Fatalf("a key with expiry %q was published: %d %s", name, code, raw)
		}
	}

	// Each server reads its own trust domain; an operator reads all.
	get := func(token, query string) map[string]servedJWTKeyItem {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/spiffe/upstream-jwt-keys"+query, token, "", nil)
		if code != http.StatusOK {
			t.Fatalf("list %s: %d %s", query, code, raw)
		}
		return servedJWTKeyIDs(t, raw)
	}
	if got := get(dev, "?ca_authority_id="+caDev); len(got) != 1 || got["dev-key"].TrustDomain != "dev.test" {
		t.Fatalf("the dev server's list = %+v", got)
	}
	if got := get(prod, "?ca_authority_id="+caProd); len(got) != 1 || got["prod-key"].TrustDomain != "prod.test" {
		t.Fatalf("the prod server's list = %+v", got)
	}
	if got := get(prod, ""); len(got) != 1 || got["prod-key"].TrustDomain != "prod.test" {
		t.Fatalf("a SPIRE server's unscoped list = %+v, want only its own trust domain", got)
	}
	if got := get(operator, ""); len(got) != 2 || got["dev-key"].TrustDomain != "dev.test" || got["prod-key"].TrustDomain != "prod.test" {
		t.Fatalf("the operator's list = %+v", got)
	}
	if code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/spiffe/upstream-jwt-keys?ca_authority_id="+caProd, dev, "", nil); code != http.StatusForbidden {
		t.Fatalf("the dev token listed with the prod authority: %d %s", code, raw)
	}

	// The live-key cap per publisher.
	for i := 1; i < 16; i++ {
		if code, raw := publish(dev, caDev, fmt.Sprintf("dev-cap-%d", i), newKey(), soon, nil); code != http.StatusOK {
			t.Fatalf("dev key %d = %d %s", i, code, raw)
		}
	}
	if code, raw := publish(dev, caDev, "dev-cap-over", newKey(), soon, nil); code != http.StatusUnprocessableEntity {
		t.Fatalf("the 17th live key = %d %s", code, raw)
	}

	// Revocation: gated like publication, scoped to the caller's trust
	// domain, idempotent, and final.
	revoke := func(token, kid, reason string) (int, []byte) {
		t.Helper()
		counter++
		return doBearer(t, h.ts, http.MethodPost, "/api/v1/spiffe/upstream-jwt-keys/revoke", token, fmt.Sprintf("n0025-revoke-%d", counter),
			map[string]any{"key_id": kid, "reason": reason})
	}
	if code, raw := revoke(prod, "dev-key", "not mine"); code != http.StatusForbidden {
		t.Fatalf("the prod token revoked a dev key: %d %s", code, raw)
	}
	readOnly := seedServedAPIToken(t, ctx, h.store, h.tenant, "n0025-reader", []string{"issuers:read"})
	if code, raw := revoke(readOnly, "dev-key", "read-only"); code != http.StatusForbidden {
		t.Fatalf("a read-only token revoked a key: %d %s", code, raw)
	}
	if code, raw := revoke(dev, "dev-key", ""); code != http.StatusBadRequest {
		t.Fatalf("a revocation without a reason = %d %s", code, raw)
	}
	if code, raw := revoke(dev, "no-such-key", "gone"); code != http.StatusNotFound {
		t.Fatalf("revoking an unknown key = %d %s", code, raw)
	}
	for i := 0; i < 2; i++ { // the second is a no-op
		if code, raw := revoke(dev, "dev-key", "key compromised"); code != http.StatusOK {
			t.Fatalf("revoke the dev key (%d) = %d %s", i, code, raw)
		}
	}
	if got := get(dev, "?ca_authority_id="+caDev); got["dev-key"].KeyID != "" || len(got) != 15 {
		t.Fatalf("a revoked key is still served: %+v", got)
	}
	if got := get(operator, ""); got["dev-key"].KeyID != "" || got["prod-key"].KeyID == "" {
		t.Fatalf("the operator's list after the revocation = %+v", got)
	}
	if code, raw := publish(dev, caDev, "dev-key", devKey, soon, nil); code != http.StatusConflict {
		t.Fatalf("a revoked key was published again: %d %s", code, raw)
	}
	// An operator without an approval may revoke any trust domain's key.
	if code, raw := revoke(operator, "prod-key", "operator removal"); code != http.StatusOK {
		t.Fatalf("the operator revoked the prod key: %d %s", code, raw)
	}
	if got := get(prod, "?ca_authority_id="+caProd); len(got) != 0 {
		t.Fatalf("the prod list after revocation = %+v", got)
	}

	// An approval that lapsed ends publication and the scoped list.
	caOld := uuid.NewString()
	seedJWTKeyStandingApproval(t, h, h.tenant, "n0025-spire-old", caOld, "old.test", -time.Minute)
	old := seedServedAPIToken(t, ctx, h.store, h.tenant, "n0025-spire-old", scopes)
	if code, raw := publish(old, caOld, "old-key", newKey(), soon, nil); code != http.StatusForbidden {
		t.Fatalf("a lapsed approval published: %d %s", code, raw)
	}
	if code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/spiffe/upstream-jwt-keys?ca_authority_id="+caOld, old, "", nil); code != http.StatusForbidden {
		t.Fatalf("a lapsed approval listed: %d %s", code, raw)
	}
	// ...and an unscoped list from that server is still not the operator view.
	if got := get(old, ""); len(got) != 0 {
		t.Fatalf("a SPIRE server with a lapsed approval sees %+v", got)
	}
}
