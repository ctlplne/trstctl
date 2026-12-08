// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantview"
)

const (
	c0543TenantA = "11111111-1111-4111-8111-111111111111"
	c0543TenantB = "22222222-2222-4222-8222-222222222222"
)

// fakeSSHTrustFleet serves one rollout whose two hosts hold agent job rows far
// apart in the shared outbox table.
type fakeSSHTrustFleet struct{ near, far int64 }

func (f fakeSSHTrustFleet) rollout(tenantID string) store.SSHTrustFleetRollout {
	near, far, attempt := f.near, f.far, 1
	return store.SSHTrustFleetRollout{TenantID: tenantID, ID: "33333333-3333-4333-8333-333333333333", CreatedAt: time.Unix(1, 0).UTC(), Hosts: []store.SSHTrustFleetHost{
		{AgentID: "a", State: "verified", JobID: &near, Attempt: &attempt},
		{AgentID: "b", State: "failed", JobID: &far, Attempt: &attempt},
		{AgentID: "c", State: "queued"},
	}}
}
func (fakeSSHTrustFleet) PreviewSSHTrustFleet(context.Context, string, SSHTrustFleetPreviewInput) (SSHTrustFleetPreview, error) {
	return SSHTrustFleetPreview{}, nil
}
func (fakeSSHTrustFleet) RequestSSHTrustFleetApproval(context.Context, string, string, SSHTrustFleetPlanInput) (SSHTrustFleetApproval, error) {
	return SSHTrustFleetApproval{}, nil
}
func (f fakeSSHTrustFleet) StartSSHTrustFleet(ctx context.Context, tenantID, _ string, _ SSHTrustFleetStartInput) (store.SSHTrustFleetRollout, error) {
	return f.rollout(tenantID), nil
}
func (f fakeSSHTrustFleet) GetSSHTrustFleetRollout(_ context.Context, tenantID, _ string) (store.SSHTrustFleetRollout, error) {
	return f.rollout(tenantID), nil
}
func (f fakeSSHTrustFleet) ListSSHTrustFleetRollouts(_ context.Context, tenantID string, _ *time.Time, _ string, _ int) ([]store.SSHTrustFleetRollout, error) {
	return []store.SSHTrustFleetRollout{f.rollout(tenantID)}, nil
}

// assertShownJobIDs checks the job IDs one tenant was shown for rows near and
// far: not the rows, not the rows' distance, and each leads back to its row
// for that tenant only.
func assertShownJobIDs(t *testing.T, what, tenantID, otherTenant string, rawNear, rawFar, shownNear, shownFar int64) {
	t.Helper()
	if shownNear == rawNear || shownFar == rawFar || shownNear <= 0 || shownFar <= 0 {
		t.Fatalf("%s: shows raw or empty IDs %d and %d for rows %d and %d", what, shownNear, shownFar, rawNear, rawFar)
	}
	if d, raw := shownFar-shownNear, rawFar-rawNear; d == raw || d == -raw {
		t.Fatalf("%s: the distance between rows (%d) shows through", what, raw)
	}
	for shown, want := range map[int64]int64{shownNear: rawNear, shownFar: rawFar} {
		if back, ok := tenantview.UnmaskID(tenantID, tenantview.OutboxID, shown); !ok || back != want {
			t.Fatalf("%s: %d does not lead back to row %d (%d, %v)", what, shown, want, back, ok)
		}
		if back, ok := tenantview.UnmaskID(otherTenant, tenantview.OutboxID, shown); ok && back == want {
			t.Fatalf("%s: another tenant's reading of %d finds the same row", what, shown)
		}
	}
}

// C0543: the SSH trust fleet read shows each host's agent job by the tenant's
// own scrambling of the outbox row ID, on read, list and start.
func TestC0543SSHTrustFleetHostJobIDsAreMaskedPerTenant(t *testing.T) {
	const near, far = int64(41), int64(9_000_041)
	h := New(nil, nil, nil, WithInsecureHeaderResolver(),
		WithRoles(authz.Role{Name: "fleet", Permissions: []authz.Permission{authz.AgentsRead}}),
		WithSSHTrustFleet(fakeSSHTrustFleet{near: near, far: far}))
	get := func(tenant, path string) []byte {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Tenant-ID", tenant)
		req.Header.Set("X-Subject", "reader")
		req.Header.Set("X-Roles", "fleet")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body.String())
		}
		return rec.Body.Bytes()
	}
	jobs := func(r store.SSHTrustFleetRollout) (int64, int64) {
		if r.Hosts[2].JobID != nil || r.Hosts[0].JobID == nil || r.Hosts[1].JobID == nil {
			t.Fatalf("hosts changed shape: %+v", r.Hosts)
		}
		return *r.Hosts[0].JobID, *r.Hosts[1].JobID
	}
	byTenant := map[string][2]int64{}
	for _, tenant := range []string{c0543TenantA, c0543TenantB} {
		var one store.SSHTrustFleetRollout
		if err := json.Unmarshal(get(tenant, "/api/v1/ssh/trust-fleet/rollouts/33333333-3333-4333-8333-333333333333"), &one); err != nil {
			t.Fatal(err)
		}
		var list SSHTrustFleetList
		if err := json.Unmarshal(get(tenant, "/api/v1/ssh/trust-fleet/rollouts"), &list); err != nil || len(list.Items) != 1 {
			t.Fatalf("list: %v %+v", err, list)
		}
		n1, f1 := jobs(one)
		n2, f2 := jobs(list.Items[0])
		if n1 != n2 || f1 != f2 {
			t.Fatalf("read and list disagree: %d,%d vs %d,%d", n1, f1, n2, f2)
		}
		other := c0543TenantA
		if tenant == c0543TenantA {
			other = c0543TenantB
		}
		assertShownJobIDs(t, "ssh trust fleet "+tenant, tenant, other, near, far, n1, f1)
		byTenant[tenant] = [2]int64{n1, f1}
	}
	if byTenant[c0543TenantA] == byTenant[c0543TenantB] {
		t.Fatal("two tenants see the same job IDs for the same rows")
	}
	// The stored view keeps the row ID: masking copies, it does not edit.
	original := fakeSSHTrustFleet{near: near, far: far}.rollout(c0543TenantA)
	shown := shownSSHTrustFleetRollout(c0543TenantA, original)
	if *original.Hosts[0].JobID != near || *shown.Hosts[0].JobID == near {
		t.Fatal("the stored rollout was edited in place")
	}
}

// C0543, M0067: the renewal-failure alert text named the failed host job by its
// outbox row ID. The notification shows the tenant's own form, in the text and
// in the field beside it.
func TestC0543RenewalAlertDetailNamesTheTenantsJobID(t *testing.T) {
	const near, far = int64(77), int64(5_000_077)
	shown := func(tenant string, row int64) (notificationResponse, string) {
		alert := notify.Alert{Kind: notify.KindRenewalFailed, TenantID: tenant, RenewalJobID: row, RenewalAttempt: 3,
			Detail: "A renewal attempt failed. Failed host job " + itoa(row) + ", attempt 3. Open the exact run."}
		raw, _ := json.Marshal(alert)
		n := toNotificationResponse(store.NotificationOutboxRecord{ID: 9, TenantID: tenant, Payload: raw})
		return n, n.Detail
	}
	nNear, dNear := shown(c0543TenantA, near)
	nFar, dFar := shown(c0543TenantA, far)
	assertShownJobIDs(t, "alert field", c0543TenantA, c0543TenantB, near, far, nNear.RenewalJobID, nFar.RenewalJobID)
	for _, c := range []struct {
		detail string
		raw    int64
		field  int64
	}{{dNear, near, nNear.RenewalJobID}, {dFar, far, nFar.RenewalJobID}} {
		if strings.Contains(c.detail, "job "+itoa(c.raw)+",") {
			t.Fatalf("detail still names row %d: %q", c.raw, c.detail)
		}
		if !strings.Contains(c.detail, "Failed host job "+itoa(c.field)+", attempt 3.") {
			t.Fatalf("detail does not name the shown job %d: %q", c.field, c.detail)
		}
	}
	other, otherDetail := shown(c0543TenantB, near)
	if other.RenewalJobID == nNear.RenewalJobID || otherDetail == dNear {
		t.Fatal("two tenants read the same alert text for the same row")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func base64URL(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// C0543: the access activity page cursor held an event sequence. It is sealed
// per tenant and endpoint, and only the cursor the route made is accepted.
func TestC0543AccessActivityCursorIsSealedPerTenant(t *testing.T) {
	at := time.Date(2026, 12, 7, 1, 2, 3, 4, time.UTC)
	near := sealAccessActivityCursor(c0543TenantA, store.AccessBundleActivity{Sequence: 41, At: at})
	far := sealAccessActivityCursor(c0543TenantA, store.AccessBundleActivity{Sequence: 9_000_041, At: at})
	if near == far || strings.Contains(near, "41") && strings.Contains(far, "9000041") {
		t.Fatalf("cursors %q %q", near, far)
	}
	for cursor, want := range map[string]int64{near: 41, far: 9_000_041} {
		gotAt, seq, err := openAccessActivityCursor(c0543TenantA, cursor)
		if err != nil || seq != want || !gotAt.Equal(at) {
			t.Fatalf("cursor round trip: %v %d %v", gotAt, seq, err)
		}
		if _, _, err := openAccessActivityCursor(c0543TenantB, cursor); err == nil {
			t.Fatal("another tenant's cursor was accepted")
		}
	}
	if sealAccessActivityCursor(c0543TenantB, store.AccessBundleActivity{Sequence: 41, At: at}) == near {
		t.Fatal("two tenants see the same cursor")
	}
	// A cursor in the old, raw form names the sequence and is refused.
	raw := store.AccessBundleActivityCursor(store.AccessBundleActivity{Sequence: 41, At: at})
	if _, _, err := openAccessActivityCursor(c0543TenantA, base64URL(raw)); err == nil {
		t.Fatal("a raw event sequence was accepted as a cursor")
	}
	// A cursor from another endpoint is refused.
	foreign := base64URL(at.Format(time.RFC3339Nano) + "|" + tenantview.SealCursor(c0543TenantA, "misuse-findings", 41))
	if _, _, err := openAccessActivityCursor(c0543TenantA, foreign); err == nil {
		t.Fatal("another endpoint's cursor was accepted")
	}
}

// C0543: the dependent-rotation view shows the manifest cursor's source
// position in the tenant's own form; the stored row keeps the sequence.
func TestC0543DependentRotationViewMasksManifestCursorSequence(t *testing.T) {
	near, far := uint64(41), uint64(9_000_041)
	p1 := store.ServiceDependentRotation{TenantID: c0543TenantA, ManifestCursorSequence: near}
	p2 := store.ServiceDependentRotation{TenantID: c0543TenantA, ManifestCursorSequence: far}
	s1, s2 := shownServiceDependentRotation(p1).ManifestCursorSequence, shownServiceDependentRotation(p2).ManifestCursorSequence
	if s1 == near || s2 == far || s1 == 0 || s2 == 0 {
		t.Fatalf("shown %d %d for %d %d", s1, s2, near, far)
	}
	if d := int64(s2) - int64(s1); d == int64(far-near) || d == -int64(far-near) { // #nosec G115 -- test values are small positive sequence numbers chosen by the test (CWE-190)
		t.Fatal("the distance between positions shows through")
	}
	if back, ok := tenantview.Unmask(c0543TenantA, tenantview.StreamPosition, s1); !ok || back != near {
		t.Fatalf("shown position does not lead back: %d %v", back, ok)
	}
	if shownServiceDependentRotation(store.ServiceDependentRotation{TenantID: c0543TenantB, ManifestCursorSequence: near}).ManifestCursorSequence == s1 {
		t.Fatal("two tenants see the same position")
	}
	if p1.ManifestCursorSequence != near {
		t.Fatal("the stored row was edited in place")
	}
	if shownServiceDependentRotation(store.ServiceDependentRotation{TenantID: c0543TenantA}).ManifestCursorSequence != 0 {
		t.Fatal("an unset position gained a value")
	}
}

// C0543, M0067: a renewal-failure alert written with the tenant's job reference
// (new events) and one written with the raw row (retained events) show the same
// job number in the field and the text, and the text is not masked twice.
func TestC0543RenewalAlertViewIsConsistentForReferenceAndRawShapes(t *testing.T) {
	const row = int64(5_000_077)
	ref, shown, ok := notify.RenewalJobRef(c0543TenantA, row)
	if !ok {
		t.Fatal("row cannot be referenced")
	}
	build := func(job int64, text int64) notificationResponse {
		alert := notify.Alert{Kind: notify.KindRenewalFailed, TenantID: c0543TenantA, RenewalJobID: job, RenewalAttempt: 3,
			Detail: "Failed." + notify.RenewalJobDetail(text, 3) + " Open the run."}
		raw, _ := json.Marshal(alert)
		return toNotificationResponse(store.NotificationOutboxRecord{ID: 9, TenantID: c0543TenantA, Payload: raw})
	}
	fresh, retained := build(ref, shown), build(row, row)
	if fresh.RenewalJobID != shown || retained.RenewalJobID != shown || fresh.Detail != retained.Detail ||
		!strings.Contains(fresh.Detail, "Failed host job "+itoa(shown)+", attempt 3.") {
		t.Fatalf("fresh %d %q, retained %d %q, want %d", fresh.RenewalJobID, fresh.Detail, retained.RenewalJobID, retained.Detail, shown)
	}
	if strings.Contains(fresh.Detail, "job "+itoa(row)+",") || strings.Contains(retained.Detail, "job "+itoa(row)+",") {
		t.Fatal("the raw row reached the view")
	}
}
