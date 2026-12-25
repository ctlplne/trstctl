// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// A scan recognizes a certificate of trstctl's own where it belongs, and only there.
func TestOwnCertificateIsRecognizedWhereItBelongs(t *testing.T) {
	f := newRenewalFleet(t)
	ctx, now := t.Context(), time.Now().UTC().Truncate(time.Microsecond)
	const here, elsewhere = "10.0.0.5:443", "10.0.0.9:443"
	const targetID = "0e0e0e0e-0000-4000-8000-000000000001"
	owner, err := f.st.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "web team"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: tenantA, Name: "web-1", Type: "nginx",
		Config: json.RawMessage(`{"verify_address":" 10.0.0.5:443 "}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	identity, err := f.st.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: "portal.test", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"deployment_target_id":"` + targetID + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "deployed"
	if err := f.st.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	fingerprint := func(id string) string {
		t.Helper()
		c, err := f.st.GetCertificate(ctx, tenantA, id)
		if err != nil {
			t.Fatal(err)
		}
		return c.Fingerprint
	}
	receipts := 0
	verified := func(certificate string) {
		t.Helper()
		receipts++
		at := now.Add(time.Duration(receipts) * time.Second)
		id := fmt.Sprintf("0f0f0f0f-0000-4000-8000-%012d", receipts)
		if err := f.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return f.st.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{ID: id, TenantID: tenantA, IdentityID: &identity.ID,
				Destination: "connector.deploy", Connector: "nginx", Target: "web-1", Fingerprint: certificate, Status: "verified", IdempotencyKey: id, CreatedAt: at, UpdatedAt: at})
		}); err != nil {
			t.Fatal(err)
		}
	}
	at := func(certificate, address string) store.OwnCertificate {
		t.Helper()
		own, err := f.st.OwnCertificateAt(ctx, tenantA, certificate, address, now)
		if err != nil {
			t.Fatal(err)
		}
		return own
	}
	month := 30 * 24 * time.Hour
	first := fingerprint(f.add(renewalCert{label: "first", name: "portal.test", source: "issued", key: "issue:1", start: now.Add(-20 * 24 * time.Hour), life: month}))
	verified(first)
	if own := at(first, here); own.IdentityID != identity.ID || own.RenewedByClient {
		t.Fatalf("the certificate in its place = %+v, want the identity that has it", own)
	}
	if own := at(first, elsewhere); own.IdentityID != "" || own.RenewedByClient {
		t.Fatalf("a copy at another address = %+v, want nothing: nobody renews it there", own)
	}

	// Ten of thirty days are left, and the endpoint renews by itself. With four left it is late.
	renewing := func(when time.Time) map[string]bool {
		t.Helper()
		out, err := f.st.CertificatesRenewing(ctx, tenantA, when)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if !renewing(now)[first] || renewing(now.Add(6 * 24 * time.Hour))[first] {
		t.Fatalf("renewing now %v and in six days %v, want only now", renewing(now), renewing(now.Add(6*24*time.Hour)))
	}

	second := fingerprint(f.add(renewalCert{label: "second", name: "portal.test", source: "issued", key: "issue:2", start: now, life: month}))
	verified(second)
	if own := at(first, here); own.IdentityID != "" {
		t.Fatalf("a certificate that the endpoint no longer serves = %+v, want nothing", own)
	}
	if own := at(second, here); own.IdentityID != identity.ID {
		t.Fatalf("its replacement = %+v, want the identity", own)
	}

	// A client that enrolled renews its certificate wherever it serves it, until it ends or is revoked.
	device := fingerprint(f.add(renewalCert{label: "device", name: "printer.test", key: "protocol-issue:est:1", protocol: "est", start: now.Add(-24 * time.Hour), life: month}))
	ended := fingerprint(f.add(renewalCert{label: "ended", name: "gone.test", key: "protocol-issue:est:2", protocol: "est", start: now.Add(-2 * month), life: month}))
	if own := at(device, elsewhere); !own.RenewedByClient {
		t.Fatalf("a certificate of an enrolled client = %+v, want that its client renews it", own)
	}
	if own := at(ended, elsewhere); own.IdentityID != "" || own.RenewedByClient {
		t.Fatalf("an ended certificate of a client = %+v, want nothing", own)
	}
	if err := f.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return f.st.SetCertificateRevokedTx(ctx, tx, tenantA, device, "keyCompromise", now)
	}); err != nil {
		t.Fatal(err)
	}
	if own := at(device, elsewhere); own.IdentityID != "" || own.RenewedByClient {
		t.Fatalf("a revoked certificate that a client still serves = %+v, want nothing", own)
	}
}

// A scan of a host's files recognizes the file that trstctl's own agent wrote, and only that file
// with that certificate on that host.
func TestOwnCertificateFileIsRecognizedAtItsPath(t *testing.T) {
	f := newRenewalFleet(t)
	ctx, now := t.Context(), time.Now().UTC().Truncate(time.Microsecond)
	const targetID = "0e0e0e0e-0000-4000-8000-000000000002"
	const web1, web2 = "44444444-4444-4444-8444-4444444444a1", "44444444-4444-4444-8444-4444444444a2"
	owner, err := f.st.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "web team"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: tenantA, Name: "web-1-site01", Type: "nginx",
		Config: json.RawMessage(`{"cert_path":"/etc/ssl/site01.pem","key_path":"/etc/ssl/site01.key","required_agent_id":"` + web1 + `"}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	identity, err := f.st.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: "site01.test", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"deployment_target_id":"` + targetID + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "deployed"
	if err := f.st.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	id := f.add(renewalCert{label: "site01", name: "site01.test", source: "issued", key: "issue:1", start: now.Add(-time.Hour), life: 30 * time.Minute})
	cert, err := f.st.GetCertificate(ctx, tenantA, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return f.st.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{ID: "0f0f0f0f-0000-4000-8000-000000000101", TenantID: tenantA, IdentityID: &identity.ID,
			Destination: "connector.deploy", Connector: "nginx", Target: "web-1-site01", Fingerprint: cert.Fingerprint, Status: "delivered",
			IdempotencyKey: "own-file", CreatedAt: now, UpdatedAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	at := func(agent, fingerprint, path string) string {
		t.Helper()
		got, err := f.st.OwnCertificateFileIdentity(ctx, tenantA, agent, fingerprint, path)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := at(web1, cert.Fingerprint, "/etc/ssl/site01.pem"); got != identity.ID {
		t.Fatalf("the certificate in its file = %q, want the identity %q", got, identity.ID)
	}
	if got := at(web1, cert.Fingerprint, "/tmp/copy.pem"); got != "" {
		t.Fatalf("a copy in another file = %q, want nothing", got)
	}
	if got := at(web1, strings.Repeat("e", 64), "/etc/ssl/site01.pem"); got != "" {
		t.Fatalf("another certificate in that file = %q, want nothing", got)
	}
	// The hosts of one kind share their paths, so this is what a copied key looks like.
	if got := at(web2, cert.Fingerprint, "/etc/ssl/site01.pem"); got != "" {
		t.Fatalf("a copy on another host = %q, want nothing", got)
	}
}
