// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestC0332IssuerCertificatesComeFromOneSetBasedRead: the certificates of an
// issuer's live identities are returned by one query, matched by owner and
// DNS SAN, and the row limit is honored.
func TestC0332IssuerCertificatesComeFromOneSetBasedRead(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	seedTwoTenants(t, st)
	owner, issuer, other := uuid(tenantA, 9001), uuid(tenantA, 9002), uuid(tenantA, 9003)
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		stmts := []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO owners (id, tenant_id, kind, name) VALUES ($1,$2,'Service','c0332')`, []any{owner, tenantA}},
			{`INSERT INTO issuers (id, tenant_id, kind, name, chain, public_key, internal) VALUES ($1,$2,'x509','c0332-ca',ARRAY['x']::text[],'p',true)`, []any{issuer, tenantA}},
			{`INSERT INTO issuers (id, tenant_id, kind, name, chain, public_key, internal) VALUES ($1,$2,'x509','c0332-other',ARRAY['x']::text[],'p',true)`, []any{other, tenantA}},
			{`INSERT INTO identities (id, tenant_id, kind, name, owner_id, issuer_id, status) VALUES ($1,$2,'x509','live.example',$3,$4,'issued')`, []any{uuid(tenantA, 9010), tenantA, owner, issuer}},
			{`INSERT INTO identities (id, tenant_id, kind, name, owner_id, issuer_id, status) VALUES ($1,$2,'x509','gone.example',$3,$4,'revoked')`, []any{uuid(tenantA, 9011), tenantA, owner, issuer}},
			{`INSERT INTO identities (id, tenant_id, kind, name, owner_id, issuer_id, status) VALUES ($1,$2,'x509','foreign.example',$3,$4,'issued')`, []any{uuid(tenantA, 9012), tenantA, owner, other}},
			{`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, fingerprint, source, status) VALUES ($1,$2,$3,'live','{live.example}','f-live','issued','active')`, []any{uuid(tenantA, 9020), tenantA, owner}},
			{`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, fingerprint, source, status) VALUES ($1,$2,$3,'gone','{gone.example}','f-gone','issued','active')`, []any{uuid(tenantA, 9021), tenantA, owner}},
			{`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, fingerprint, source, status) VALUES ($1,$2,$3,'foreign','{foreign.example}','f-foreign','issued','active')`, []any{uuid(tenantA, 9022), tenantA, owner}},
			{`INSERT INTO certificates (id, tenant_id, owner_id, subject, sans, fingerprint, source, status) VALUES ($1,$2,$3,'old','{live.example}','f-old','issued','revoked')`, []any{uuid(tenantA, 9023), tenantA, owner}},
		}
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s.sql, s.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListActiveIssuedCertificatesForIssuerIdentities(ctx, tenantA, issuer, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Fingerprint != "f-live" {
		t.Fatalf("want only the live identity's active certificate, got %d: %+v", len(got), got)
	}
	if capped, err := st.ListActiveIssuedCertificatesForIssuerIdentities(ctx, tenantA, issuer, 1); err != nil || len(capped) != 1 {
		t.Fatalf("limit not honored: %v %d", err, len(capped))
	}
	if cross, err := st.ListActiveIssuedCertificatesForIssuerIdentities(ctx, tenantB, issuer, 100); err != nil || len(cross) != 0 {
		t.Fatalf("another tenant read the issuer's certificates: %v %d", err, len(cross))
	}
}
