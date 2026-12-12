// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// A catalog can describe what should exist. It cannot supply its own proof.
func FuzzApplicationCatalogWithoutReports(f *testing.F) {
	f.Add([]byte(`{"version":1,"tenant_id":"shop","application_id":"cart","source":"cmdb","revision":"2","observed_at":"2026-12-12T08:00:00Z","valid_until":"2026-12-12T09:00:00Z","complete":true,"services":[{"service":"api","environment":"production","owner_id":"team","certificates":[{"identity_id":"orders","direction":"replace"}]}]}`))
	f.Add([]byte(`{"complete":false,"complete":true}`))
	f.Add([]byte(`{"complete":false,"COMPLETE":true}`))
	f.Add([]byte(`{"services":[{"targets":[]}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var cat cbom.ApplicationCatalog
		if cbom.DecodeApplicationCatalog(raw, &cat) != nil {
			return
		}
		now := time.Date(2026, 12, 12, 8, 30, 0, 0, time.UTC)
		got, err := cbom.CompareApplication(now, cat, nil)
		if err == nil && (got.Covered != 0 || len(got.Gaps) == 0 || got.State == "verified" || got.State == "rolled_back") {
			t.Fatal("catalog alone established listener coverage")
		}
	})
}

func TestCBOMCompareApplicationPinnedKeysAndMissingService(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	marshal := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	key, err := jose.GenerateRSASigningKey("catalog-test")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := key.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	pinned := write("trusted.json", jwks)
	now := time.Now().UTC()
	cat := cbom.ApplicationCatalog{Version: 1, TenantID: "a", ApplicationID: "cart", Source: "test", Revision: "1", Complete: true, ObservedAt: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour),
		Services: []cbom.CatalogService{{OwnerID: "ops", Service: "orders", Environment: "prod", Certificates: []cbom.CatalogCertificate{{IdentityID: "one", Direction: "replace"}}}}}
	path := write("catalog.json", marshal(cat))
	call := func(code int, opts ...string) []byte {
		t.Helper()
		var out, stderr bytes.Buffer
		args := append([]string{"cbom", "compare-application", "--catalog", path, "--audit-jwks", pinned}, opts...)
		got := Run(context.Background(), args, Env{}, strings.NewReader(""), &out, &stderr)
		if got != code {
			t.Fatalf("got %d, want %d: %s %s", got, code, stderr.String(), out.String())
		}
		if code == 1 && out.Len() != 0 {
			t.Fatal("untrusted comparison reached stdout")
		}
		return out.Bytes()
	}
	if output := call(3); !bytes.Contains(output, []byte("missing_export")) {
		t.Fatalf("missing export: %s", output)
	}
	reading := cbom.ApplicationReading{Version: 1, IdentityID: "one", TenantID: "a", GeneratedAt: now}
	doc, err := cbom.NewApplicationBill("a").Document(cbom.CycloneDXMeta{SerialUUID: "3f2f1c1e-7c1a-5b7e-9a1d-3e2c1b0a9f8e", GeneratedAt: now}, "one", marshal(reading))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := jose.JSFTemplateFromJWKS(jwks)
	if err != nil {
		t.Fatal(err)
	}
	doc.Signature = &cbom.CycloneDXSignature{Algorithm: sig.Algorithm, KeyID: sig.KeyID, PublicKey: &cbom.CycloneDXSignatureKey{Kty: sig.PublicKey.Kty, N: sig.PublicKey.N, E: sig.PublicKey.E}}
	export := func() string {
		t.Helper()
		signed, err := key.SignArtifact(jose.ArtifactCBOMCycloneDX, marshal(doc))
		if err != nil {
			t.Fatal(err)
		}
		return write("report.json", marshal(map[string]any{"bom": doc, "signed_bom": signed, "public_jwks": json.RawMessage(jwks)}))
	}
	doc.Signature.Value, err = key.SignArtifact(jose.ArtifactCBOMCycloneDXJSF, marshal(doc))
	if err != nil {
		t.Fatal(err)
	}
	report := export()
	if output := call(3, "--export", report); !bytes.Contains(output, []byte("owner_unknown")) || !bytes.Contains(output, []byte("bom_sha256")) {
		t.Fatalf("signed unknowns: %s", output)
	}
	call(1, "--export", report, "--export", report)
	other, err := jose.GenerateRSASigningKey("catalog-test")
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := other.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	write("trusted.json", wrong)
	call(1, "--export", report)
	write("trusted.json", jwks)
	doc.Signature.Value = "broken"
	call(1, "--export", export())
	for _, bad := range []string{`{"version":2,` + string(marshal(cat))[1:], `{"complete":false,` + string(marshal(cat))[1:], `{"members":[],` + string(marshal(cat))[1:], strings.TrimSuffix(string(marshal(cat)), "}") + "} {}"} {
		write("catalog.json", []byte(bad))
		call(1)
	}
}
