// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// Exercise the real endpoints and use an independent key source. A 1.7
// envelope must keep both signatures and the exact certificate key links.
func servedCycloneDX17(t *testing.T, h *servedHarness, tok, path string, pin []byte, certs int) []byte {
	t.Helper()
	join := "?"
	if strings.Contains(path, "?") {
		join = "&"
	}
	code, raw := secretsReq(t, h, http.MethodGet, path+join+"spec_version=1.7", tok, nil)
	var export struct {
		Spec   string          `json:"spec_version"`
		BOM    json.RawMessage `json:"bom"`
		Signed string          `json:"signed_bom"`
	}
	if code != 200 || json.Unmarshal(raw, &export) != nil || export.Spec != "1.7" {
		t.Fatalf("1.7 export HTTP %d, version %q", code, export.Spec)
	}
	keys, err := jose.ParseJWKSet(pin)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := keys.VerifyArtifact(export.Signed, jose.ArtifactCBOMCycloneDX)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.VerifyJSF(export.BOM); err != nil {
		t.Fatal(err)
	}
	var doc cbom.CycloneDXBOM
	var signedDoc, enclosed any
	if json.Unmarshal(signed, &doc) != nil || doc.SpecVersion != "1.7" || json.Unmarshal(signed, &signedDoc) != nil || json.Unmarshal(export.BOM, &enclosed) != nil || !reflect.DeepEqual(signedDoc, enclosed) {
		t.Fatal("1.7 signature and carried document disagree")
	}
	refs := map[string]bool{}
	for _, c := range doc.Components {
		refs[c.BOMRef] = true
	}
	found := 0
	for _, c := range doc.Components {
		if c.CryptoProperties == nil || c.CryptoProperties.CertificateProperties == nil {
			continue
		}
		if !strings.HasPrefix(c.BOMRef, "certificate:") {
			supplier := false
			for _, p := range c.Properties {
				if p.Name == "trstctl:asset_kind" && p.Value == "imported-certificate" {
					supplier = true
				}
			}
			if !supplier {
				t.Fatal("unmarked certificate assertion")
			}
			continue
		}
		found++
		props := c.CryptoProperties.CertificateProperties
		if len(props.Related) == 0 || props.SubjectPublicKeyRef != "" || props.SerialNumber == "" || len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-256" || "certificate:"+c.Hashes[0].Content != c.BOMRef {
			t.Fatal("incomplete native 1.7 certificate fields")
		}
		for _, rel := range props.Related {
			if rel.Type != "publicKey" || !refs[rel.Ref] {
				t.Fatal("missing public key link")
			}
		}
	}
	if found != certs {
		t.Fatalf("got %d certificates, want %d", found, certs)
	}
	return raw
}

func TestServedCBOMExchangeProducerAndRepeat(t *testing.T) {
	signer, err := jose.GenerateRSASigningKey("cbom-exchange")
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.AuditSigningKey = signer })
	tok := seedScopedToken(t, h.store, h.tenant, "discovery:write", "discovery:read", "risk:read", "audit:read", "certs:read")
	code, pin := secretsReq(t, h, http.MethodGet, "/api/v1/audit/verification-keys", tok, nil)
	if code != 200 {
		t.Fatalf("key lookup HTTP %d", code)
	}
	const exportPath = "/api/v1/cbom/export/cyclonedx"
	for _, q := range []string{"1.8", "", "1.6&spec_version=1.7"} {
		if code, _ := secretsReq(t, h, http.MethodGet, exportPath+"?spec_version="+q, tok, nil); code != 400 {
			t.Fatalf("unexpected version %q returned HTTP %d", q, code)
		}
	}
	const file = "../cbom/testdata/cyclonedx/producer-1.7.json"
	input, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	args := []string{"cbom", "inspect-import", "--source", "vendor:payments", "-f", file}
	var preview api.CBOMImportResponse
	if cli.Run(t.Context(), args, cli.Env{}, bytes.NewReader(nil), &stdout, &stderr) != 0 || json.Unmarshal(stdout.Bytes(), &preview) != nil || preview.Findings != 4 || preview.Review.Total < 1 {
		t.Fatalf("offline preview: %s", stderr.String())
	}
	send := func(source, key string, raw []byte, want int) api.CBOMImportResponse {
		t.Helper()
		// Send the original input through the CLI. Marshaling RawMessage in
		// the JSON test helper would compact it and change the input digest.
		transport := h.ts.Client().Transport
		var status int
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			resp, err := transport.RoundTrip(req)
			if err == nil {
				status = resp.StatusCode
			}
			return resp, err
		})}
		env := cli.Env{Server: h.ts.URL, Token: tok, Tenant: h.tenant, HTTPClient: client, IdempotencyKey: key}
		var out, diag bytes.Buffer
		exit := cli.Run(t.Context(), []string{"cbom", "import", "--source", source, "-f", "-"}, env, bytes.NewReader(raw), &out, &diag)
		var result api.CBOMImportResponse
		if exit != 0 || status != want || json.Unmarshal(out.Bytes(), &result) != nil {
			t.Fatalf("import exit %d HTTP %d expected %d", exit, status, want)
		}
		return result
	}
	first := send("vendor:payments", "exchange-first", input, 201)
	repeat := send("vendor:payments", "exchange-second", input, 200)
	if first.Replayed || !repeat.Replayed || len(first.AssetIDs) != 4 || len(first.CertificateIDs) != 1 || !reflect.DeepEqual(repeat.AssetIDs, first.AssetIDs) || !reflect.DeepEqual(repeat.CertificateIDs, first.CertificateIDs) || !reflect.DeepEqual(first.Review, preview.Review) || !reflect.DeepEqual(first.Review, repeat.Review) {
		t.Fatalf("unexpected receipt or replay, %d assets %d certificates, %d/%d changes", len(first.AssetIDs), len(first.CertificateIDs), preview.Review.Total, first.Review.Total)
	}
	// A supplier assertion alone cannot turn into a verified certificate.
	export := servedCycloneDX17(t, h, tok, exportPath, pin, 0)
	var envelope struct {
		BOM json.RawMessage `json:"bom"`
	}
	if err := json.Unmarshal(export, &envelope); err != nil {
		t.Fatal(err)
	}
	assertSupplierLinks(t, envelope.BOM)
	reader := seedScopedToken(t, h.store, h.tenant, "risk:read")
	readStatus, limited := secretsReq(t, h, http.MethodGet, exportPath+"?spec_version=1.7", reader, nil)
	if readStatus != http.StatusOK || bytes.Contains(limited, []byte("CN=payments.example")) || bytes.Contains(limited, []byte(strings.Repeat("a1", 32))) {
		t.Fatalf("certificate details require certificate read permission, HTTP %d", readStatus)
	}
	imported := send("vendor:copy", "exchange-copy", envelope.BOM, 201)
	repeated := send("vendor:copy", "exchange-copy-again", envelope.BOM, 200)
	if !reflect.DeepEqual(imported.CertificateIDs, first.CertificateIDs) || len(imported.AssetIDs) != len(first.AssetIDs) || imported.Findings != first.Findings || !repeated.Replayed || !reflect.DeepEqual(imported.AssetIDs, repeated.AssetIDs) {
		t.Fatal("second import lost or duplicated inventory")
	}
	t.Logf("original findings %d, copies %d, source review entries %d, copy review entries %d", first.Findings, imported.Findings, first.Review.Total, imported.Review.Total)
}

func assertSupplierLinks(t *testing.T, raw []byte) {
	t.Helper()
	copyBOM, err := cbom.ParseCycloneDXImport(raw, "vendor:copy", cbom.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	counts := map[cbom.AssetKind]int{}
	for _, f := range copyBOM.Findings {
		counts[f.Kind]++
		switch f.Kind {
		case cbom.AssetImportedCertificate:
			if f.Certificate == nil || f.Certificate.Fingerprint != strings.Repeat("a1", 32) ||
				f.Certificate.Serial != "0291" || f.Certificate.Subject != "CN=payments.example" || f.Certificate.Issuer != "CN=Example" ||
				f.Certificate.NotAfter == nil || f.Certificate.NotAfter.Year() != 2030 || f.Algorithm != "RSA" || f.KeyBits != 2048 {
				t.Error("certificate identity, validity or public key lost")
			}
		case cbom.AssetImportedKey:
			if f.Algorithm != "RSA" || f.KeyBits != 2048 {
				t.Error("missing key to algorithm link")
			}
		case cbom.AssetImportedAlgorithm:
			if f.Library != "openssl 3.0.13" || f.Algorithm != "RSA" || f.KeyBits != 2048 {
				t.Error("missing algorithm to library link")
			}
		case cbom.AssetImportedLibrary:
			if f.Library != "openssl 3.0.13" {
				t.Error("library version lost")
			}
		default:
			t.Fatal("unexpected type", f.Kind)
		}
	}
	for _, kind := range []cbom.AssetKind{cbom.AssetImportedLibrary, cbom.AssetImportedAlgorithm, cbom.AssetImportedKey, cbom.AssetImportedCertificate} {
		if counts[kind] != 1 {
			t.Errorf("%s count %d, expected exactly one", kind, counts[kind])
		}
	}
}
