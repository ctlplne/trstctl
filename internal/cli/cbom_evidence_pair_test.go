// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

func TestApplicationEvidencePair(t *testing.T) {
	root := t.TempDir()
	checked := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.OpenRoot(root)
	checked(t, err)
	defer func() { _ = dir.Close() }()
	marshal := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		checked(t, err)
		return b
	}
	write := func(t *testing.T, name string, b []byte) string {
		t.Helper()
		checked(t, dir.WriteFile(name, b, 0600))
		return filepath.Join(root, name)
	}
	key, err := jose.GenerateRSASigningKey("commerce")
	checked(t, err)
	jwks, err := key.PublicJWKS()
	checked(t, err)
	trusted := write(t, "pinned.json", jwks)
	now := time.Now().UTC().Add(-time.Minute)
	review := func(id, prior string, issue time.Time) cbom.ReviewedScope {
		c := cbom.ApplicationCatalog{Version: 1, TenantID: "t1", ApplicationID: "shop", Source: "inventory", Revision: id, ObservedAt: issue.Add(-time.Minute), ValidUntil: issue.Add(time.Hour), Complete: true, Services: []cbom.CatalogService{{Service: "checkout", Environment: "prod", OwnerID: "owner-" + id, Certificates: []cbom.CatalogCertificate{{IdentityID: "checkout-leaf", Direction: "replace"}}}}}
		raw := append(marshal(c), '\n')
		write(t, id+".json", raw)
		return cbom.ReviewedScope{Review: store.ApplicationCatalogReview{ReviewID: id, PreviousReviewID: prior, Reviewer: "operations", ReviewedAt: issue, CatalogSHA256: "sha256:" + crypto.SHA256Hex(raw)}, Catalog: c}
	}
	first := review("r1", "", now.Add(-3*time.Minute))
	second := review("r2", "r1", now.Add(-time.Minute))
	third := review("r3", "r2", now)
	sign := func(name string, at time.Time, selected cbom.ReviewedScope, prev *cbom.ReviewedScope, active, observed string) string {
		t.Helper()
		c := selected.Catalog
		leaf := cbom.ApplicationReading{Version: 1, TenantID: c.TenantID, IdentityID: "checkout-leaf", GeneratedAt: at, Owner: &cbom.ReadingOwner{ID: c.Services[0].OwnerID, Application: c.ApplicationID, Service: "checkout", Environment: "prod"}, Verification: &cbom.ApplicationVerification{AsOf: at, State: "open", Backends: []cbom.BackendVerification{{ReviewedBackend: cbom.ReviewedBackend{TargetID: "west", Revision: "cfg"}, State: "previous", ObservedFingerprint: observed}}}}
		readings := []cbom.ApplicationReading{leaf}
		comparison, err := cbom.CompareInventory(at, c, readings)
		checked(t, err)
		var prior cbom.ApplicationCatalog
		if prev != nil {
			prior = prev.Catalog
		}
		p := cbom.ApplicationProof{Version: 1, AsOf: at, Selected: selected, Previous: prev, ActiveReviewID: active, Changes: cbom.CatalogChanges(prior, c), Readings: readings, Comparison: comparison, Limits: []string{"stored_observations_only"}}
		doc, err := cbom.NewApplicationBill(c.TenantID).CoverageDocument(cbom.CycloneDXMeta{SerialUUID: "3f2f1c1e-7c1a-5b7e-9a1d-3e2c1b0a9f8e", GeneratedAt: at}, p)
		checked(t, err)
		template, err := jose.JSFTemplateFromJWKS(jwks)
		checked(t, err)
		doc.Signature = &cbom.CycloneDXSignature{Algorithm: template.Algorithm, KeyID: template.KeyID, PublicKey: &cbom.CycloneDXSignatureKey{Kty: template.PublicKey.Kty, N: template.PublicKey.N, E: template.PublicKey.E}}
		doc.Signature.Value, err = key.SignArtifact(jose.ArtifactCBOMCycloneDXJSF, marshal(doc))
		checked(t, err)
		signed, err := key.SignArtifact(jose.ArtifactCBOMCycloneDX, marshal(doc))
		checked(t, err)
		return write(t, name+".json", marshal(map[string]any{"bom": doc, "signed_bom": signed}))
	}
	base := sign("before", now.Add(-2*time.Minute), first, nil, "r1", "old")
	latest := sign("after", now, second, &first, "r2", "new")
	changed := sign("later", now.Add(time.Second), second, &first, "r2", "drift")
	oldList := sign("historical", now.Add(-30*time.Second), first, nil, "r2", "old")
	skipped := sign("skipped", now.Add(time.Second), third, &second, "r3", "late")
	path := func(id string) string { return filepath.Join(root, id+".json") }
	bundle := filepath.Join(root, "evidence.zip")
	run := func(t *testing.T, code int, id string, args ...string) []byte {
		t.Helper()
		var out, errors bytes.Buffer
		cmd := append([]string{"cbom", "verify-application", "--catalog", path(id), "--audit-jwks", trusted}, args...)
		got := Run(t.Context(), cmd, Env{}, strings.NewReader(""), &out, &errors)
		if got != code {
			t.Fatalf("got %d want %d: %s", got, code, errors.String())
		}
		if got == 1 && out.Len() != 0 {
			t.Fatal("invalid evidence returned a verdict")
		}
		return out.Bytes()
	}
	result := run(t, 3, "r2", "--export", latest, "--before-export", base, "--previous-catalog", path("r1"), "--bundle-out", bundle)
	var report struct {
		Before  *checkedApplication `json:"before"`
		Changes []struct {
			Identity      string `json:"identity_id"`
			Target        string `json:"target_id"`
			Before, After *cbom.BackendVerification
		} `json:"listener_changes"`
	}
	checked(t, json.Unmarshal(result, &report))
	if report.Before == nil || report.Before.ReviewID != "r1" || len(report.Changes) != 1 || report.Changes[0].Target != "west" || report.Changes[0].Identity != "checkout-leaf" || report.Changes[0].Before == nil || report.Changes[0].After == nil || report.Changes[0].Before.ObservedFingerprint != "old" || report.Changes[0].After.ObservedFingerprint != "new" {
		t.Fatal("lost the earlier report or listener history")
	}
	output := run(t, 3, "r2", "--bundle", bundle)
	if !bytes.Contains(output, []byte(`"previous_file_verified": true`)) || !bytes.Contains(output, []byte(`"listener_changes"`)) {
		t.Fatal("offline replay lost the previous list or readings")
	}
	original, err := dir.ReadFile("evidence.zip")
	checked(t, err)
	run(t, 1, "r2", "--export", latest, "--before-export", base, "--previous-catalog", path("r1"), "--bundle-out", bundle)
	retained, err := dir.ReadFile("evidence.zip")
	checked(t, err)
	if !bytes.Equal(original, retained) {
		t.Fatal("overwrote a retained archive")
	}
	run(t, 1, "r1", "--bundle", bundle)
	run(t, 1, "r2", "--export", latest, "--before-export", oldList, "--previous-catalog", path("r1"))
	run(t, 1, "r2", "--export", latest, "--before-export", changed)
	run(t, 1, "r2", "--export", latest, "--before-export", latest)
	run(t, 1, "r3", "--export", skipped, "--before-export", base, "--previous-catalog", path("r1"))
	run(t, 3, "r2", "--export", changed, "--before-export", latest)
	same := filepath.Join(root, "same-list.zip")
	run(t, 3, "r2", "--export", changed, "--before-export", latest, "--bundle-out", same)
	run(t, 3, "r2", "--bundle", same)
	// A previous list is an explicit assertion. When the two reports
	// cover one review, reject the current list passed off as its predecessor.
	run(t, 1, "r2", "--export", changed, "--before-export", latest, "--previous-catalog", path("r2"))
	run(t, 2, "r2", "--bundle", bundle, "--export", latest)
	run(t, 2, "r2", "--bundle-out", bundle, "--export", latest)
	run(t, 1, "r2", "--bundle", write(t, "truncated", original[:len(original)/2]))
	z, err := zip.OpenReader(bundle)
	checked(t, err)
	defer func() { _ = z.Close() }()
	if len(z.File) != 4 {
		t.Fatal("archive must contain exactly two signed reports and two original lists")
	}
	for _, f := range z.File {
		if strings.Contains(f.Name, "pinned") || f.Method != zip.Store {
			t.Fatal("do not archive a local trust decision or compress files")
		}
	}
	for _, fault := range []string{"duplicate", "missing", "changed-catalog", "changed-report", "extra"} {
		t.Run(fault, func(t *testing.T) {
			p, err := readApplicationArchive(bundle)
			checked(t, err)
			var buf bytes.Buffer
			out := zip.NewWriter(&buf)
			for name, data := range p.members() {
				if name == "before-catalog.json" {
					switch fault {
					case "duplicate":
						name = "after-catalog.json"
					case "missing":
						continue
					case "changed-catalog":
						*data = append(*data, ' ')
					}
				}
				if name == "after.json" && fault == "changed-report" {
					*data = p.before
				}
				w, err := out.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
				checked(t, err)
				_, err = w.Write(*data)
				checked(t, err)
			}
			if fault == "extra" {
				w, err := out.CreateHeader(&zip.FileHeader{Name: "extra.json", Method: zip.Store})
				checked(t, err)
				_, err = w.Write([]byte("{}"))
				checked(t, err)
			}
			checked(t, out.Close())
			run(t, 1, "r2", "--bundle", write(t, fault+".zip", buf.Bytes()))
		})
	}
}

func TestApplicationPairsShowAddedAndRemovedListenersSeparately(t *testing.T) {
	snapshot := func(id string, ids ...string) cbom.ApplicationReading {
		v := &cbom.ApplicationVerification{}
		for _, name := range ids {
			v.Backends = append(v.Backends, cbom.BackendVerification{ReviewedBackend: cbom.ReviewedBackend{TargetID: name}, State: "verified", ObservedFingerprint: "same"})
		}
		return cbom.ApplicationReading{IdentityID: id, Verification: v}
	}
	old := []cbom.ApplicationReading{snapshot("orders", "west", "east"), snapshot("checkout", "west")}
	current := []cbom.ApplicationReading{snapshot("orders", "east", "north"), snapshot("checkout", "west")}
	later := time.Now().UTC()
	current[1].Verification.Backends[0].CheckedAt = &later
	changes := changedListeners(old, current)
	if len(changes) != 2 || changes[0].IdentityID != "orders" || changes[0].TargetID != "north" || changes[0].Before != nil || changes[0].After == nil || changes[1].TargetID != "west" || changes[1].After != nil || changes[1].Before == nil {
		t.Fatal("listener additions, removals or unchanged services misreported")
	}
}
