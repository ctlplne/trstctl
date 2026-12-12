// SPDX-License-Identifier: BUSL-1.1
package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cbom/sourcescan"
	"trstctl.com/trstctl/internal/crypto"
)

func TestTraceApplicationOffline(t *testing.T) {
	root := t.TempDir()
	write := func(name string, content []byte) string {
		t.Helper()
		file := filepath.Join(root, name)
		if err := os.WriteFile(file, content, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	encode := func(x any) []byte {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	call := func(want int, args ...string) []byte {
		t.Helper()
		var stdout, stderr bytes.Buffer
		code := Run(t.Context(), args, Env{}, bytes.NewReader(nil), &stdout, &stderr)
		if code != want || (want != 0 && (stdout.Len() != 0 || stderr.Len() == 0)) {
			t.Fatalf("wanted %d, got %d: %s %s", want, code, stderr.String(), stdout.String())
		}
		return stdout.Bytes()
	}
	script := []byte("import hashlib\ndef bill(d): return hashlib.sha256(d).digest()\n")
	write("bill.py", script)
	write("unknown.go", []byte("package "))
	report := call(0, "cbom", "scan-source", root)
	source := write("source.cdx.json", report)
	stamp := time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)
	cert := cbom.CatalogCertificate{IdentityID: "id", ReviewID: "r1", Direction: "replace", Targets: []cbom.CatalogTarget{{TargetID: "east", Revision: "7"}}}
	cat := cbom.ApplicationCatalog{Version: 1, TenantID: "tenant", ApplicationID: "shop", Source: "registry", Revision: "5", Complete: true, ObservedAt: stamp, ValidUntil: stamp.Add(time.Hour), Services: []cbom.CatalogService{
		{Service: "other", Environment: "prod", OwnerID: "two"},
		{Service: "api", Environment: "prod", OwnerID: "one", Certificates: []cbom.CatalogCertificate{cert}},
	}}
	digest := func(data []byte) string { return "sha256:" + crypto.SHA256Hex(data) }
	image := digest([]byte("image"))
	build := map[string]any{"version": 1, "tenant_id": "tenant", "application_id": "shop", "environment": "prod", "service": "api", "built_at": stamp.Add(-time.Hour), "repository": "example/payments", "commit": strings.Repeat("a", 40), "image_digest": image, "source_report": digest(report), "inputs": []any{
		map[string]any{"file": "bill.py", "digest": digest(script), "library": "hashlib", "version": "3.13"},
		map[string]any{"library": "unused", "version": "2"},
	}}
	process := map[string]any{"version": 1, "tenant_id": "tenant", "application_id": "shop", "environment": "prod", "service": "api", "instances": []any{
		map[string]any{"identity_id": "id", "target_id": "east", "revision": "7", "address": "127.0.0.1:9000", "process": "worker:103", "image_digest": image, "observed_at": stamp},
	}}
	buildFile := write("build.json", encode(build))
	runtimeFile := write("processes.json", encode(process))
	args := []string{"cbom", "trace-application", "--catalog", write("catalog.json", encode(cat)), "--build", buildFile, "--runtime", runtimeFile, "--source-report", source}
	call(2, args[:len(args)-2]...)
	result := call(0, args...)
	var linked cbom.ApplicationCatalog
	if err := cbom.DecodeApplicationCatalog(result, &linked); err != nil || len(linked.Services) != 2 || linked.Services[0].Trace != nil {
		t.Fatalf("lost the original service list: %v", err)
	}
	tr := linked.Services[1].Trace
	if tr == nil || tr.SourceReport != digest(report) || tr.BuildRecord != digest(encode(build)) || tr.RuntimeRecord != digest(encode(process)) || len(tr.Calls) != 1 || tr.Calls[0].Line != 2 || tr.Calls[0].Digest != digest(script) || tr.Calls[0].Algorithm != "SHA256" || len(tr.Inputs) != 2 || len(tr.Skipped) != 1 || tr.Skipped[0].File != "unknown.go" || len(tr.Instances) != 1 {
		t.Fatalf("missing file evidence: %+v", tr)
	}
	args[3] = write("reviewed.json", result)
	call(1, args...)
	check := append(args, "--check")
	if !bytes.Contains(call(0, check...), []byte("match")) {
		t.Fatal("no comparison result")
	}
	// Go serializes an explicit RFC 3339 zero offset as Z on export.
	// The saved report still names the digest of the exact original input.
	offsetTime := bytes.Replace(encode(process), []byte("08:00:00Z"), []byte("08:00:00+00:00"), 1)
	if bytes.Equal(encode(process), offsetTime) {
		t.Fatal("missing timestamp")
	}
	write("processes.json", offsetTime)
	call(1, check...)
	offsetArgs := append([]string(nil), args...)
	offsetArgs[3] = filepath.Join(root, "catalog.json")
	offsetReport := call(0, offsetArgs...)
	offsetArgs[3] = write("offset.json", offsetReport)
	if !bytes.Contains(call(0, append(offsetArgs, "--check")...), []byte("match")) {
		t.Fatal("could not verify the original zero-offset record")
	}
	write("processes.json", encode(process))
	call(1, append(offsetArgs, "--check")...)
	write("processes.json", append(encode(process), '\n'))
	call(1, check...)
	write("processes.json", encode(process))
	tr.Calls[0].Line++
	write("reviewed.json", encode(linked))
	call(1, check...)
	args[3] = write("catalog.json", encode(cat))
	check[3] = args[3]
	call(1, check...)
	write("source.cdx.json", bytes.TrimSpace(report))
	call(1, args...)
	write("source.cdx.json", report)
	for _, key := range []string{"service", "environment", "tenant_id", "application_id", "version"} {
		old := process[key]
		process[key] = "wrong"
		write("processes.json", encode(process))
		call(1, args...)
		process[key] = old
	}
	write("processes.json", encode(process))
	for _, bad := range []string{`"VERSION":2,`, `"tenant_id":"tenant",`, `"extra":"ignored",`} {
		write("build.json", []byte("{"+bad+string(encode(build)[1:])))
		call(1, args...)
	}
	for _, invalid := range [][]byte{bytes.Replace(report, []byte("source_call"), []byte("example"), 1), bytes.Replace(report, []byte("parse_error"), []byte(""), 1), bytes.Replace(report, []byte("additionalContext"), []byte("other"), 1), bytes.Replace(report, []byte("trstctl:source:scope:v1"), []byte("unknown"), 1)} {
		build["source_report"] = digest(invalid)
		write("build.json", encode(build))
		write("source.cdx.json", invalid)
		call(1, args...)
	}
}

// Every accepted scan must retain the source identity through a review
// and an offline recheck, even when its file names need JSON escaping.
func FuzzApplicationSourceTraceRoundTrip(f *testing.F) {
	f.Add("orders.py", "billing-07", true)
	f.Add("folder/税 & totals.py", "worker-α", false)
	f.Add("folder/\xff.py", "worker", true)
	f.Add("~bytes~YWJj", "worker", false)
	f.Fuzz(func(t *testing.T, filename, process string, generated bool) {
		if len(filename) > 1024 || len(process) > 1024 {
			return
		}
		at := time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)
		digest := "sha256:" + strings.Repeat("b", 64)
		u := sourcescan.Use{File: filename, Line: 23, Language: "python", Algorithm: "SHA256", API: "hashlib.sha256", Library: "hashlib", Digest: digest, Generated: generated}
		doc, err := (sourcescan.Scope{Files: 1, Skipped: []sourcescan.SkippedFile{}}).CBOM([]sourcescan.Use{u}, "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d")
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := sourcescan.ReadSourceEvidence(doc)
		if err != nil {
			t.Fatal(err)
		}
		if len(evidence.Calls) != 1 || evidence.Calls[0].Generated != generated || evidence.SourceReport != "sha256:"+crypto.SHA256Hex(doc) {
			t.Fatal("source metadata drift")
		}
		cert := cbom.CatalogCertificate{IdentityID: "id", Direction: "replace", Targets: []cbom.CatalogTarget{{TargetID: "east", Revision: "1"}}}
		cat := cbom.ApplicationCatalog{Version: 1, TenantID: "tenant", ApplicationID: "shop", Source: "registry", Revision: "1", Complete: true, ObservedAt: at, ValidUntil: at.Add(time.Hour), Services: []cbom.CatalogService{{Service: "api", Environment: "test", OwnerID: "team", Certificates: []cbom.CatalogCertificate{cert}}}}
		build, err := json.Marshal(map[string]any{"version": 1, "tenant_id": "tenant", "application_id": "shop", "service": "api", "environment": "test", "built_at": at, "repository": "example/orders", "commit": strings.Repeat("a", 40), "image_digest": digest, "source_report": evidence.SourceReport, "inputs": []cbom.BuildInput{{Library: "hashlib", File: filename, Digest: digest, Version: "3.13"}}})
		if err != nil {
			t.Fatal(err)
		}
		runtime, err := json.Marshal(map[string]any{"version": 1, "tenant_id": "tenant", "application_id": "shop", "service": "api", "environment": "test", "instances": []cbom.RuntimeInstance{{IdentityID: "id", TargetID: "east", Revision: "1", Address: "example.test:443", ImageDigest: digest, ObservedAt: at, Process: process}}})
		if err != nil {
			t.Fatal(err)
		}
		linked, err := cat.WithTrace(evidence, build, runtime, false)
		if err != nil {
			return
		}
		if cat.Services[0].Trace != nil {
			t.Fatal("modified input")
		}
		encoded, err := json.Marshal(linked)
		if err != nil {
			t.Fatal(err)
		}
		var saved cbom.ApplicationCatalog
		if err := cbom.DecodeApplicationCatalog(encoded, &saved); err != nil {
			t.Fatal(err)
		}
		if _, err := saved.WithTrace(evidence, build, runtime, true); err != nil {
			t.Fatal(err)
		}
		if _, err := saved.WithTrace(evidence, append(build, ' '), runtime, true); err == nil {
			t.Fatal("accepted a different file")
		}
	})
}
