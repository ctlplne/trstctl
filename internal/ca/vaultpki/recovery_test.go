// SPDX-License-Identifier: BUSL-1.1

package vaultpki

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/ca"
)

func TestVaultRecoveryNeedsOneBoundAuditPair(t *testing.T) {
	h := "hmac-sha256:" + strings.Repeat("a", 64)
	dir := t.TempDir()
	r := RecoveryConfig{Directory: dir, Device: "file", AccessorHMAC: h}
	ref := SigningAuditReference("t", "one")
	row := func(kind string) map[string]any {
		entry := map[string]any{"type": kind, "time": "2026-12-18T01:00:00.000Z", "auth": map[string]any{"accessor": h, "policy_results": map[string]bool{"allowed": true}},
			"request": map[string]any{"id": "e6825251-6e12-4c28-a224-789215211556", "operation": "update", "path": "pki/sign/web", "mount_point": "pki/", "mount_type": "pki", "mount_accessor": "pki_abc", "client_token_accessor": h, "namespace": map[string]string{"id": "root"}, "headers": map[string][]string{"x-correlation-id": {ref}}, "data": map[string]string{"csr": h, "common_name": h, "alt_names": h, "ttl": h}}}
		if kind == "response" {
			entry["response"] = map[string]any{"mount_accessor": "pki_abc", "mount_type": "pki", "data": map[string]any{"serial_number": h, "certificate": h, "issuing_ca": h, "expiration": 2000000000}}
		}
		return entry
	}
	file := filepath.Join(dir, ref+".jsonl")
	encode := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	good := "01:0a\n" + encode(row("request")) + "\n" + encode(row("response")) + "\n"
	check := func(data string, ok bool) string {
		t.Helper()
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		match, err := r.Inspect("https://issuer.example", "pki", "web", ref)
		if ok != (err == nil) || ok && (len(match.Digest) != 64 || match.Outcome != "signed") {
			t.Fatalf("want allowed %t, got %v", ok, err)
		}
		return match.Digest
	}
	pin := check(good, true)
	for name, changed := range map[string]string{
		"missing response":      strings.Split(good, "\n")[0] + "\n" + encode(row("request")),
		"two responses":         good + encode(row("response")) + "\n",
		"wrong path":            strings.ReplaceAll(good, "pki/sign/web", "pki/sign/other"),
		"wrong caller":          strings.ReplaceAll(good, h, "hmac-sha256:"+strings.Repeat("b", 64)),
		"wrong reference":       strings.ReplaceAll(good, ref, SigningAuditReference("other", "one")),
		"mixed requests":        strings.Replace(good, "e6825251", "deadbeef", 1),
		"wrong namespace":       strings.ReplaceAll(good, "root", "vault-tenant"),
		"raw body":              strings.Replace(good, h, "untrusted text", 1),
		"error and certificate": strings.Replace(good, `"serial_number":`, `"error":"`+h+`","serial_number":`, 1),
		"duplicate":             strings.Replace(good, `"type":"request"`, `"type":"response","type":"request"`, 1),
		"other serial format":   strings.Replace(good, "01:0a", "../ca", 1),
	} {
		t.Run(name, func(t *testing.T) { check(changed, false) })
	}
	check(good, true)
	other, err := r.Inspect("https://other.example", "pki", "web", ref)
	if err == nil && other.Digest == pin {
		t.Error("recovery must pin the selected endpoint")
	}
	if _, err := r.Inspect("https://issuer.example", "pki", "web", "../"+ref); err == nil {
		t.Error("traversal allowed")
	}
	if err := os.Rename(file, file+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file+".saved", file); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Inspect("https://issuer.example", "pki", "web", ref); err == nil {
		t.Error("symlink allowed")
	}
}

func TestVaultRecoveryPrepareReceipt(t *testing.T) {
	ref := SigningAuditReference("demo", "one")
	hash := "hmac-sha256:" + strings.Repeat("3", 64)
	rid := "92b54fd3-0329-457a-ae32-c6596c549e2a"
	pair := func(kind string) string {
		r := map[string]any{
			"type": kind, "time": "2026-12-18T01:02:03Z", "auth": map[string]any{"accessor": hash, "display_name": "omit-this", "policy_results": map[string]any{"allowed": true}},
			"request": map[string]any{"id": rid, "operation": "update", "path": "team/pki/sign/orders", "mount_point": "team/pki/", "mount_type": "pki", "mount_accessor": "pki_1234", "client_token_accessor": hash, "namespace": map[string]string{"id": "root"}, "headers": map[string][]string{"x-correlation-id": {ref}, "extra": {"omit-this"}}, "data": map[string]string{"csr": hash, "common_name": hash, "alt_names": hash, "ttl": hash}}}
		if kind == "response" {
			r["response"] = map[string]any{"mount_accessor": "pki_1234", "mount_type": "pki", "data": map[string]any{"serial_number": hash, "issuing_ca": hash, "certificate": hash, "expiration": 2000000000, "ca_chain": []string{"omit-this"}}}
		}
		body, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(body) + "\n"
	}
	a, b := pair("request"), pair("response")
	dir := t.TempDir()
	p := AuditSnapshot{Directory: dir, Reference: ref, Mount: "team/pki", Role: "orders", AccessorHMAC: hash, Serial: "01:0a"}
	staged := filepath.Join(dir, ref+".jsonl")
	log := filepath.Join(t.TempDir(), "snapshot.jsonl")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(log, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string]string{
		"ambiguous": a + b + a + b, "missing": a, "backwards": b + a, "different id": a + strings.Replace(b, rid, "d"+rid[1:], 1),
		"raw result":      a + strings.Replace(b, "\"certificate\":\""+hash, "\"certificate\":\"omit-this", 1),
		"ambiguous field": a + strings.Replace(b, "\"type\":", "\"TYPE\":\"response\",\"type\":", 1),
		"broken":          a + b + "{\n", "truncated": a + strings.TrimSpace(b), "oversize": a + b + strings.Repeat(" ", (1<<20)+4) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			write(data)
			if err := p.Prepare(log); err == nil || strings.Contains(err.Error(), "omit-this") {
				t.Errorf("unsafe result %v", err)
			}
			if _, err := os.Lstat(staged); !os.IsNotExist(err) {
				t.Fatal("unexpected receipt")
			}
		})
	}
	write("{\"type\":\"request\",\"request\":{\"data\":{\"other\":123}}}\n" + a + b)
	if err := p.Prepare(log); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	receipt, err := root.ReadFile(ref + ".jsonl")
	if err != nil || strings.Contains(string(receipt), "omit-this") {
		t.Fatal("unexpected raw log data")
	}
	if fi, err := os.Stat(staged); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("insecure receipt permissions")
	}
	cfg := RecoveryConfig{Directory: dir, Device: "file", AccessorHMAC: hash}
	if _, err := cfg.Inspect("https://vault.test", p.Mount, p.Role, ref); err != nil {
		t.Fatal(err)
	}
	p.Serial = "ab:cd"
	if err := p.Prepare(log); err == nil {
		t.Fatal("overwrote an existing receipt")
	}
	after, err := root.ReadFile(ref + ".jsonl")
	if err != nil || string(after) != string(receipt) {
		t.Fatal("modified an existing receipt")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatal("left scratch data")
	}
}

func TestVaultRecoveryCannotSubmitOnMissingOrChangedEvidence(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no network activity permitted")
		w.WriteHeader(500)
	}))
	defer s.Close()
	cfg := Config{BaseURL: s.URL, Token: []byte("fixture"), Mount: "pki", Role: "web"}
	r := RecoveryConfig{Directory: t.TempDir(), Device: "file", AccessorHMAC: "hmac-sha256:" + strings.Repeat("a", 64)}
	_, err := r.Recover(context.Background(), cfg, s.Client(), ca.IssueRequest{TenantID: "tenant", ProviderIdempotencyKey: "key", DNSNames: []string{"app.example"}, CSR: []byte{1}, TTL: time.Hour}, strings.Repeat("f", 64))
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("unexpected %v", err)
	}
}

func TestVaultRefusalNeedsOnlyOneVerifiableError(t *testing.T) {
	h := "hmac-sha256:" + strings.Repeat("f", 64)
	ref := SigningAuditReference("one", "denial")
	record := func(kind string, allowed bool, cause string, fields map[string]any) string {
		a := auditLine{Type: kind, Time: time.Unix(1700000000, 0), Error: cause}
		a.Auth.Accessor = h
		a.Auth.Policy.Allowed = &allowed
		a.Request = auditRequest{ID: "ef82770e-69e8-45fd-a1a0-f105332c605e", Path: "pki/sign/orders", Mount: "pki/", Type: "pki", Accessor: "pki_test", Client: h, Operation: "update", Headers: map[string][]string{"x-correlation-id": {ref}}, Data: map[string]string{"csr": h, "common_name": h, "alt_names": h, "ttl": h}}
		a.Request.Namespace.ID = "root"
		data, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		if kind == "response" {
			var row map[string]any
			if err := json.Unmarshal(data, &row); err != nil {
				t.Fatal(err)
			}
			row["response"] = map[string]any{"mount_accessor": "pki_test", "mount_type": "pki", "data": fields}
			data, err = json.Marshal(row)
			if err != nil {
				t.Fatal(err)
			}
		}
		return string(data) + "\n"
	}
	check := func(allowed bool, cause string, fields map[string]any, want bool) {
		t.Helper()
		a := record("request", allowed, cause, nil)
		b := record("response", allowed, cause, fields)
		p := AuditSnapshot{Reference: ref, Mount: "pki", Role: "orders", AccessorHMAC: h, Refusal: true}
		output, err := p.extract(strings.NewReader(a + b))
		if (err == nil) != want {
			t.Fatalf("refusal accepted=%t, expected %t", err == nil, want)
		}
		if want {
			if proof, err := parseAuditPair(output, p.Mount, p.Role, p.Reference, h); err != nil || proof.Outcome != "refused" || proof.denied == allowed {
				t.Fatal("lost authorization evidence")
			}
		}
	}
	check(true, "", map[string]any{"error": h}, true)
	check(false, deniedByPolicy, map[string]any{"error": h}, true)
	check(true, deniedByPolicy, map[string]any{"error": h}, false)
	check(false, "", map[string]any{"error": h}, false)
	check(false, deniedByPolicy, map[string]any{"error": "permission denied"}, false)
	check(true, "", map[string]any{"error": h, "certificate": h}, false)
	check(true, "", map[string]any{"error": h, "unrecognized": h}, false)
	check(true, "", map[string]any{"error": h, "serial_number": nil}, false)
	check(true, "", map[string]any{"certificate": h}, false)
}
