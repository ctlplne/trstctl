// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A certificate that only a scan knows is moved, and the next scan calls it replaced. After the
// host has put it back it is the current one again, also after another scan, and it can move a
// second time.
func TestServedAFoundSiteThatWasTakenBackCanMoveAgain(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew, "connector.rollback"}, withIsolatedTenant)
	ctx := t.Context()
	registeredRoleAgentID(t, h)
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "found-operator", "identities:read", "identities:write", "certs:issue", "certs:read",
		"connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read", "discovery:read", "lifecycle:read", "issuers:read", "secrets:read")
	seq := 0
	call := func(method, path string, input any, want int, out any) {
		t.Helper()
		seq++
		status, body := secretsReqKey(t, h.servedHarness, method, path, operator, "found-back-"+strconv.Itoa(seq), input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		if out != nil {
			if err := json.Unmarshal(body, out); err != nil {
				t.Fatalf("decode %s: %v", body, err)
			}
		}
	}
	const name, certPath, keyPath = "files.corp.test", "/srv/tls/files.crt", "/srv/tls/files.key"
	issue := func() (certinfo.Info, []byte) {
		t.Helper()
		key, err := crypto.GenerateHostSubjectKey(name, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		issued, err := h.srv.issueLeafWithValidity(ctx, key.CSRDER, 24*time.Hour, crypto.LeafProfile{ClampTTLToIssuer: true})
		if err != nil {
			t.Fatal(err)
		}
		info, err := certinfo.Inspect(issued.DER)
		if err != nil {
			t.Fatal(err)
		}
		return info, issued.DER
	}
	old, oldDER := issue()
	// scan reports what the certificate file holds now.
	scan := func(info certinfo.Info) {
		t.Helper()
		finding := transport.InventoryFinding{Kind: "x509_certificate", Ref: certPath, Provenance: "filesystem:" + certPath,
			Fingerprint: info.SHA256Fingerprint, Metadata: map[string]string{"subject": info.Subject, "issuer": info.Issuer, "serial": info.SerialNumber,
				"key_algorithm": info.KeyAlgorithm, "not_after": info.NotAfter.Format(time.RFC3339), discovery.MetadataSPKI: info.SPKISHA256,
				"sans": `["` + name + `"]`, "is_ca": "false"}}
		if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: discovery.SourceFilesystem,
			Findings: []transport.InventoryFinding{finding}, FilesystemScope: strings.Repeat("a", 64)}); err != nil || out.Recorded != 1 {
			t.Fatalf("scan: %+v %v", out, err)
		}
	}
	scan(old)
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: discovery.SourcePrivateKey, Findings: []transport.InventoryFinding{{
		Kind: discovery.FindingKindPrivateKey, Ref: keyPath, Provenance: "private-key:" + keyPath, Fingerprint: old.SPKISHA256,
		Metadata: map[string]string{"material_class": "private-key", "key_algorithm": "ECDSA"}}}}); err != nil || out.Recorded != 1 {
		t.Fatalf("key scan: %+v %v", out, err)
	}
	status := func(fingerprint string) string {
		t.Helper()
		certificate, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		return certificate.Status
	}
	var owner struct {
		ID string `json:"id"`
	}
	call(http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "files"}, http.StatusCreated, &owner)
	move := map[string]any{"issuer": old.Issuer, "to_issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"},
		"owner_id": owner.ID, "connector": "nginx", "reason": "one estate"}
	type review struct {
		Movable int    `json:"movable"`
		Digest  string `json:"digest"`
	}
	reviewMove := func() review {
		t.Helper()
		var list struct {
			Items []struct {
				Key  string `json:"key"`
				Kind string `json:"kind"`
			} `json:"items"`
		}
		call(http.MethodGet, "/api/v1/lifecycle/issuer-moves/sites?issuer="+url.QueryEscape(old.Issuer), nil, http.StatusOK, &list)
		delete(move, "sites")
		for _, site := range list.Items {
			if site.Kind != "cannot_move" {
				move["sites"] = []map[string]any{{"key": site.Key, "confirmed": true, "verify_address": "127.0.0.1:1443"}}
			}
		}
		delete(move, "preview_digest")
		var out review
		call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", move, http.StatusOK, &out)
		return out
	}
	reviewed := reviewMove()
	if reviewed.Movable != 1 {
		t.Fatalf("movable: %+v", reviewed)
	}
	move["preview_digest"] = reviewed.Digest
	var moved struct {
		ID    string `json:"id"`
		Sites []struct {
			State string `json:"state"`
		} `json:"sites"`
	}
	call(http.MethodPost, "/api/v1/lifecycle/issuer-moves", move, http.StatusCreated, &moved)
	for {
		dispatched, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
		if err != nil {
			t.Fatalf("dispatch: %v", err)
		}
		if !dispatched {
			break
		}
	}
	claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 1, LeaseSeconds: 300})
	if err != nil || len(claimed.Jobs) != 1 {
		t.Fatalf("claimed %+v: %v", claimed, err)
	}
	job := claimed.Jobs[0]
	key, err := crypto.GenerateHostSubjectKey(name, []string{name})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
	key.Destroy()
	if err != nil {
		t.Fatal(err)
	}
	detail, digest := simulatedHostVerification(t, h, job, signed.Fingerprint, transport.JobOutcomeVerified)
	identity := h.identity.Identity()
	report, err := transport.SignedReportWithAdoption(identity, identity.TenantID(), identity.CommonName(), job.JobID, job.Attempt,
		transport.JobOutcomeVerified, detail, digest, signed.Fingerprint,
		custody.Record{Origin: custody.OriginHostAgent, Storage: custody.StorageFile, Exportable: custody.Exportable, GeneratedBy: identity.CommonName()},
		old.SHA256Fingerprint, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: oldDER}), time.Now().UTC().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := h.client.ReportJobResult(ctx, report); err != nil || !result.Accepted {
		t.Fatalf("report: %+v %v", result, err)
	}
	fresh, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, signed.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	info, ok := certinfo.Info{}, false
	if parsed, err := certinfo.Inspect(fresh.CertificateDER); err == nil {
		info, ok = parsed, true
	}
	if !ok {
		t.Fatal("the new certificate has no bytes")
	}
	scan(info)
	if got := status(old.SHA256Fingerprint); got != "superseded" {
		t.Fatalf("after the move and a scan the old certificate is %s", got)
	}

	call(http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+moved.ID+"/rollback", map[string]any{"reason": "a client does not trust it"}, http.StatusOK, nil)
	restores, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{"connector.rollback"}, Limit: 1, LeaseSeconds: 300})
	if err != nil || len(restores.Jobs) != 1 {
		t.Fatalf("claimed %+v restores: %v", restores, err)
	}
	done, err := transport.SignedReport(identity, identity.TenantID(), identity.CommonName(), restores.Jobs[0].JobID, restores.Jobs[0].Attempt,
		transport.JobOutcomeExecuted, "", "", time.Now().UTC().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := h.client.ReportJobResult(ctx, done); err != nil || !result.Accepted {
		t.Fatalf("report restore: %+v %v", result, err)
	}
	for _, step := range []string{"the restore", "the next scan"} {
		if step == "the next scan" {
			scan(old)
		}
		if got, taken := status(old.SHA256Fingerprint), status(signed.Fingerprint); got != "active" || taken != "superseded" {
			t.Fatalf("after %s the served certificate is %s and the one taken back is %s", step, got, taken)
		}
	}
	sameAfterRebuild(t, h.srv, h.store, h.log, h.tenant)
	if again := reviewMove(); again.Movable != 1 {
		t.Fatalf("the site cannot move again: %+v", again)
	}
}
