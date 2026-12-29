// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/notify"
)

// A key that a host agent installed and that somebody deletes is reported on the
// next heartbeat, told to the owner, shown beside the certificate, and put back
// with one request. A handed-over file is watched no more.
func TestDeletedKeyIsReportedToldAndPutBack(t *testing.T) {
	host := newHealingHost(t, "changed-files.test", "720h", nil)
	ctx := t.Context()
	fingerprint := host.issueFirst()
	// The agent records the path as the host resolves it.
	root, err := filepath.EvalSymlinks(host.root)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "listener.key")
	watch := host.state.Files()
	token := seedScopedToken(t, host.store, host.tenant, "identities:read", "identities:write", "certs:read", "connectors:read", "connectors:write")

	beat := func() *transport.HeartbeatResponse {
		t.Helper()
		watch.Check()
		resp, err := host.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: host.agent, Version: "heal", Status: "active", ManagedFiles: watch.Report()})
		if err != nil {
			t.Fatal(err)
		}
		watch.Release(resp.ReleaseFiles)
		return resp
	}
	type change struct {
		ID, Path, Difference, Consequence, Status string
		CertificateID                             string `json:"certificate_id"`
		PutBack                                   string `json:"put_back"`
	}
	open := func() []change {
		t.Helper()
		code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/hosts/file-changes", token, nil)
		var list struct{ Items []change }
		if code != http.StatusOK || json.Unmarshal(body, &list) != nil {
			t.Fatalf("list changes = %d %s", code, body)
		}
		return list.Items
	}

	beat()
	if got := open(); len(got) != 0 {
		t.Fatalf("changes after the delivery: %+v", got)
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	beat()
	beat()
	got := open()
	if len(got) != 1 || got[0].Path != keyPath || got[0].PutBack != "same_certificate" || got[0].CertificateID == "" || !strings.Contains(got[0].Difference, "gone") {
		t.Fatalf("changes = %+v", got)
	}
	var alerts int
	var detail string
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), coalesce(max(convert_from(payload, 'UTF8')::jsonb ->> 'detail'), '') FROM outbox
			 WHERE tenant_id = $1 AND destination = $2 AND idempotency_key LIKE 'host-files:%'`, host.tenant, notify.DestinationDrift).Scan(&alerts, &detail)
	}); err != nil {
		t.Fatal(err)
	}
	if alerts != 1 || !strings.Contains(detail, keyPath) || !strings.Contains(detail, "reload or restart") {
		t.Fatalf("alerts = %d, detail = %q", alerts, detail)
	}
	code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/certificates/"+got[0].CertificateID, token, nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"now":"files_changed"`) {
		t.Fatalf("certificate = %d %s, want its destination files_changed", code, body)
	}

	code, body = secretsReqKey(t, host.servedHarness, http.MethodPost, "/api/v1/hosts/file-changes/"+got[0].ID+"/put-back", token, "put-back-1", nil)
	if code != http.StatusAccepted {
		t.Fatalf("put back = %d %s", code, body)
	}
	host.pass("put the files back")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("the key is not back: %v", err)
	}
	if served := host.served(); served != fingerprint {
		t.Fatalf("the listener serves %s, want the same certificate %s", served, fingerprint)
	}
	beat()
	if got := open(); len(got) != 0 {
		t.Fatalf("changes after putting back: %+v", got)
	}

	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	beat()
	got = open()
	if len(got) != 1 {
		t.Fatalf("changes = %+v", got)
	}
	code, body = secretsReqKey(t, host.servedHarness, http.MethodPost, "/api/v1/hosts/file-changes/"+got[0].ID+"/release", token, "release-1", nil)
	if code != http.StatusOK {
		t.Fatalf("release = %d %s", code, body)
	}
	if resp := beat(); len(resp.ReleaseFiles) != 1 || resp.ReleaseFiles[0].Path != keyPath {
		t.Fatalf("heartbeat answer = %+v, want the handed-over file", resp.ReleaseFiles)
	}
	if beat(); len(watch.Report().Changed) != 0 || len(open()) != 0 {
		t.Fatalf("a handed-over file is still reported: %+v", watch.Report())
	}
}

// Where the host no longer holds the key, putting the files back asks for a new key and
// certificate.
func TestHostFilesArePutBackByRenewalWhereTheKeyIsGone(t *testing.T) {
	host := newHealingHost(t, "changed-files-renewal.test", "720h", nil)
	ctx := t.Context()
	fingerprint := host.issueFirst()
	root, err := filepath.EvalSymlinks(host.root)
	if err != nil {
		t.Fatal(err)
	}
	watch := host.state.Files()
	token := seedScopedToken(t, host.store, host.tenant, "identities:read", "identities:write", "certs:read", "certs:issue", "connectors:read", "connectors:write")
	// The host's retained copy of the delivery is lost, then the key. The store's own
	// sealing key stays.
	entries, err := os.ReadDir(host.rollbackDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() == "sealing.key" {
			continue
		}
		if err := os.RemoveAll(filepath.Join(host.rollbackDir, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(root, "listener.key")); err != nil {
		t.Fatal(err)
	}
	watch.Check()
	if _, err := host.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: host.agent, Version: "heal", Status: "active", ManagedFiles: watch.Report()}); err != nil {
		t.Fatal(err)
	}
	code, body := secretsReq(t, host.servedHarness, http.MethodGet, "/api/v1/hosts/file-changes", token, nil)
	var list struct {
		Items []struct {
			ID      string
			PutBack string `json:"put_back"`
		}
	}
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 1 || list.Items[0].PutBack != "new_key" {
		t.Fatalf("changes = %d %s", code, body)
	}
	before := host.hostJobs()
	code, body = secretsReqKey(t, host.servedHarness, http.MethodPost, "/api/v1/hosts/file-changes/"+list.Items[0].ID+"/put-back", token, "put-back-new-key", nil)
	if code != http.StatusAccepted {
		t.Fatalf("put back = %d %s", code, body)
	}
	host.awaitHostJob("renewal", before)
	host.healed("new key and certificate", fingerprint)
	if _, err := os.Stat(filepath.Join(root, "listener.key")); err != nil {
		t.Fatalf("the key is not back: %v", err)
	}
}
