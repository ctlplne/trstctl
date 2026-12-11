// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/objectstore/s3test"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A restored recording index can look complete while its archive is empty.
// Exercise the separate archive recovery through the operator's verify and
// playback routes with the original session and grants.
func TestServedHeldPAMRecordingNeedsItsArchiveAfterRestore(t *testing.T) {
	f := startGatewayFixture(t, gatewayFixtureOptions{})
	session := f.openSSH("restore-recording", 120)
	path := "/api/v1/access/sessions/" + session.ID
	command, stop := f.sshTunnel(session)
	defer stop()
	const marker = "archived-session-output"
	if output, err := command("echo " + marker).CombinedOutput(); err != nil || !bytes.Contains(output, []byte(marker)) {
		t.Fatalf("SSH session did not return its marker: %v", err)
	}
	src := f.h.servedHarness
	status, _ := secretsReqKey(t, src, http.MethodPost, path+"/terminate", f.operator,
		"dr-seal-recording", map[string]any{"reason": "recovery drill"})
	if status != http.StatusAccepted {
		t.Fatalf("terminate returned %d", status)
	}
	verify := func(h *servedHarness) api.PAMRecordingVerification {
		t.Helper()
		code, body := secretsReq(t, h, http.MethodGet, path+"/recording/verify", f.auditor, nil)
		var result api.PAMRecordingVerification
		if code != http.StatusOK || json.Unmarshal(body, &result) != nil {
			t.Fatalf("verify returned %d without a recording verdict", code)
		}
		return result
	}
	a201Await(t, "the source records the SSH output and its final chunk", func() bool {
		code, body := secretsReq(t, src, http.MethodGet, path+"/recording", f.requester, nil)
		var rec api.PAMRecording
		return code == http.StatusOK && json.Unmarshal(body, &rec) == nil && rec.Status == "sealed"
	})
	original := verify(src)
	if !original.Verified || original.Chunks < 1 {
		t.Fatal("source recording failed verification")
	}
	status, _ = secretsReqKey(t, src, http.MethodPost, path+"/recording/legal-hold", f.auditor,
		"dr-hold-recording", map[string]any{"reason": "keep this drill session"})
	if status != http.StatusOK {
		t.Fatalf("legal hold returned %d", status)
	}

	archive := s3test.NewServer(t)
	target := restoreServedAccessState(t, src, func(d *Deps) {
		d.PAM.Enabled = true
		d.AuditSigningKey = f.auditKey
		d.ArchiveObjectStore = archive.Open(t)
	})
	code, body := secretsReq(t, target, http.MethodGet, path+"/recording", f.requester, nil)
	var rec api.PAMRecording
	if code != http.StatusOK || json.Unmarshal(body, &rec) != nil || rec.Status != "sealed" || !rec.LegalHold {
		t.Fatalf("restored session index or legal hold missing, HTTP %d", code)
	}
	if v := verify(target); v.Verified || len(v.Problems) == 0 {
		t.Fatal("missing archive allowed verification")
	}
	var chunkNames []string
	for _, name := range f.objects.Keys() {
		if !strings.Contains(name, "/recordings/"+session.ID+"/") {
			continue
		}
		if strings.HasSuffix(name, "/manifest.json") {
			data, found := f.objects.Object(name)
			if !found {
				t.Fatal("held manifest disappeared during archive recovery")
			}
			archive.Seed(name, data)
		} else {
			chunkNames = append(chunkNames, name)
		}
	}
	if v := verify(target); v.Verified || len(v.Problems) == 0 {
		t.Fatal("a manifest without its chunks allowed verification")
	}
	for _, name := range chunkNames {
		data, found := f.objects.Object(name)
		if !found {
			t.Fatal("held chunk disappeared during archive recovery")
		}
		archive.Seed(name, data)
	}
	if v := verify(target); !v.Verified || v.Chunks != original.Chunks {
		t.Fatalf("restored archive verification failed: %v", v.Problems)
	}
	if code, _ := secretsReq(t, target, http.MethodGet, path+"/recording/frames", f.requester, nil); code != http.StatusForbidden {
		t.Fatalf("requester playback returned %d", code)
	}
	code, body = secretsReq(t, target, http.MethodGet, path+"/recording/frames?limit=1000", f.auditor, nil)
	var playback api.PAMRecordingFrames
	if code != http.StatusOK || json.Unmarshal(body, &playback) != nil || !strings.Contains(recordingOutput(t, playback.Frames), marker) {
		t.Fatalf("authorized playback lost the original SSH output, HTTP %d", code)
	}
	code, body = secretsReq(t, target, http.MethodGet, path+"/recording/export", f.auditor, nil)
	var exported api.PAMRecordingExport
	if code != http.StatusOK || json.Unmarshal(body, &exported) != nil || !strings.Contains(recordingOutput(t, exported.Frames), marker) {
		t.Fatalf("restored recording did not contain the original SSH output, HTTP %d", code)
	}
}

// Recover the paired event and independent SQL state into a new database and a
// fresh event store. Each journey reconnects its separately held provider or archive.
func restoreServedAccessState(t *testing.T, src *servedHarness, configure func(*Deps)) *servedHarness {
	t.Helper()
	ctx := t.Context()
	destination, err := store.Open(ctx, freshServerTestDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(destination.Close)
	if err := destination.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cut, err := src.log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{0x36}, 32)
	var history, sql bytes.Buffer
	if _, err := backup.WriteLogWithKeyThrough(ctx, src.log, &history, key, cut); err != nil {
		t.Fatal(err)
	}
	if _, err := backup.WritePostgresStateAtCutWithKey(ctx, src.store, &sql, cut, key, backup.PostgresStateIdentity{}); err != nil {
		t.Fatal(err)
	}
	authorizer, err := crypto.NewBackupRestoreAuthorizer(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authorizer.Destroy)
	return newServedHarnessWithOwnedStore(t, config.Protocols{}, []events.OpenOption{
		events.WithBackupRestoreAuthorizer(authorizer),
		events.WithHistoryRewriteCoordinator(store.NewHistoryRewriteCoordinator(destination)),
	}, destination, func(d *Deps) {
		if _, err := backup.RestoreLogWithKey(ctx, d.Log, &history, key); err != nil {
			t.Fatalf("restore event history: %v", err)
		}
		projector := projections.New(destination, projections.WithCanonicalEventSource(d.Log))
		if err := projector.Rebuild(ctx, d.Log); err != nil {
			t.Fatalf("rebuild session index: %v", err)
		}
		if _, err := backup.RestorePostgresStateWithKey(ctx, destination, &sql, key, backup.PostgresStateIdentity{}); err != nil {
			t.Fatalf("restore independent PostgreSQL state: %v", err)
		}
		if err := projector.Rebuild(ctx, d.Log); err != nil {
			t.Fatalf("rebuild the restored receivers: %v", err)
		}
		d.KEK = src.kek
		configure(d)
	})
}

func TestServedRestoredPostgresLeaseRevokesTheOriginalLogin(t *testing.T) {
	pgDSN, stop := startPAMPostgres(t)
	t.Cleanup(stop)
	seedPAMPostgresTable(t, pgDSN)
	adminRef := pamPostgresAdminFileRef(t, pgDSN)
	wire := func(d *Deps) {
		d.EnableSecretsAPI = true
		wirePAMPostgresProvider(d, adminRef, time.Hour)
	}
	src := newOperatingServedHarness(t, config.Protocols{}, wire)
	startServedExternalCADispatcher(t, src)
	owner := seedScopedTokenSubject(t, src.store, src.tenant, "dr-lease-operator", "secrets:read", "secrets:write")
	reader := seedScopedTokenSubject(t, src.store, src.tenant, "dr-lease-reader", "secrets:read")
	id, credential := issueG2Lease(t, src, owner, "dr-issue-original-lease", "pam-pg-provider", "readonly")
	assertPAMPostgresAccess(t, credential, pgDSN, true)
	parsed, err := url.Parse(credential)
	if err != nil || parsed.User == nil || parsed.User.Username() == "" {
		t.Fatal("issued PostgreSQL lease did not identify its login")
	}
	role := parsed.User.Username()
	target := restoreServedAccessState(t, src, wire)
	startServedExternalCADispatcher(t, target)
	path := "/api/v1/secrets/leases/" + id
	recovered, err := target.store.GetDynamicSecretLease(t.Context(), target.tenant, id)
	if err != nil || recovered.State != store.DynamicSecretLeaseActive {
		t.Fatalf("database lease after paired restore: state %q error %v", recovered.State, err)
	}
	if code, _ := secretsReq(t, target, http.MethodGet, path, owner, nil); code != http.StatusOK {
		t.Fatalf("restored lease metadata read returned %d", code)
	}
	code, _ := secretsReqKey(t, target, http.MethodPost, path+"/revoke", reader, "dr-refuse-revoke", map[string]any{})
	if code != http.StatusForbidden {
		t.Fatalf("read-only operator received %d for lease revocation", code)
	}
	assertPAMPostgresAccess(t, credential, pgDSN, true)
	code, _ = secretsReqKey(t, target, http.MethodPost, path+"/revoke", owner, "dr-revoke-original", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("restored operator received %d for lease revocation", code)
	}
	a201Await(t, "original PostgreSQL role is removed", func() bool {
		return !pamPostgresRoleExists(t, pgDSN, role)
	})
	assertPAMPostgresAccess(t, credential, pgDSN, false)
	code, body := secretsReq(t, target, http.MethodGet, path, owner, nil)
	var lease struct {
		State string `json:"state"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &lease) != nil || lease.State != "revoked" {
		t.Fatalf("restored lease did not report revocation after the target removed its role, HTTP %d", code)
	}
}
