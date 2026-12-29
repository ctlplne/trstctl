// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
)

type syncBuffer struct {
	mu  sync.Mutex
	out bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.out.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.out.String()
}

func (b *syncBuffer) lines() *bytes.Reader {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.NewReader(bytes.Clone(b.out.Bytes()))
}

// An older release that is started after this one reads again what lies behind
// the checkpoint, and an approval by one person or the revocation of a CA
// certificate for an outside key would stop the organization there. An ordered
// stop leaves nothing behind the checkpoint and says up to which record.
func TestServedStopCompletesTheReadModel(t *testing.T) {
	logged := &syncBuffer{}
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()}, func(d *Deps) {
		d.HierarchyRevocationBaseURL = "https://status.example.test"
		d.Logger = slog.New(slog.NewJSONHandler(logged, nil))
	})
	registerServedTenant(t, h, "stopping tenant")
	ctx := context.Background()

	approveOwnRequestAlone(t, h)
	revokeSignedOutsideCA(t, h)

	before, err := h.store.ProjectionCheckpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	head, err := h.log.LastSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before >= head {
		t.Fatalf("checkpoint %d of %d leaves nothing for the stop to do", before, head)
	}
	stopCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := h.srv.shutdownForRun(stopCtx); err != nil {
		t.Fatalf("stop: %v", err)
	}
	after, err := h.store.ProjectionCheckpoint(ctx)
	if err != nil || after < head {
		t.Fatalf("checkpoint after the stop = %d %v, want at least %d", after, err, head)
	}
	plan, err := h.store.UpgradePlan(ctx)
	if err != nil || plan.ReadModelThrough != after {
		t.Fatalf("preflight names record %d, want %d: %v", plan.ReadModelThrough, after, err)
	}
	var said uint64
	decoder := json.NewDecoder(logged.lines())
	for {
		var line struct {
			Message string `json:"msg"`
			Through uint64 `json:"complete_through_record"`
		}
		if err := decoder.Decode(&line); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if line.Message == "the read model is complete up to the last record of the event log" {
			said = line.Through
		}
	}
	if said != after {
		t.Fatalf("the log says record %d, the checkpoint is %d", said, after)
	}
}

// approveOwnRequestAlone lets a tenant's only operator approve their own
// issuance request.
func approveOwnRequestAlone(t *testing.T, h *servedHarness) {
	t.Helper()
	const subject = "solo-operator@example.test"
	solo := seedScopedTokenSubject(t, h.store, h.tenant, subject, "*")
	if _, err := h.srv.orch.SetSingleOperator(t.Context(), h.tenant, true, subject); err != nil {
		t.Fatalf("set single-operator mode: %v", err)
	}
	request := openRequest(t, h, solo, "stop-issue", "stop.solo.example.test")
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/issuance-requests/"+request.ID+"/approve", solo, "stop-approve",
		map[string]any{"single_operator": true})
	if status != http.StatusOK {
		t.Fatalf("approve alone = %d %s", status, body)
	}
}

// revokeSignedOutsideCA signs a CA certificate for a key held elsewhere and
// revokes it with the two people that takes.
func revokeSignedOutsideCA(t *testing.T, h *servedHarness) {
	t.Helper()
	ctx := t.Context()
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "mesh-operator", []string{
		"issuers:write", "issuers:read", "certs:issue", "certs:read", "certs:revoke", "identities:write", "identities:read"})
	custodians := []string{
		seedServedAPIToken(t, ctx, h.store, h.tenant, "mesh-custodian-one", []string{"issuers:write", "issuers:read", "certs:issue"}),
		seedServedAPIToken(t, ctx, h.store, h.tenant, "mesh-custodian-two", []string{"issuers:write", "issuers:read", "certs:issue"}),
	}
	rootSpec := map[string]any{
		"common_name": "mesh root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"mesh.example.test"}, "signature_algorithm": "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "stop-root-ceremony")
	approveCACeremony(t, h, custodians[0], rootCeremony.ID, 1, "stop-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "stop-root-create")

	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "mesh issuing ca"}, key)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))
	spec := map[string]any{
		"common_name": "mesh issuing ca", "max_path_len": 0, "ttl_seconds": int64((30 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"mesh.example.test"}, "extended_key_usages": []string{"serverAuth"},
	}
	ceremony := createCACeremonyWithCSR(t, h, operator, root.ID, csrPEM, spec, 2, "stop-inter-ceremony")
	approveCACeremony(t, h, custodians[0], ceremony.ID, 1, "stop-inter-approval-one")
	approveCACeremony(t, h, custodians[1], ceremony.ID, 2, "stop-inter-approval-two")
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", operator, "stop-inter-sign",
		map[string]any{"ceremony_id": ceremony.ID, "csr_pem": csrPEM, "spec": spec})
	var issued api.CAIssuedIntermediate
	if code != http.StatusCreated || json.Unmarshal(body, &issued) != nil {
		t.Fatalf("sign the CA certificate = %d %s", code, body)
	}
	revoke := func() (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", operator, "stop-inter-revoke",
			map[string]any{"certificate_ids": []string{issued.CertificateID}, "reason": "caCompromise"})
	}
	code, body = revoke()
	var refusal revocationSetRefusal
	if code != http.StatusForbidden || json.Unmarshal(body, &refusal) != nil || refusal.ApprovalRequest == "" {
		t.Fatalf("revocation without a second person = %d %s", code, body)
	}
	request, err := h.store.GetOperationApproval(ctx, h.tenant, refusal.ApprovalRequest)
	if err != nil {
		t.Fatal(err)
	}
	for i, token := range custodians {
		status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+refusal.ApprovalRequest+"/approvals", token,
			"stop-revoke-approval-"+string(rune('a'+i)), map[string]any{"intent_digest": request.IntentDigest, "reason": "the key is lost"})
		if status != http.StatusOK {
			t.Fatalf("approval %d = %d %s", i, status, raw)
		}
	}
	if code, body = revoke(); code != http.StatusOK {
		t.Fatalf("revocation after approval = %d %s", code, body)
	}
}
