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

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
)

// Everything one authority issued moves in one reviewed step: two managed destinations, two
// certificate files that only an agent's scan found, and one certificate that no scan and no
// destination holds, which is listed with the reason. Each movable site goes through the
// ordinary binding with its approval. The run is kept on the server, so a second press
// creates nothing twice, and installed sites roll back to the certificate they had.
func TestServedIssuerMoveMovesEverySiteThroughItsOwnBinding(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew, "connector.rollback"}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "move-operator", "identities:read", "identities:write", "certs:issue", "certs:read", "certs:write",
		"certs:revoke", "connectors:read", "connectors:write", "owners:read", "owners:write", "profiles:read", "profiles:write",
		"discovery:read", "lifecycle:read", "issuers:read", "issuers:write", "secrets:read")
	reviewer := seedScopedTokenSubject(t, h.store, h.tenant, "move-reviewer", "approvals:review", "certs:issue", "certs:read",
		"identities:read", "profiles:read", "profiles:write", "issuers:read", "issuers:write")

	second := seedScopedTokenSubject(t, h.store, h.tenant, "move-second-reviewer", "approvals:review", "certs:issue", "certs:read", "identities:read")
	seq := 0
	call := func(token, method, path string, input any, want int) []byte {
		t.Helper()
		seq++
		status, body := secretsReqKey(t, h.servedHarness, method, path, token, "move-test-"+strconv.Itoa(seq), input)
		if status != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %s", method, path, status, want, body)
		}
		return body
	}
	decode := func(body []byte, out any) {
		t.Helper()
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
	}
	id := func(body []byte) string {
		t.Helper()
		var out struct {
			ID string `json:"id"`
		}
		decode(body, &out)
		return out.ID
	}

	// The new authority is a private root.
	rootSpec := map[string]any{"common_name": "replacement root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"move.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h.servedHarness, operator, "create_root", "", rootSpec, 1, "move-root-ceremony")
	approveCACeremony(t, h.servedHarness, reviewer, ceremony.ID, 1, "move-root-approve")
	root := createRootCA(t, h.servedHarness, operator, ceremony.ID, rootSpec, "move-root-create")

	owner := id(call(operator, http.MethodPost, "/api/v1/owners", map[string]any{"kind": "workload", "name": "web platform"}, http.StatusCreated))
	targetConfig := func(name, certPath, keyPath string) map[string]any {
		return map[string]any{"executor": "agent", "required_agent_role": "host", "required_agent_id": agentID, "profile": "default",
			"cert_path": certPath, "key_path": keyPath, "verify_address": "127.0.0.1:1443", "verify_server_name": name}
	}

	// runHostJobs plays the enrolled host: it generates a key for each queued job, has the
	// certificate signed and reports what the listener serves. adopted names, by DNS name, the
	// certificate the host found in the files it replaced.
	// found holds the leaf of each scanned file, which the host reads back from the file it
	// replaces.
	found := map[string][]byte{}
	runHostJobs := func(want int, adopted map[string]string) map[string]string {
		t.Helper()
		issued := map[string]string{}
		for {
			dispatched, err := h.srv.outbox.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludePrefixes: []string{"ca.issue"}})
			if err != nil {
				t.Fatalf("dispatch issuance: %v", err)
			}
			if !dispatched {
				break
			}
		}
		claimed, err := h.client.ClaimJobs(ctx, &transport.ClaimJobsRequest{Kinds: []string{agentJobKindEndpointRenew}, Limit: 10, LeaseSeconds: 300})
		if err != nil || len(claimed.Jobs) != want {
			t.Fatalf("claimed %+v host jobs, want %d: %v", claimed, want, err)
		}
		for _, job := range claimed.Jobs {
			var intent RelayDeployIntent
			decode(job.Payload, &intent)
			name := intent.VerifyServerName
			key, err := crypto.GenerateHostSubjectKey(name, []string{name})
			if err != nil {
				t.Fatal(err)
			}
			signed, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER})
			key.Destroy()
			if err != nil {
				t.Fatalf("sign %s: %v", name, err)
			}
			detail, digest := simulatedHostVerification(t, h, job, signed.Fingerprint, transport.JobOutcomeVerified)
			var adoptedPEM []byte
			if adopted[name] != "" {
				der := found[name]
				if der == nil {
					old, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, adopted[name])
					if err != nil {
						t.Fatal(err)
					}
					der = old.CertificateDER
				}
				adoptedPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			}
			identity := h.identity.Identity()
			report, err := transport.SignedReportWithAdoption(identity, identity.TenantID(), identity.CommonName(), job.JobID, job.Attempt,
				transport.JobOutcomeVerified, detail, digest, signed.Fingerprint,
				custody.Record{Origin: custody.OriginHostAgent, Storage: custody.StorageFile, Exportable: custody.Exportable, GeneratedBy: identity.CommonName()},
				adopted[name], adoptedPEM, time.Now().UTC().Unix())
			if err != nil {
				t.Fatal(err)
			}
			if result, err := h.client.ReportJobResult(ctx, report); err != nil || !result.Accepted {
				t.Fatalf("report %s: %+v %v", name, result, err)
			}
			issued[name] = signed.Fingerprint
		}
		return issued
	}

	// Two managed sites, issued by the built-in authority.
	old := map[string]string{}
	for _, name := range []string{"pay.move.test", "crm.move.test"} {
		target := id(call(operator, http.MethodPost, "/api/v1/connectors/targets", map[string]any{"name": name, "connector": "nginx", "enabled": true,
			"config": targetConfig(name, "/etc/nginx/"+name+".crt", "/etc/nginx/"+name+".key")}, http.StatusCreated))
		request := map[string]any{"owner_id": owner, "identity_name": name, "target_id": target,
			"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "first issuance"}
		var preview struct {
			Fingerprint string `json:"request_fingerprint"`
		}
		decode(call(operator, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings/preview", request, http.StatusOK), &preview)
		request["preview_fingerprint"] = preview.Fingerprint
		call(operator, http.MethodPost, "/api/v1/lifecycle/endpoint-bindings", request, http.StatusCreated)
		old[name] = runHostJobs(1, nil)[name]
	}
	managedCert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, old["pay.move.test"])
	if err != nil {
		t.Fatal(err)
	}
	authority := managedCert.Issuer

	// Two sites that only the agent's file scan found, with their key files, and one
	// certificate that was only imported.
	leaf := func(name string) (certinfo.Info, []byte) {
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
	var files, keys []transport.InventoryFinding
	for _, name := range []string{"hr.move.test", "wiki.move.test"} {
		info, der := leaf(name)
		found[name] = der
		if info.Issuer != authority {
			t.Fatalf("fixture issuer %q differs from %q", info.Issuer, authority)
		}
		old[name] = info.SHA256Fingerprint
		sans, err := json.Marshal(info.DNSNames)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, transport.InventoryFinding{Kind: "x509_certificate", Ref: "/srv/tls/" + name + ".crt",
			Provenance: "filesystem:/srv/tls/" + name + ".crt", Fingerprint: info.SHA256Fingerprint, Metadata: map[string]string{
				"subject": info.Subject, "issuer": info.Issuer, "serial": info.SerialNumber, "key_algorithm": info.KeyAlgorithm,
				"not_after": info.NotAfter.Format(time.RFC3339), "spki_sha256": info.SPKISHA256, "sans": string(sans), "is_ca": "false"}})
		keys = append(keys, transport.InventoryFinding{Kind: "private_key", Ref: "/srv/tls/" + name + ".key",
			Provenance: "private-key:/srv/tls/" + name + ".key", Fingerprint: info.SPKISHA256,
			Metadata: map[string]string{"material_class": "private-key", "key_algorithm": "ECDSA"}})
	}
	for kind, findings := range map[string][]transport.InventoryFinding{"filesystem": files, "private-key": keys} {
		if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: kind, Findings: findings}); err != nil || out.Recorded != 2 {
			t.Fatalf("report %s inventory: %+v %v", kind, out, err)
		}
	}
	_, strayDER := leaf("stray.move.test")
	call(operator, http.MethodPost, "/api/v1/certificates", map[string]any{"owner_id": owner,
		"pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: strayDER}))}, http.StatusCreated)

	// The rule of the new certificates ends before their next renewal, and needs a second person.
	ends := time.Now().UTC().Add(12 * time.Hour).Truncate(time.Second)
	status, body := secretsReqKey(t, h.servedHarness, http.MethodPost, "/api/v1/profiles", operator, "move-rule", map[string]any{
		"name": "move-rule", "spec": map[string]any{"max_validity": "24h", "requires_approval": true, "allowed_protocols": []string{"api"},
			"allowed_dns_suffixes": []string{"move.test"}, "ends_at": ends}})
	if status == http.StatusAccepted {
		approveServedProfileChange(t, h.servedHarness, reviewer, body)
	} else if status != http.StatusCreated {
		t.Fatalf("rule: %d %s", status, body)
	}

	type site struct {
		Key, Kind, Name, Reason string
		CertPath                string `json:"cert_path"`
		KeyPath                 string `json:"key_path"`
	}
	var list struct {
		Items []site `json:"items"`
		Total int    `json:"total"`
	}
	query := "/api/v1/lifecycle/issuer-moves/sites?issuer=" + url.QueryEscape(authority)
	decode(call(operator, http.MethodGet, query, nil, http.StatusOK), &list)
	kinds := map[string]site{}
	for _, item := range list.Items {
		kinds[item.Name] = item
	}
	if list.Total != 5 || kinds["pay.move.test"].Kind != "managed" || kinds["crm.move.test"].Kind != "managed" ||
		kinds["hr.move.test"].Kind != "found" || kinds["wiki.move.test"].Kind != "found" ||
		kinds["hr.move.test"].CertPath != "/srv/tls/hr.move.test.crt" || kinds["hr.move.test"].KeyPath != "/srv/tls/hr.move.test.key" ||
		kinds["stray.move.test"].Kind != "cannot_move" || kinds["stray.move.test"].Reason == "" {
		t.Fatalf("sites: %+v", list.Items)
	}

	request := map[string]any{"issuer": authority, "to_issuer": map[string]any{"source": "private", "id": root.ID},
		"profile_name": "move-rule", "owner_id": owner, "reason": "leave the distrusted authority"}
	var preview struct {
		Digest  string `json:"digest"`
		Movable int    `json:"movable"`
		Items   []struct {
			Name   string   `json:"name"`
			Needs  []string `json:"needs"`
			NewKey string   `json:"new_key"`
		} `json:"items"`
	}
	decode(call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK), &preview)
	if preview.Movable != 2 {
		t.Fatalf("before the service is named only the managed sites can move: %+v", preview)
	}
	// Only the agent says that these two are on its host, so a person confirms them and says where
	// each one listens.
	request["connector"] = "nginx"
	var listens []map[string]any
	for _, name := range []string{"hr.move.test", "wiki.move.test"} {
		listens = append(listens, map[string]any{"key": kinds[name].Key, "confirmed": true, "verify_address": "127.0.0.1:1443"})
	}
	// A request that names sites moves those and no other: naming the two found sites
	// alone would leave the managed ones where they are.
	request["sites"] = listens
	var some struct {
		Movable, Selected, Total int
		Digest                   string
	}
	decode(call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK), &some)
	if some.Movable != 2 || some.Selected != 2 || some.Total != 5 {
		t.Fatalf("a move of two named sites: %+v", some)
	}
	for _, site := range list.Items {
		if site.Name != "hr.move.test" && site.Name != "wiki.move.test" {
			listens = append(listens, map[string]any{"key": site.Key})
		}
	}
	request["sites"] = listens
	decode(call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/preview", request, http.StatusOK), &preview)
	if preview.Movable != 4 {
		t.Fatalf("preview: %+v", preview)
	}
	request["preview_digest"] = preview.Digest

	type moveSite struct {
		Ordinal           int    `json:"ordinal"`
		Name              string `json:"name"`
		State             string `json:"state"`
		Detail            string `json:"detail"`
		TargetID          string `json:"target_id"`
		IdentityID        string `json:"identity_id"`
		ApprovalRequestID string `json:"approval_request_id"`
		CanRollback       bool   `json:"can_rollback"`
		RollbackRefused   string `json:"rollback_refused"`
	}
	type move struct {
		ID    string     `json:"id"`
		Sites []moveSite `json:"sites"`
	}
	states := func(m move) map[string]string {
		out := map[string]string{}
		for _, s := range m.Sites {
			out[s.Name] = s.State
		}
		return out
	}
	identities := eventCount(t, h.log, h.tenant, projections.EventIdentityCreated)
	var started move
	decode(call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves", request, http.StatusCreated), &started)
	for name, state := range states(started) {
		want := "waiting_approval"
		if name == "stray.move.test" {
			want = "cannot_move"
		}
		if state != want {
			t.Fatalf("%s is %s, want %s: %+v", name, state, want, started.Sites)
		}
	}
	// A second press, as from a reload or a second browser, continues the same work.
	var again move
	decode(call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves", request, http.StatusCreated), &again)
	if again.ID != started.ID || eventCount(t, h.log, h.tenant, projections.EventIdentityCreated) != identities+4 {
		t.Fatalf("a second start made a second move or another identity: %s %s", started.ID, again.ID)
	}
	call(reviewer, http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+started.ID+"/continue", map[string]any{}, http.StatusForbidden)

	var queue struct {
		Items []struct {
			ID           string `json:"id"`
			IntentDigest string `json:"intent_digest"`
		} `json:"items"`
	}
	decode(call(reviewer, http.MethodGet, "/api/v1/approval-requests?limit=100", nil, http.StatusOK), &queue)
	digests := map[string]string{}
	for _, item := range queue.Items {
		digests[item.ID] = item.IntentDigest
	}
	// Each site waits for its own two decisions; no approval covers the batch.
	for _, s := range started.Sites {
		if s.ApprovalRequestID == "" {
			continue
		}
		for _, approver := range []string{reviewer, second} {
			call(approver, http.MethodPost, "/api/v1/approval-requests/"+s.ApprovalRequestID+"/approvals",
				map[string]any{"intent_digest": digests[s.ApprovalRequestID], "reason": "reviewed the move"}, http.StatusOK)
		}
	}
	var continued move
	decode(call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+started.ID+"/continue", map[string]any{}, http.StatusOK), &continued)
	for name, state := range states(continued) {
		if name != "stray.move.test" && state != "issuing" {
			t.Fatalf("after approval %s is %s: %+v", name, state, continued.Sites)
		}
	}
	issued := runHostJobs(4, old)
	// What a scan recorded without bytes now has them, so that putting it back can be checked.
	for _, name := range []string{"hr.move.test", "wiki.move.test"} {
		if adopted, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, old[name]); err != nil || len(adopted.CertificateDER) == 0 {
			t.Fatalf("%s: the certificate the host replaced has no bytes: %v", name, err)
		}
	}
	var done move
	decode(call(operator, http.MethodGet, "/api/v1/lifecycle/issuer-moves/"+started.ID, nil, http.StatusOK), &done)
	for _, s := range done.Sites {
		if s.Name == "stray.move.test" {
			continue
		}
		if s.State != "served" || !s.CanRollback {
			t.Fatalf("%s is not installed and checked: %+v", s.Name, s)
		}
		leaf, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, issued[s.Name])
		if err != nil || !strings.Contains(leaf.Issuer, "replacement root") {
			t.Fatalf("%s was not issued by the new authority: %+v %v", s.Name, leaf, err)
		}
	}

	// The renewal plan names the sites whose rule ends before their next renewal.
	var plan struct {
		Items []struct {
			Name    string    `json:"identity_name"`
			Rule    string    `json:"rule_name"`
			EndsAt  time.Time `json:"rule_ends_at"`
			EndsNow bool      `json:"rule_ends_before_renewal"`
		} `json:"items"`
	}
	decode(call(operator, http.MethodGet, "/api/v1/lifecycle/automation-plan", nil, http.StatusOK), &plan)
	flagged := 0
	for _, item := range plan.Items {
		if item.EndsNow {
			if item.Rule != "move-rule" || !item.EndsAt.Equal(ends) {
				t.Fatalf("plan item: %+v", item)
			}
			flagged++
		}
	}
	if flagged != 4 {
		t.Fatalf("the plan names %d sites whose rule ends before renewal, want 4: %+v", flagged, plan.Items)
	}

	// The list answers from the stored moves alone: counts, and no site's live state.
	var listed struct {
		Items []map[string]any `json:"items"`
	}
	decode(call(operator, http.MethodGet, "/api/v1/lifecycle/issuer-moves", nil, http.StatusOK), &listed)
	if len(listed.Items) != 1 || listed.Items[0]["sites"] != float64(5) || listed.Items[0]["requested"] != float64(4) ||
		listed.Items[0]["cannot_move"] != float64(1) {
		t.Fatalf("list of moves: %+v", listed.Items)
	}

	// Every installed site, managed or found, goes back to the certificate it had.
	var rolled move
	decode(call(operator, http.MethodPost, "/api/v1/lifecycle/issuer-moves/"+started.ID+"/rollback",
		map[string]any{"reason": "the new root is not trusted by a client yet"}, http.StatusOK), &rolled)
	for _, s := range rolled.Sites {
		if s.Name == "stray.move.test" {
			continue
		}
		if s.RollbackRefused != "" || s.State != "rolling_back" {
			t.Fatalf("%s did not start rolling back: %+v", s.Name, s)
		}
		var predecessor string
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT convert_from(payload,'UTF8')::jsonb->>'predecessor_fingerprint' FROM outbox
				WHERE tenant_id=$1 AND destination='connector.rollback' AND convert_from(payload,'UTF8')::jsonb->>'target_id'=$2`,
				h.tenant, s.TargetID).Scan(&predecessor)
		}); err != nil || predecessor != old[s.Name] {
			t.Fatalf("%s restores %q, want the certificate it had (%q): %v", s.Name, predecessor, old[s.Name], err)
		}
	}
}
