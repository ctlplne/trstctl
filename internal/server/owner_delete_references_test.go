// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// No identity is needed to bind an owner directly to a certificate or
// issuance request. Refusal must happen before the immutable delete event.
func TestServedOwnerDeleteReferences(t *testing.T) {
	for _, source := range []string{"certificate", "request", "secret", "restorable", "prepared", "project", "assignment", "unbound"} {
		t.Run(source, func(t *testing.T) {
			h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) { d.DeletedSecretRetention = 24 * time.Hour })
			token := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write")
			id := servedCreateID(t, h, token, "create-held-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "held-" + source})
			switch source {
			case "certificate":
				signedNotificationCertificate(t, h, id, "assignment.test", time.Hour)
			case "assignment":
				if _, err := h.srv.orch.AssignOwnership(t.Context(), h.tenant, id, []string{"pam-account/postgres/orders-pg"}, "cover database access", "steward"); err != nil {
					t.Fatal(err)
				}
			case "prepared":
				_, err := h.store.ClaimApplicationSecretMutationFence(t.Context(), store.ApplicationSecretMutationFence{
					TenantID: h.tenant, Name: "billing/queued", Operation: "create", EventID: uuid.NewString(), EventType: "secret.created", SchemaVersion: 1, RequestBinding: strings.Repeat("a", 64),
					Payload: []byte(`{"action":"create","name":"billing/queued","owner_id":"` + id + `"}`),
				})
				if err != nil {
					t.Fatal(err)
				}
			case "secret", "restorable":
				writer := seedScopedToken(t, h.store, h.tenant, "secrets:write", "secrets:read")
				if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", writer, "create-owned-secret", map[string]any{"name": "billing/test", "owner_id": id, "value": "fixture-value"}); code != http.StatusCreated {
					t.Fatalf("creating owned secret returned %d", code)
				}
				if source == "restorable" {
					if code, _ := secretsReqKey(t, h, http.MethodDelete, "/api/v1/secrets/store/billing/test", writer, "retain-owned-secret", nil); code != http.StatusNoContent {
						t.Fatalf("retaining secret returned %d", code)
					}
				}
			case "project":
				admin := seedScopedToken(t, h.store, h.tenant, "access:write", "secrets:read", "secrets:write", "owners:read", "certs:read", "identities:read")
				if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/projects", admin, "create-owned-project", map[string]any{"slug": "billing", "owner_id": id, "environments": []map[string]any{{"slug": "prod"}}}); code != http.StatusCreated {
					t.Fatalf("creating owned project returned %d", code)
				}
			case "request":
				if _, err := h.srv.orch.OpenIssuanceRequest(t.Context(), h.tenant, projections.IssuanceRequestOpened{
					OwnerID: id, Subject: "assignment.test", Requester: "requester", Origin: "api",
				}); err != nil {
					t.Fatal(err)
				}
			}
			if source == "unbound" {
				reader := seedScopedToken(t, h.store, h.tenant, "owners:read")
				if status, _ := secretsReqKey(t, h, http.MethodDelete, "/api/v1/owners/"+id, reader, "delete-without-grant", nil); status != http.StatusForbidden || h.hasEvent(t, projections.EventOwnerDeleted) {
					t.Fatalf("reader delete status=%d, want 403 without an event", status)
				}
			}
			status, body := secretsReqKey(t, h, http.MethodDelete, "/api/v1/owners/"+id, token, "delete-held-owner", nil)
			deleted := h.hasEvent(t, projections.EventOwnerDeleted)
			_, err := h.store.GetOwner(t.Context(), h.tenant, id)
			if source == "unbound" {
				if status != http.StatusNoContent || !deleted || !store.IsNotFound(err) {
					t.Fatalf("unused owner delete status=%d event=%t lookup=%v", status, deleted, err)
				}
				if _, err := h.store.ClaimApplicationSecretMutationFence(t.Context(), store.ApplicationSecretMutationFence{
					TenantID: h.tenant, Name: "billing/late", Operation: "create", EventID: uuid.NewString(), EventType: "secret.created", SchemaVersion: 1, RequestBinding: strings.Repeat("b", 64),
					Payload: []byte(`{"action":"create","name":"billing/late","owner_id":"` + id + `"}`),
				}); !store.IsNotFound(err) {
					t.Fatalf("a new command bound a removed owner: %v", err)
				}
				return
			}
			if status != http.StatusConflict || deleted || err != nil || !bytes.Contains(body, []byte("owner_in_use")) || bytes.Contains(body, []byte("SQLSTATE")) || bytes.Contains(body, []byte("assignment.test")) {
				t.Errorf("bound owner delete status=%d event=%t lookup=%v, want private 409 before append", status, deleted, err)
			}
			if source == "restorable" {
				writer := seedScopedToken(t, h.store, h.tenant, "secrets:write", "secrets:read")
				if code, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/deleted/billing/test", writer, "restore-owned-secret", nil); code != http.StatusOK {
					t.Fatalf("restoring secret returned %d", code)
				}
				rec, err := h.store.GetSecret(t.Context(), h.tenant, "billing/test")
				if err != nil || rec.OwnerID != id {
					t.Fatal("restored secret lost its owner")
				}
			}
			// A refused deletion must leave the next unrelated write projectable.
			servedCreateID(t, h, token, "create-following-owner", "/api/v1/owners", map[string]any{"kind": "workload", "name": "next-owner"})
		})
	}
}

// A duty responder must be replaced or explicitly cleared before deletion.
// Clearing the shift releases the reference without inventing a new owner.
func TestServedOwnerDeleteInterim(t *testing.T) {
	f := setupExpiryAssignment(t, true, false)
	eligibleInterim(t, f)
	v := interimUpdate(t, f, "assign", f.ownerID, "", "assign", 200)
	h := f.h
	writer := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write")
	status, body := secretsReqKey(t, h, http.MethodDelete, "/api/v1/owners/"+f.ownerID, writer, "delete-responder", nil)
	if status != http.StatusConflict || !bytes.Contains(body, []byte("owner_in_use")) || h.hasEvent(t, projections.EventOwnerDeleted) {
		t.Fatalf("active responder deletion returned %d, want 409 without an event", status)
	}
	interimUpdate(t, f, "clear", "", v.Revision, "clear", 200)
	if status, _ := secretsReqKey(t, h, http.MethodDelete, "/api/v1/owners/"+f.ownerID, writer, "delete-cleared", nil); status != http.StatusNoContent || !h.hasEvent(t, projections.EventOwnerDeleted) {
		t.Fatalf("deleting a released responder returned %d, want 204 with an event", status)
	}
}
