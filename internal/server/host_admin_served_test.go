// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/hostadmin"
	"trstctl.com/trstctl/internal/projections"
)

func TestHostCommandsKeepOnlyOneCredentialAndTheOriginalAuditActor(t *testing.T) {
	lab, tenant := claimedLab(t)
	s := lab.h.srv
	cfg := config.Default()
	cfg.Server.TLS.InternalStateFile = filepath.Join(t.TempDir(), "server.pem")
	ctx := t.Context()
	reset := hostadmin.Request{Operation: hostadmin.LocalReset, Username: claimUser, IdempotencyKey: uuid.NewString()}
	meta, link, err := s.runHostCommand(ctx, cfg, reset)
	defer secret.Wipe(link)
	if err != nil || meta.ExpiresAt.IsZero() || meta.Fingerprint == "" || !bytes.Contains(link, []byte("/setup#reset=")) {
		t.Fatal("did not return a reset link with expiry", err)
	}
	_, again, err := s.runHostCommand(ctx, cfg, reset)
	if len(again) != 0 || err == nil || !strings.Contains(err.Error(), "already completed") {
		t.Fatal("reset replay did not return the one-time delivery status", err)
	}

	token := hostadmin.Request{Operation: hostadmin.TokenCreate, TenantID: tenant, TenantName: "existing", Subject: "host-socket-test", IdempotencyKey: uuid.NewString()}
	_, raw, err := s.runHostCommand(ctx, cfg, token)
	defer secret.Wipe(raw)
	if err != nil || !bytes.HasPrefix(raw, []byte("trst_")) {
		t.Fatal("host token was not issued", err)
	}
	_, again, err = s.runHostCommand(ctx, cfg, token)
	if len(again) != 0 || err == nil || !strings.Contains(err.Error(), "already completed") {
		t.Fatal("token replay returned more than the public receipt", err)
	}
	token.Subject = "other-subject"
	_, again, err = s.runHostCommand(ctx, cfg, token)
	if len(again) != 0 || err == nil || !strings.Contains(err.Error(), "different request") {
		t.Fatal("different command reused a prior operation ID", err)
	}

	var resets, tokens int
	if err := lab.h.log.Replay(ctx, 0, func(ev events.Event) error {
		if ev.TenantID == tenant && ev.Actor != nil {
			switch ev.Actor.Subject {
			case eventspec.LocalRecoveryActor:
				if ev.Type == projections.EventLocalResetIssued {
					resets++
				}
			case eventspec.LocalTokenCreateActor:
				if ev.Type == projections.EventAPITokenCreated {
					tokens++
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if resets != 1 || tokens != 1 {
		t.Fatalf("host reset events=%d, token creation events=%d; want one each", resets, tokens)
	}
}

func TestDemoEnrollmentPermissionUsesOnlyOneExistingTenant(t *testing.T) {
	lab, tenant := claimedLab(t)
	cfg := config.Default()
	cfg.Auth.APITokens.MaxLifetime = "20s"
	ctx := t.Context()
	token, err := lab.h.srv.demoAgentToken(ctx, cfg)
	defer secret.Wipe(token)
	if err != nil || len(token) == 0 {
		t.Fatal("local enrollment permission was not created", err)
	}
	rows, err := lab.h.store.ListAPITokensPage(ctx, tenant, uuid.Nil.String(), "demo-bootstrap", false, 2)
	if err != nil || len(rows) != 1 {
		t.Fatalf("found %d demo grants: %v", len(rows), err)
	}
	row := rows[0]
	if !slices.Equal(row.Scopes, []string{"agents:write"}) || row.ExpiresAt == nil || row.ExpiresAt.Sub(row.CreatedAt) > 20*time.Second || !row.ExpiresAt.After(row.CreatedAt) {
		t.Fatalf("unexpected grant scopes=%v expiry=%v created=%v", row.Scopes, row.ExpiresAt, row.CreatedAt)
	}
	second := uuid.NewString()
	if err := lab.h.srv.orch.RegisterTenant(ctx, second, "second", uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	another, err := lab.h.srv.demoAgentToken(ctx, cfg)
	defer secret.Wipe(another)
	if err == nil || len(another) != 0 || !strings.Contains(err.Error(), "TRSTCTL_DEMO_API_TOKEN") {
		t.Fatal("demo selected a tenant on an ambiguous install", err)
	}
}

func TestHostTokenSelectsOnlyTheFirstAdministratorWorkspace(t *testing.T) {
	ctx := t.Context()
	cfg := config.Default()
	req := hostadmin.Request{Operation: "token.create-claimed", Subject: "certificate-inventory", Scopes: []string{"certs:read"}, ExpiresIn: 10 * time.Minute, IdempotencyKey: uuid.NewString()}
	lab, tenant := claimedLab(t)
	s := lab.h.srv
	other := uuid.NewString()
	if err := s.orch.RegisterTenant(ctx, other, "other", uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []hostadmin.Request{
		{TenantID: other}, {TenantName: "new tenant"}, {Subject: "trstctl:local-bootstrap"},
	} {
		bad.Operation, bad.IdempotencyKey = req.Operation, uuid.NewString()
		_, raw, err := s.runHostCommand(ctx, cfg, bad)
		secret.Wipe(raw)
		if err == nil || len(raw) != 0 {
			t.Fatal("accepted conflicting or invalid claimed workspace input")
		}
	}
	before, count, err := lab.h.store.SoleTenantID(ctx)
	if err != nil || count != 2 || before != "" {
		t.Fatalf("expected multiple tenants, count=%d err=%v", count, err)
	}
	meta, raw, err := s.runHostCommand(ctx, cfg, req)
	defer secret.Wipe(raw)
	if err != nil || meta.TenantID != tenant || !bytes.HasPrefix(raw, []byte("trst_")) {
		t.Fatal("could not issue for the claimed workspace", err)
	}
	_, duplicate, err := s.runHostCommand(ctx, cfg, req)
	secret.Wipe(duplicate)
	if err == nil || !strings.Contains(err.Error(), "already completed") || len(duplicate) != 0 {
		t.Fatal("retry returned another credential", err)
	}
	grants, err := lab.h.store.ListAPITokensPage(ctx, tenant, uuid.Nil.String(), req.Subject, false, 3)
	if err != nil || len(grants) != 1 || !slices.Equal(grants[0].Scopes, req.Scopes) || grants[0].ExpiresAt == nil || grants[0].ExpiresAt.Sub(grants[0].CreatedAt) > req.ExpiresIn {
		t.Fatal("wrong claim, token count, lifetime or permissions", err)
	}
	if rows, err := lab.h.store.ListAPITokensPage(ctx, other, uuid.Nil.String(), req.Subject, false, 3); err != nil || len(rows) != 0 {
		t.Fatal("host command touched another workspace", err)
	}
	var registrations, issued int
	if err := lab.h.log.Replay(ctx, 0, func(ev events.Event) error {
		switch ev.Type {
		case projections.EventTenantRegistered:
			registrations++
		case projections.EventAPITokenCreated:
			if ev.Actor != nil && ev.Actor.Subject == eventspec.LocalTokenCreateActor {
				issued++
				if ev.TenantID != tenant {
					t.Error("token creation recorded under another tenant")
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if registrations != 2 || issued != 1 {
		t.Fatalf("registrations=%d host tokens=%d, want two and one", registrations, issued)
	}
}

func TestHostTokenWithoutAClaimCannotChooseAnExistingTenant(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	req := hostadmin.Request{Operation: "token.create-claimed", Subject: "claimless", IdempotencyKey: uuid.NewString()}
	_, raw, err := h.srv.runHostCommand(t.Context(), config.Default(), req)
	secret.Wipe(raw)
	if err == nil || !strings.Contains(err.Error(), "claimed") || len(raw) != 0 {
		t.Fatal("expected no credential before claim", err)
	}
}
