// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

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
