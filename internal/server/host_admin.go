// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/hostadmin"
	"trstctl.com/trstctl/internal/orchestrator"
)

// hostAdminPath is the socket of a running service whose datastores live on
// this host. With the bundled database and an external event log there is no
// event store directory here, so the socket is beside the database.
func hostAdminPath(cfg *config.Config) (string, error) {
	switch {
	case cfg.NATS.Mode == config.NATSEmbedded:
		return hostadmin.Path(cfg.NATS.StoreDir)
	case cfg.Postgres.Mode == config.PostgresBundled:
		return hostadmin.Path(cfg.Postgres.DataDir)
	}
	return "", nil
}

// CallHostAdmin connects only to the host's running embedded installation.
// A missing listener permits opening the stopped installation. Once connected,
// even a lost reply is terminal: the command may already have committed.
func CallHostAdmin(ctx context.Context, cfg *config.Config, req hostadmin.Request, consume func(hostadmin.Metadata, []byte) error) (bool, error) {
	path, err := hostAdminPath(cfg)
	if err != nil {
		return true, err
	}
	if req.IdempotencyKey == "" {
		req.IdempotencyKey = uuid.NewString()
	}
	return hostadmin.Call(ctx, path, req, consume)
}

func (s *Server) startHostAdmin(ctx context.Context, cfg *config.Config) (func(), error) {
	path, err := hostAdminPath(cfg)
	if err != nil {
		return nil, err
	}
	return hostadmin.Listen(ctx, path, func(ctx context.Context, req hostadmin.Request) (hostadmin.Metadata, []byte, error) {
		return s.runHostCommand(ctx, cfg, req)
	})
}

type hostReceipt struct {
	Digest   string             `json:"digest"`
	Metadata hostadmin.Metadata `json:"metadata"`
}

func (s *Server) runHostCommand(ctx context.Context, cfg *config.Config, req hostadmin.Request) (hostadmin.Metadata, []byte, error) {
	var zero hostadmin.Metadata
	id, err := uuid.Parse(req.IdempotencyKey)
	if err != nil || id == uuid.Nil || id.String() != req.IdempotencyKey {
		return zero, nil, errors.New("host command requires a canonical UUID idempotency key")
	}
	tenantID := req.TenantID
	var run func(context.Context) (hostadmin.Metadata, []byte, error)
	switch req.Operation {
	case hostadmin.TokenCreate, hostadmin.ClaimedTokenCreate, hostadmin.AssistantKeyCreate, hostadmin.ClaimedAssistantKeyCreate:
		claimed := req.Operation == hostadmin.ClaimedTokenCreate || req.Operation == hostadmin.ClaimedAssistantKeyCreate
		assistant := req.Operation == hostadmin.AssistantKeyCreate || req.Operation == hostadmin.ClaimedAssistantKeyCreate
		var meta hostadmin.Metadata
		if claimed {
			if tenantID != "" || req.TenantName != "" {
				return zero, nil, errors.New("a claimed workspace command cannot specify a tenant")
			}
			if tenantID, err = installationWorkspace(ctx, s.log, s.store); err != nil {
				return zero, nil, err
			}
			// Include the resolved workspace in the one-time delivery binding.
			req.TenantID = tenantID
			meta.TenantID = tenantID
		}
		command, err := prepareBootstrapToken(cfg, TokenCreateOptions{TenantID: tenantID, TenantName: req.TenantName, Subject: req.Subject, Scopes: req.Scopes, ExpiresIn: req.ExpiresIn, Reason: req.Reason,
			AuthorityID: req.AuthorityID, ProfileName: req.ProfileName, HostUser: req.HostUser, HostName: req.HostName,
			Assistant: assistant, OwnerID: req.OwnerID})
		if err != nil {
			return zero, nil, err
		}
		if _, err := uuid.Parse(tenantID); err != nil {
			return zero, nil, errors.New("token create requires a tenant UUID")
		}
		var newTenant bool
		if claimed {
			// A vanished or stale claim must never create a new registration.
			_, err = orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, s.log, s.store, tenantID)
		} else {
			newTenant, err = registerOrVerifyBootstrapTenant(ctx, s.log, s.store, s.orch.RegisterTenant, tenantID, command.TenantName,
				func(ctx context.Context) error {
					return admitHostTenant(ctx, s.store, s.dnsNames, req.AllowUnassignedNames)
				})
		}
		if err != nil {
			return zero, nil, err
		}
		// A refusal is said here. Inside the at-most-once effect below the operator
		// would only read that the outcome is unknown.
		if !newTenant {
			checked := command
			if _, err := limitCustomerHostToken(ctx, s.store, &checked, time.Now()); err != nil {
				return zero, nil, err
			}
		}
		run = func(ctx context.Context) (hostadmin.Metadata, []byte, error) {
			raw, err := mintBootstrapToken(ctx, s.store, s.orch, command, newTenant)
			return meta, raw, err
		}
	case hostadmin.LocalReset, hostadmin.LocalEnable:
		if tenantID != "" {
			return zero, nil, errors.New("local sign-in recovery always uses the claimed tenant")
		}
		var found bool
		tenantID, found, err = s.store.LocalSignInTenant(ctx)
		if err != nil {
			return zero, nil, err
		}
		if !found {
			return zero, nil, errors.New("this install has no local administrator")
		}
		if req.Operation == hostadmin.LocalEnable {
			run = func(ctx context.Context) (hostadmin.Metadata, []byte, error) {
				return zero, nil, enableHostLocalSignin(ctx, s.orch, tenantID)
			}
			break
		}
		username, ok := api.NormalizeLocalUsername(req.Username)
		if !ok {
			return zero, nil, errors.New("local-signin reset: invalid user name")
		}
		ttl, err := cfg.Setup.SecretTTLDuration()
		if err != nil {
			return zero, nil, err
		}
		if _, have, err := s.store.LocalCredentialFor(ctx, tenantID, username); err != nil || !have {
			if err != nil {
				return zero, nil, err
			}
			return zero, nil, fmt.Errorf("local-signin reset: %q has no local passphrase on this install", username)
		}
		if _, err := hostResetHeld(ctx, s.store, tenantID, req.Reason); err != nil {
			return zero, nil, err
		}
		run = func(ctx context.Context) (hostadmin.Metadata, []byte, error) {
			res, err := recordedHostReset(ctx, cfg, s.store, s.orch, tenantID, username, ttl,
				LocalResetOptions{Reason: req.Reason, HostUser: req.HostUser, HostName: req.HostName})
			if err != nil {
				return zero, nil, err
			}
			return hostadmin.Metadata{ExpiresAt: res.ExpiresAt, Fingerprint: res.Fingerprint}, res.Link, nil
		}
	default:
		return zero, nil, errors.New("unknown host administration command")
	}
	// Only public request fields enter the binding. The at-most-once receiver
	// persists the receipt, never the reset link or bearer. Losing the first
	// response cannot disclose the credential a second time.
	b, err := json.Marshal(req)
	if err != nil {
		return zero, nil, err
	}
	digest := crypto.SHA256Hex(b)
	var firstSecret []byte
	raw, err := s.idem.DoAtMostOnceEffect(ctx, tenantID, "host-admin:"+id.String(), func(ctx context.Context) ([]byte, error) {
		meta, data, err := run(ctx)
		firstSecret = data
		if err != nil {
			return nil, err
		}
		return json.Marshal(hostReceipt{Digest: digest, Metadata: meta})
	})
	if err != nil {
		secret.Wipe(firstSecret)
		return zero, nil, err
	}
	defer secret.Wipe(raw)
	var receipt hostReceipt
	if err := json.Unmarshal(raw, &receipt); err != nil || receipt.Digest != digest {
		secret.Wipe(firstSecret)
		return zero, nil, errors.New("host command receipt belongs to a different request")
	}
	if req.Operation != hostadmin.LocalEnable && len(firstSecret) == 0 {
		return zero, nil, errors.New("host command already completed; the credential was returned only on the first call")
	}
	return receipt.Metadata, firstSecret, nil
}
