// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/app"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"

	"github.com/google/uuid"
)

// LocalResetOptions names the account whose local sign-in is recovered.
type LocalResetOptions struct {
	Username string
	// Reason, HostUser and HostName are what a provider's customer reads about the command.
	Reason, HostUser, HostName string
}

// LocalResetResult is what the host command shows. Link holds the one-time
// secret in its fragment; the caller wipes it.
type LocalResetResult struct {
	Link        []byte
	ExpiresAt   time.Time
	Fingerprint string
}

// RunLocalSigninReset is the host-side recovery for a locked-out or forgotten
// local administrator passphrase (`trstctl admin local-signin reset <username>`).
// This function opens the datastore and the event source directly for stopped
// embedded installations or an external store. The CLI first tries the running
// embedded service's same-user host socket. Custody of the service account
// authorizes the operation; the audit event names trstctl:local-recovery.
//
// It clears the account's failure counters and issues a single-use reset
// secret the same way the setup secret is issued: the same 26-symbol format,
// only its hash stored (in an event and the read model), valid for
// setup.secret_ttl (60 minutes by default). The link is returned to the caller
// to print once; it is never logged. Using the link sets a new passphrase and
// ends every session of the account.
func RunLocalSigninReset(ctx context.Context, cfg *config.Config, opts LocalResetOptions) (*LocalResetResult, error) {
	username, ok := api.NormalizeLocalUsername(opts.Username)
	if !ok {
		return nil, errors.New("local-signin reset: the user name must be 3 to 64 letters, digits or . _ @ -")
	}
	ttl, err := cfg.Setup.SecretTTLDuration()
	if err != nil {
		return nil, err
	}
	var result *LocalResetResult
	err = withExistingLocalRecovery(ctx, cfg, "reset", func(ctx context.Context, st *store.Store, orch *orchestrator.Orchestrator, tenantID string) error {
		var err error
		result, err = recordedHostReset(ctx, cfg, st, orch, tenantID, username, ttl, opts)
		return err
	})
	return result, err
}

// recordedHostReset is issueHostReset for a command: in a provider's customer that its own
// people hold, it needs a reason and is put into their history.
func recordedHostReset(ctx context.Context, cfg *config.Config, st *store.Store, orch *orchestrator.Orchestrator, tenantID, username string, ttl time.Duration, opts LocalResetOptions) (*LocalResetResult, error) {
	opts.Reason = strings.TrimSpace(opts.Reason)
	held, err := hostResetHeld(ctx, st, tenantID, opts.Reason)
	if err != nil {
		return nil, err
	}
	result, err := issueHostReset(ctx, cfg, st, orch, tenantID, username, ttl)
	if err != nil || !held {
		return result, err
	}
	ends := result.ExpiresAt.UTC()
	if err := orch.RecordProviderHostAction(ctx, tenantID, projections.ProviderHostAction{Action: projections.HostActionSigninReset,
		By: hostActor(opts.HostUser, opts.HostName), Subject: username, ExpiresAt: &ends, Reason: opts.Reason, At: time.Now().UTC()}); err != nil {
		secret.Wipe(result.Link)
		return nil, err
	}
	return result, nil
}

// hostResetHeld reports whether the reset is made in a provider's customer that its own
// people hold, and refuses one there that says no reason.
func hostResetHeld(ctx context.Context, st *store.Store, tenantID, reason string) (bool, error) {
	held, err := heldProviderCustomer(ctx, st, tenantID)
	if err != nil {
		return false, fmt.Errorf("local-signin reset: %w", err)
	}
	if held && strings.TrimSpace(reason) == "" {
		return false, errors.New("local-signin reset: this customer's own people hold the workspace and read what is done here. Add --reason <why>")
	}
	return held, nil
}

// RunLocalSigninEnable restores the claimed tenant's local sign-in policy when
// the identity provider is down. Only an existing host custody domain is opened.
func RunLocalSigninEnable(ctx context.Context, cfg *config.Config) error {
	return withExistingLocalRecovery(ctx, cfg, "enable", func(ctx context.Context, st *store.Store, orch *orchestrator.Orchestrator, tenantID string) error {
		return enableHostLocalSignin(ctx, orch, tenantID)
	})
}

func enableHostLocalSignin(ctx context.Context, orch *orchestrator.Orchestrator, tenantID string) error {
	return orch.EnableHostLocalSignin(ctx, tenantID)
}

func withExistingLocalRecovery(ctx context.Context, cfg *config.Config, operation string, run func(context.Context, *store.Store, *orchestrator.Orchestrator, string) error) error {
	logger := slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelError}))
	dsn, stopPG, err := openDatastore(cfg, logger)
	if err != nil {
		return err
	}
	defer func() {
		if stopPG != nil {
			_ = stopPG()
		}
	}()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		return fmt.Errorf("local-signin %s: open store: %w", operation, err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("local-signin %s: migrate: %w", operation, err)
	}
	// A child signer can create a deployment key on first boot. Recovery
	// opens an existing installation, so require its key before starting it.
	deployment, err := kek.Load(cfg.Secrets.KEKFile)
	if err != nil {
		return fmt.Errorf("local-signin %s: load existing deployment key: %w", operation, err)
	}
	defer deployment.Destroy()
	signerRuntime, auditKey, err := openAdminAuditSigningRuntime(ctx, signerLicenseConfig(ctx, cfg, st))
	if err != nil {
		return fmt.Errorf("local-signin %s: audit signing key: %w", operation, err)
	}
	defer signerRuntime.Close()
	core, err := newRunTenantCustodyCore(cfg, st, deployment, signerRuntime.signer)
	if err != nil {
		return fmt.Errorf("local-signin %s: tenant result protection: %w", operation, err)
	}
	log, protection, err := openConfiguredEventSourceWithCustody(ctx, cfg, st, auditKey, true, nil, core)
	if err != nil {
		return fmt.Errorf("local-signin %s: open event log: %w", operation, err)
	}
	defer func() { _ = protection.Close() }()
	defer func() { _ = log.Close() }()
	svc := app.New(log, st, core.protector)
	defer svc.Close()
	projector, err := catchUpReadModel(ctx, Deps{
		Store: st, Log: log, TenantCrypto: core.access,
		AuditSigningKey: auditKey, eventProtection: protection,
	})
	if err != nil {
		return fmt.Errorf("local-signin %s: catch up read model: %w", operation, err)
	}
	protection.attachAdmissionProjector(projector)

	// The claim and the credential are projections. Read them after replay,
	// with the same tenant reference key that identified the account at claim.
	tenantID, found, err := st.LocalSignInTenant(ctx)
	if err != nil {
		return fmt.Errorf("local-signin %s: %w", operation, err)
	}
	if !found {
		return errors.New("local-signin " + operation + ": this install has no local administrator (no passphrase credential exists)")
	}
	return run(ctx, st, orchestrator.NewOrchestrator(log, st, nil), tenantID)
}

func issueHostReset(ctx context.Context, cfg *config.Config, st *store.Store, orch *orchestrator.Orchestrator, tenantID, username string, ttl time.Duration) (*LocalResetResult, error) {
	if _, have, err := st.LocalCredentialFor(ctx, tenantID, username); err != nil {
		return nil, fmt.Errorf("local-signin reset: %w", err)
	} else if !have {
		count, err := st.TenantCountUpToTwo(ctx)
		if err != nil {
			return nil, fmt.Errorf("local-signin reset: %w", err)
		}
		if count > 1 {
			return nil, fmt.Errorf("local-signin reset: %q has no local passphrase on this install. If this person belongs to an organization other than the installation's first one: %s", username, api.OtherOrganizationSignInAdvice)
		}
		return nil, fmt.Errorf("local-signin reset: %q has no local passphrase on this install", username)
	}
	// A reset link only helps an account that can sign in locally. A former
	// local account that was offboarded, or re-added through the member API,
	// comes back with a new invitation instead.
	if _, status, bound, found, _, err := st.MemberSessionAuthorityWithSource(ctx, tenantID, username); err != nil {
		return nil, fmt.Errorf("local-signin reset: %w", err)
	} else if !found || status != "active" || bound != "local" {
		return nil, fmt.Errorf("local-signin reset: %q is not an active local account (it was offboarded, or re-added without local sign-in); an administrator brings it back with a new invitation from Operations, People and roles", username)
	}

	canonical, err := firstrun.GenerateSecret()
	if err != nil {
		return nil, fmt.Errorf("local-signin reset: generate the reset secret: %w", err)
	}
	defer secret.Wipe(canonical)
	now := time.Now().UTC()
	expires := now.Add(ttl)

	// As in token create: wait for a live projector's event-protection lock, and
	// retry only while the callback has not run, so one secret is issued once.
	window := time.NewTimer(30 * time.Second)
	defer window.Stop()
	for {
		entered := false
		err := st.WithTenantEventProtection(ctx, tenantID, func(protected context.Context) error {
			entered = true
			if err := st.ClearLocalAccountState(protected, tenantID, privacy.SubjectRef(tenantID, username)); err != nil {
				return err
			}
			return orch.IssueLocalReset(protected, tenantID, username, uuid.NewString(), firstrun.Hash(canonical), now, expires)
		})
		if err == nil {
			break
		}
		if entered || !errors.Is(err, store.ErrDatastoreBusy) {
			return nil, fmt.Errorf("local-signin reset: record the reset link: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("local-signin reset: wait for tenant event protection: %w", ctx.Err())
		case <-window.C:
			return nil, fmt.Errorf("local-signin reset: tenant event protection stayed busy for 30s: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}

	settings := FirstRunSettingsFromConfig(cfg)
	runner := &firstRunner{settings: settings}
	grouped := firstrun.Group(canonical)
	defer secret.Wipe(grouped)
	base := runner.linkBase()
	link := make([]byte, 0, len(base)+len("/setup#reset=&user=")+len(grouped)+len(username))
	link = append(link, base...)
	link = append(link, "/setup#reset="...)
	link = append(link, grouped...)
	link = append(link, "&user="...)
	link = append(link, username...)
	out := &LocalResetResult{Link: link, ExpiresAt: expires}
	if settings.TLSEnabled {
		if fp, err := ServerCertFingerprint(cfg.Server.TLS); err == nil {
			out.Fingerprint = fp
		}
	}
	return out, nil
}
