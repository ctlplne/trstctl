// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// A service that is still starting, or a check address that is wrong, fails the check of an
// installation that did change the host. The host looks again until the certificate is seen.

// installationCheckPause is how often the control plane asks which look is due.
const installationCheckPause = 5 * time.Second

// installationCheckBatch bounds one tenant's sites per pass, oldest first.
const installationCheckBatch = 200

// installationCheckDelays are when a site is looked at again after its check failed. Later
// looks follow at the interval of the ordinary verification sweep.
var installationCheckDelays = []time.Duration{
	30 * time.Second, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute,
}

// RunInstallationCheckScheduler confirms sites whose certificate has since been seen and
// asks for the next look at the others, until ctx ends.
func (s *Server) RunInstallationCheckScheduler(ctx context.Context) {
	if s.store == nil || s.orch == nil || s.outbox == nil {
		return
	}
	t := time.NewTicker(installationCheckPause)
	defer t.Stop()
	for {
		if _, err := s.RunInstallationChecksOnce(ctx, time.Now().UTC()); err != nil && s.logger != nil && ctx.Err() == nil {
			s.logger.Warn("installation checks incomplete", slog.String("error", err.Error()))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunInstallationChecksOnce is one pass at now. It returns how many looks it queued.
func (s *Server) RunInstallationChecksOnce(ctx context.Context, now time.Time) (int, error) {
	tenants, err := s.store.TenantsWithUnconfirmedInstallations(ctx)
	if err != nil {
		return 0, err
	}
	stuck, err := s.store.TenantsWithStuckInstallations(ctx)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range stuck {
		if err := s.finishStuckInstallations(ctx, tenant, now); err != nil {
			errs = append(errs, err)
		}
	}
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "installation checks")
		if err != nil {
			errs = append(errs, err)
		}
		if err != nil || !ready {
			continue
		}
		sites, err := s.unconfirmedSitesPage(ctx, "installation-checks", tenant)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, site := range sites {
			if leftToPerson(site) {
				continue
			}
			if site.Seen {
				err = s.confirmInstallation(ctx, tenant, site)
			} else {
				var asked bool
				if asked, err = s.queueInstallationCheck(ctx, tenant, site, now); asked {
					queued++
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("installation check of identity %s: %w", site.IdentityID, err))
			}
		}
	}
	return queued, errors.Join(errs...)
}

// stuckInstallationAfter is how long the report that installed a certificate has
// to move the identity on before this pass does it.
const stuckInstallationAfter = 2 * time.Minute

// finishStuckInstallations moves on the sites whose host verified the certificate
// and whose step to Deployed was refused when the report arrived.
func (s *Server) finishStuckInstallations(ctx context.Context, tenant string, now time.Time) error {
	ready, err := s.lifecycleTenantReady(ctx, tenant, "stuck installations")
	if err != nil || !ready {
		return err
	}
	sites, err := s.store.ListStuckInstallations(ctx, tenant, now.Add(-stuckInstallationAfter), installationCheckBatch)
	if err != nil {
		return err
	}
	var errs []error
	for _, site := range sites {
		if leftToPerson(site) {
			continue
		}
		if err := s.confirmInstallation(ctx, tenant, site); err != nil {
			errs = append(errs, fmt.Errorf("finish the installation of identity %s: %w", site.IdentityID, err))
		}
	}
	return errors.Join(errs...)
}

// leftToPerson holds for a site that a person paused; it stays as they left it.
func leftToPerson(site store.UnconfirmedInstallation) bool {
	_, paused := orchestrator.RenewalPausedTarget(store.Identity{ID: site.IdentityID, Attributes: site.Attributes})
	return paused
}

// confirmInstallation records that the listener serves the installed certificate. The
// lifecycle moves first: a failure in between leaves the site to be confirmed again.
func (s *Server) confirmInstallation(ctx context.Context, tenant string, site store.UnconfirmedInstallation) error {
	switch orchestrator.State(site.Status) {
	case orchestrator.StateIssued:
		// A credential-rotation replacement is marked deployed by its run.
		awaiting, err := rotationAwaitingVerification(ctx, s.store, tenant, site.Attributes)
		if err != nil || awaiting {
			return err
		}
		err = s.orch.TransitionAfterCompletedSideEffect(ctx, tenant, site.IdentityID, orchestrator.StateDeployed,
			"the listener serves the installed certificate", "connector.deploy")
		if err != nil {
			return err
		}
	case orchestrator.StateRenewalFailed:
		if err := s.orch.Transition(ctx, tenant, site.IdentityID, orchestrator.StateDeployed,
			store.RenewalServedConfirmedReason); err != nil {
			return err
		}
	case orchestrator.StateRenewing:
		return nil // the running renewal reports on its own certificate
	}
	identityID, key := site.IdentityID, site.ReceiptKey+":confirmed"
	var queuedAt time.Time
	if site.CommandQueuedAt != nil {
		queuedAt = *site.CommandQueuedAt
	}
	_, err := s.orch.RecordConnectorDeliveryWithEventID(ctx, tenant,
		evidenceID("installation-confirmed-event", tenant, key, site.OutboxID),
		store.ConnectorDeliveryReceipt{
			ID: evidenceID("installation-confirmed", tenant, key, site.OutboxID), IdentityID: &identityID,
			Destination: "connector.deploy", Connector: site.Connector, Target: site.Target,
			BoundTargetID: site.TargetID, CommandQueuedAt: queuedAt, Fingerprint: site.Fingerprint,
			Status: servedstatus.ConnectorVerified, Attempts: 1, Reason: "endpoint_serving_deployed_identity",
			Detail:         "a later check found this certificate at " + site.SeenAddress,
			RollbackRef:    "restore previous certificate for " + site.Target,
			IdempotencyKey: key,
		})
	return err
}

// installationCheckStep names the look that is due at now, or "" before the first one. A
// destination that was saved after the failed check is looked at again from then on.
func installationCheckStep(since, changed, now time.Time, interval time.Duration) string {
	from, prefix := since, ""
	if changed.After(since) {
		from, prefix = changed, "changed-"+strconv.FormatInt(changed.UnixMicro(), 10)+"-"
		if now.Sub(from) < installationCheckDelays[0] {
			return prefix + "now"
		}
	}
	age := now.Sub(from)
	last := installationCheckDelays[len(installationCheckDelays)-1]
	if age >= last+interval {
		return prefix + "later-" + strconv.FormatInt(int64((age-last)/interval), 10)
	}
	step := ""
	for i, delay := range installationCheckDelays {
		if age >= delay {
			step = prefix + strconv.Itoa(i)
		}
	}
	return step
}

// queueInstallationCheck asks for one read-only look at the destination's address: by the
// host's own agent where it can, otherwise by a network relay. A site with a look still
// waiting gets no second one, so an agent that is off is asked once.
func (s *Server) queueInstallationCheck(ctx context.Context, tenant string, site store.UnconfirmedInstallation, now time.Time) (bool, error) {
	address, _ := verifyTargetFromConfig(site.TargetConfig)
	step := installationCheckStep(site.Since, site.TargetChangedAt, now, s.effectiveEndpointVerificationInterval())
	if address == "" || step == "" {
		return false, nil
	}
	want := relay.EndpointExpectation{EndpointID: site.TargetID, Address: address, Fingerprint: site.Fingerprint}
	target, err := s.addEndpointVerificationTargetContext(ctx, tenant, &want)
	if err != nil || target == nil {
		return false, err
	}
	agentID := hostAgentOf(*target)
	host := false
	if agentID != "" {
		agent, err := s.store.GetAgent(ctx, tenant, agentID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return false, err
		}
		// Only an agent of this release looks at a name of its own machine that is
		// not a loopback address.
		host = err == nil && agent.OffboardedAt == nil && agentTakes(agent, relay.KindEndpointLocalVerify) &&
			(relay.LocalAddress(address) || agent.Version == buildinfo.Version())
	}
	var entries []orchestrator.Entry
	prefix := "install-check:" + site.IdentityID + ":"
	key := prefix + site.Fingerprint + ":" + step
	if host {
		payload, err := json.Marshal(relay.EndpointVerifyIntent{Vantage: transport.VantageLocal, Endpoints: []relay.EndpointExpectation{want}})
		if err != nil {
			return false, err
		}
		entries = append(entries, orchestrator.Entry{TenantID: tenant, Destination: relay.KindEndpointLocalVerify,
			IdempotencyKey: key, Payload: payload, EffectLane: "endpoint-local-verify:" + agentID,
			RequiredAgentRole: mtls.AgentRoleHost, RequiredAgentID: agentID})
	}
	// A loopback address means another machine to a relay.
	if !relay.LocalAddress(address) {
		payload, err := json.Marshal(relay.EndpointVerifyIntent{Endpoints: []relay.EndpointExpectation{want}})
		if err != nil {
			return false, err
		}
		entries = append(entries, orchestrator.Entry{TenantID: tenant, Destination: relay.KindEndpointVerify,
			IdempotencyKey: key + ":relay", Payload: payload})
	}
	asked := false
	err = s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		for _, entry := range entries {
			open, err := s.store.OpenWorkWithKeyPrefixTx(ctx, tx, tenant, entry.Destination, prefix)
			if err != nil {
				return err
			}
			if open {
				continue
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, entry)
			if err != nil {
				return err
			}
			asked = asked || inserted
		}
		return nil
	})
	return asked, err
}

// runUnconfirmedInstallNoticesAt warns once more about each unconfirmed site whose
// installed certificate has a third of its life left.
func (s *Server) runUnconfirmedInstallNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithUnconfirmedInstallations(ctx)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "unconfirmed installations")
		if err != nil {
			errs = append(errs, err)
		}
		if err != nil || !ready {
			continue
		}
		sites, err := s.unconfirmedSitesPage(ctx, "installation-notices", tenant)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, site := range sites {
			if site.Seen || now.Before(site.NotAfter.Add(-site.NotAfter.Sub(site.NotBefore)/3)) {
				continue
			}
			inserted, err := s.queueUnconfirmedInstallNotice(ctx, tenant, site)
			if err != nil {
				errs = append(errs, err)
			}
			if inserted {
				queued++
			}
		}
	}
	return queued, errors.Join(errs...)
}

// unconfirmedSitesPage is the next page of unconfirmed sites for one of the sweeps.
func (s *Server) unconfirmedSitesPage(ctx context.Context, sweep, tenant string) ([]store.UnconfirmedInstallation, error) {
	return sweepPage(s, sweep, tenant, installationCheckBatch,
		func(after *store.InstallationPosition) ([]store.UnconfirmedInstallation, error) {
			return s.store.ListUnconfirmedInstallationsAfter(ctx, tenant, after, installationCheckBatch)
		}, func(site store.UnconfirmedInstallation) store.InstallationPosition {
			return store.InstallationPosition{Since: site.Since, IdentityID: site.IdentityID}
		})
}

func (s *Server) queueUnconfirmedInstallNotice(ctx context.Context, tenant string, site store.UnconfirmedInstallation) (bool, error) {
	var owner store.Owner
	if found, err := s.store.GetOwner(ctx, tenant, site.OwnerID); err == nil {
		owner = found
	} else if !store.IsNotFound(err) {
		return false, err
	}
	key := "install-unconfirmed:" + site.IdentityID + ":" + site.Fingerprint
	address, _ := verifyTargetFromConfig(site.TargetConfig)
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindEndpointVerificationFailed, TenantID: tenant, OperationID: key,
		IdentityID: site.IdentityID, Subject: site.Name, Place: site.TargetName, EndpointAddress: address,
		OwnerID: site.OwnerID, OwnerName: owner.Name, OwnerEmail: owner.Email,
		CertificateFingerprint: site.Fingerprint, NotAfter: site.NotAfter,
		Severity: notify.AlertSeverityCritical,
		Detail: "The certificate installed for " + site.Name + " on " + site.TargetName + " has a third of its life left and no check has confirmed it. It ends at " +
			notify.TimeText(site.NotAfter) + ". Check the destination's address and that the service runs; trstctl looks again by itself and renews on time. Open /identities?identity=" + site.IdentityID + ".",
	})
	if err != nil {
		return false, err
	}
	inserted := false
	err = s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
		if err != nil || done {
			return err
		}
		inserted, err = s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenant, Destination: notify.DestinationVerification, IdempotencyKey: key, Payload: payload,
		})
		return err
	})
	return inserted, err
}

// unconfirmedInstallation returns the identity's unconfirmed site, if it is one.
func (s *Server) unconfirmedInstallation(ctx context.Context, tenant, identityID string) (store.UnconfirmedInstallation, bool, error) {
	return unconfirmedInstallation(ctx, s.store, tenant, identityID)
}

func unconfirmedInstallation(ctx context.Context, st *store.Store, tenant, identityID string) (store.UnconfirmedInstallation, bool, error) {
	sites, err := st.ListUnconfirmedInstallations(ctx, tenant, []string{identityID}, 1)
	if err != nil || len(sites) == 0 {
		return store.UnconfirmedInstallation{}, false, err
	}
	return sites[0], true, nil
}
