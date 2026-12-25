// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// minOfflineAgentWait is the shortest time an agent may be quiet before it is reported:
// a restart or a short outage is not worth a message.
const minOfflineAgentWait = time.Hour

// offlineAgentWait is how long an agent with these sites may be quiet before somebody is
// told. A site is renewed in the last third of its certificate's life; an agent that is
// still away when the shortest such lead has passed has missed a renewal.
func offlineAgentWait(a store.OfflineAgent) time.Duration {
	return max(minOfflineAgentWait, a.ShortestLead)
}

// runOfflineAgentNoticesAt tells, once for each time an agent went quiet, which agent it
// is, how many sites wait for it, which of them ends first, and what to do. The
// per-agent threshold is known only after the sites are read, so the store hands over every
// agent quiet for the minimum.
//
// A control plane that was off itself saw no agent in that time. It says nothing in its first
// hour, so that the agents that were well all along report first.
func (s *Server) runOfflineAgentNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil || now.Sub(s.startedAt) < minOfflineAgentWait {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithOfflineAgents(ctx, now.Add(-minOfflineAgentWait))
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "offline agent notices")
		if err == nil && ready {
			var n int
			n, err = s.queueOfflineAgentNotices(ctx, tenant, now)
			queued += n
			if err != nil {
				err = s.lifecycleTenantError("offline agent notices", tenant, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return queued, errors.Join(errs...)
}

func (s *Server) queueOfflineAgentNotices(ctx context.Context, tenant string, now time.Time) (int, error) {
	agents, err := s.store.ListOfflineAgents(ctx, tenant, now.Add(-minOfflineAgentWait))
	if err != nil {
		return 0, err
	}
	queued := 0
	for _, agent := range agents {
		if now.Sub(agent.LastSeen) < offlineAgentWait(agent) {
			continue
		}
		key := offlineAgentNoticeKey(agent)
		payload, err := json.Marshal(offlineAgentNotice(tenant, agent, key, now))
		if err != nil {
			return queued, err
		}
		if err := s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, key)
			if err != nil || done {
				return err
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: tenant, Destination: notify.DestinationAgentOffline,
				IdempotencyKey: key, Payload: payload,
			})
			if inserted {
				queued++
			}
			return err
		}); err != nil {
			return queued, err
		}
	}
	return queued, nil
}

// One notice for each time the agent went quiet: its last sighting is its own.
func offlineAgentNoticeKey(a store.OfflineAgent) string {
	return "agent-offline:" + a.AgentID + ":" + a.LastSeen.UTC().Format(time.RFC3339)
}

// agentCertificateLife is how long the control plane makes an agent's certificate last.
func agentCertificateLife() time.Duration { return mtls.ClientCertTTL }

func durationWords(d time.Duration) string {
	if d >= 48*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
	}
	if d == 24*time.Hour {
		return "one day"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return d.Round(time.Minute).String()
}

func offlineAgentNotice(tenant string, a store.OfflineAgent, key string, now time.Time) notify.Alert {
	ends := "ends " + notify.TimeText(a.FirstEnds)
	if !a.FirstEnds.After(now) {
		ends = "has ended"
	}
	sites := fmt.Sprintf("%d sites", a.Sites)
	if a.Sites == 1 {
		sites = "1 site"
	}
	return notify.Alert{
		Kind: notify.KindAgentOffline, TenantID: tenant, OperationID: key,
		Subject: a.Name, Severity: notify.AlertSeverityWarning, NotAfter: a.FirstEnds,
		Detail: "Agent " + a.Name + " has not reported since " + notify.TimeText(a.LastSeen) + ". It renews the certificates of " +
			sites + ", and the first, " + a.FirstSite + ", " + ends + ". Start the agent or its machine. " +
			"If it was off for more than " + durationWords(agentCertificateLife()) + ", its certificate has ended too: on the Agents page choose Enroll again, " +
			"save the new token where the agent reads it and restart the agent. Open /agents to see it.",
	}
}
