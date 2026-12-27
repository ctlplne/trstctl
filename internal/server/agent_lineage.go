// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// An agent certificate has one successor. An agent that lost the answer to its
// renewal never used the certificate in it, so a second renewal ends that one and
// is signed. When the first successor was used, or the replaced one shows up
// after all, two holders have the key.
const (
	agentCertificateReplacedReason = "replaced by a later renewal of the same certificate"
	agentCertificateDoubledReason  = "ended because the agent key is in two places"
	agentKeyReusedEvent            = "agent.cert.key_reused"
)

var errAgentKeyReused = errors.New("this certificate's key is in use in two places, so it is not renewed; an administrator has to revoke this agent's certificates and enroll the machine again")

type agentLineage struct {
	store  *store.Store
	log    *events.Log
	orch   *orchestrator.Orchestrator
	outbox *orchestrator.Outbox
	logger *slog.Logger
}

// renew signs a successor of info's certificate. Renewals of one agent take turns,
// so that two requests cannot both find no successor.
func (l agentLineage) renew(ctx context.Context, info mtls.PeerCertInfo, sign func(context.Context) ([]byte, error)) (chain []byte, err error) {
	if l.store == nil || l.orch == nil || l.log == nil {
		return nil, errors.New("agent renewal authority is unavailable")
	}
	agentID := agentRowID(info.TenantID, info.CommonName)
	err = l.store.WithIdentityIssuanceFence(ctx, info.TenantID, "agent-enrollment:"+agentID, func(locked context.Context) error {
		successors, err := l.store.AgentCertificateSuccessors(locked, info.TenantID, agentID, info.Serial)
		if err != nil {
			return err
		}
		for _, next := range successors {
			if next.Used {
				l.reportReusedKey(locked, info, next.Serial)
				return errAgentKeyReused
			}
		}
		for _, next := range successors {
			if _, err := l.orch.RevokeAgentCertificate(locked, info.TenantID, agentID, info.CommonName,
				next.Serial, next.Fingerprint, agentCertificateReplacedReason, time.Time{}); err != nil {
				return err
			}
		}
		chain, err = sign(locked)
		return err
	})
	return chain, err
}

// presentedRevoked looks at a revoked certificate that somebody presented. One
// that was replaced as never used has a holder after all. The certificate that
// both holders renewed from is revoked, and with it every certificate that came
// from it, because nothing tells which of the holders is the agent.
func (l agentLineage) presentedRevoked(ctx context.Context, info mtls.PeerCertInfo) {
	if l.store == nil || l.orch == nil {
		return
	}
	agentID := agentRowID(info.TenantID, info.CommonName)
	parent, replaced, err := l.store.AgentCertificateReplaced(ctx, info.TenantID, agentID, info.FingerprintSHA256, agentCertificateReplacedReason)
	if err == nil && replaced {
		l.reportReusedKey(ctx, info, info.Serial)
		_, err = l.orch.RevokeAgentCertificate(ctx, info.TenantID, agentID, info.CommonName, parent, "",
			agentCertificateDoubledReason, time.Time{})
	}
	l.warn(info, "ending the certificates of both holders", err)
}

func (l agentLineage) warn(info mtls.PeerCertInfo, step string, err error) {
	if err != nil && l.logger != nil {
		l.logger.Warn("checking whether an agent key is in two places: "+step+" failed", slog.String("tenant_id", info.TenantID),
			slog.String("agent", info.CommonName), slog.String("error", err.Error()))
	}
}

// reportReusedKey records the finding and tells the administrators, once for each
// certificate that shows it.
func (l agentLineage) reportReusedKey(ctx context.Context, info mtls.PeerCertInfo, successorSerial string) {
	agentID := agentRowID(info.TenantID, info.CommonName)
	key := "agent-key-reused:" + agentID + ":" + successorSerial
	if l.log != nil {
		data, err := json.Marshal(map[string]string{"agent": info.CommonName, "serial": info.Serial,
			"fingerprint": info.FingerprintSHA256, "successor_serial": successorSerial})
		if err == nil {
			_, err = l.log.Append(ctx, events.Event{ID: uuid.NewSHA1(uuid.NameSpaceOID, []byte(info.TenantID+"\x00"+key)).String(),
				Type: agentKeyReusedEvent, TenantID: info.TenantID, Data: data})
		}
		// The same certificate shows it again: the record is there already.
		if !errors.Is(err, events.ErrConflictingEventIdentity) {
			l.warn(info, "the audit record", err)
		}
	}
	if l.outbox == nil || l.store == nil {
		return
	}
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindAgentKeyReused, TenantID: info.TenantID, OperationID: key, Subject: info.CommonName,
		Severity: notify.AlertSeverityCritical,
		Detail: "The key of agent " + info.CommonName + " is in two places. Its renewal was refused. " +
			"Revoke all certificates of this agent, delete its key and certificate on the machine, and enroll it again with a new token for this name. " +
			"Then find out who has a copy: a machine restored from an image or a backup is one cause, a stolen key another.",
	})
	if err == nil {
		err = l.store.WithTenant(ctx, info.TenantID, func(tx pgx.Tx) error {
			_, err := l.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
				TenantID: info.TenantID, Destination: notify.DestinationAgentJob, IdempotencyKey: key, Payload: payload})
			return err
		})
	}
	l.warn(info, "the alert", err)
}
