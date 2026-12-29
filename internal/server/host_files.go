// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// recordManagedFiles takes what a host agent found in the files it installed.
// An event is written only when the set of differences changed, the owner and
// the team are told of each new one, and the answer names the deliveries that
// an operator handed over.
func (a *agentService) recordManagedFiles(ctx context.Context, info mtls.PeerCertInfo, report *transport.ManagedFilesReport) ([]transport.ManagedFileRelease, error) {
	if !agentHasRole(info.Roles, mtls.AgentRoleHost) {
		return nil, status.Error(codes.PermissionDenied, "only a certificate-bound host agent may report installed files")
	}
	agentID := agentRowID(info.TenantID, info.CommonName)
	seen := projections.AgentManagedFilesObserved{ID: agentID, Agent: info.CommonName, Files: []projections.ManagedFileSeen{}}
	for _, f := range report.Changed {
		if strings.ContainsFunc(f.Path, unicode.IsControl) {
			return nil, status.Error(codes.InvalidArgument, "a managed-file report names a path with control characters")
		}
		seen.Files = append(seen.Files, projections.ManagedFileSeen{
			Path: f.Path, TargetID: f.TargetID, Connector: f.Connector, Fingerprint: f.Fingerprint, PrivateKey: f.PrivateKey,
			Differences: f.Differences, Mode: f.Mode, WantMode: f.WantMode, CanRestore: f.CanRestore,
			DeliveredAt: f.DeliveredAt.UTC().Truncate(time.Microsecond),
		})
	}
	if err := projections.ValidateAgentManagedFiles(seen); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	var err error
	if seen.Files, err = a.ownHostFiles(ctx, info, agentID, seen.Files); err != nil {
		return nil, status.Error(codes.Unavailable, "installed-file state is unavailable; retry later")
	}
	rows, err := a.store.AgentHostFileChanges(ctx, info.TenantID, agentID)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "installed-file state is unavailable; retry later")
	}
	known := make(map[string]store.HostFileChange, len(rows))
	for _, row := range rows {
		known[row.ID] = row
	}
	var releases []transport.ManagedFileRelease
	changed := len(seen.Files) != len(rows)
	var fresh []projections.ManagedFileSeen
	for _, f := range seen.Files {
		row, ok := known[projections.HostFileChangeID(info.TenantID, agentID, f.Path, f.DeliveredAt)]
		switch {
		case !ok:
			changed = true
			fresh = append(fresh, f)
		case row.ReleasedAt != nil:
			releases = append(releases, transport.ManagedFileRelease{Path: f.Path, DeliveredAt: f.DeliveredAt})
		case !slices.Equal(row.Differences, f.Differences) || row.Mode != int(f.Mode) || row.CanRestore != f.CanRestore:
			changed = true
		}
	}
	if !changed {
		return releases, nil
	}
	payload, err := json.Marshal(seen)
	if err != nil {
		return nil, status.Error(codes.Internal, "encode the installed-file report")
	}
	if err := inputtext.ValidateJSONStrings(payload); err != nil {
		return nil, status.Error(codes.InvalidArgument, "installed-file report contains unsafe text")
	}
	ev, err := a.log.Append(ctx, events.Event{Type: projections.EventAgentManagedFilesObserved, TenantID: info.TenantID, Data: payload})
	if err != nil {
		return nil, status.Error(codes.Internal, "record the installed-file report")
	}
	if err := projections.New(a.store).Apply(ctx, ev); err != nil {
		return nil, status.Error(codes.Internal, "project the installed-file report")
	}
	if err := a.tellOfChangedFiles(ctx, info.TenantID, agentID, info.CommonName, ev.ID, fresh); err != nil {
		return nil, status.Error(codes.Internal, "queue the alert about installed files")
	}
	return releases, nil
}

// ownHostFiles keeps what a host may speak about: a file of a destination that
// names this agent, holding a certificate that was delivered there. The rest is
// counted and logged, not stored. The connector is the destination's.
func (a *agentService) ownHostFiles(ctx context.Context, info mtls.PeerCertInfo, agentID string, files []projections.ManagedFileSeen) ([]projections.ManagedFileSeen, error) {
	own := []projections.ManagedFileSeen{}
	for _, f := range files {
		target, err := a.store.GetDeploymentTarget(ctx, info.TenantID, f.TargetID)
		if store.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if assigned, err := connector.TargetHostAgentID(target.Config); err != nil || assigned != agentID {
			continue
		}
		if _, delivered, err := a.store.DeliveredThere(ctx, info.TenantID, target.ID, f.Fingerprint); err != nil {
			return nil, err
		} else if !delivered {
			continue
		}
		f.Connector = target.Type
		own = append(own, f)
	}
	if ignored := len(files) - len(own); ignored > 0 && a.logger != nil &&
		a.roleRefusals.first("host-files\x00"+info.TenantID+"\x00"+info.CommonName, time.Now()) {
		a.logger.Warn("ignored reported files that are not of a delivery to this host",
			slog.String("tenant_id", info.TenantID), slog.String("agent", info.CommonName), slog.Int("files", ignored))
	}
	return own, nil
}

// tellOfChangedFiles queues one alert for each destination with new differences.
func (a *agentService) tellOfChangedFiles(ctx context.Context, tenantID, agentID, agentName, eventID string, fresh []projections.ManagedFileSeen) error {
	if a.outbox == nil || len(fresh) == 0 {
		return nil
	}
	targets := map[string][]projections.ManagedFileSeen{}
	var order []string
	for _, f := range fresh {
		if _, ok := targets[f.TargetID]; !ok {
			order = append(order, f.TargetID)
		}
		targets[f.TargetID] = append(targets[f.TargetID], f)
	}
	for _, targetID := range order {
		alert, err := a.changedFilesAlert(ctx, tenantID, agentName, targetID, targets[targetID])
		if err != nil {
			return err
		}
		key := "host-files:" + agentID + ":" + targetID + ":" + eventID
		alert.OperationID = key
		payload, err := json.Marshal(alert)
		if err != nil {
			return err
		}
		if err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, err := a.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID,
				Destination: notify.DestinationDrift, IdempotencyKey: key, Payload: payload})
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

func (a *agentService) changedFilesAlert(ctx context.Context, tenantID, agentName, targetID string, files []projections.ManagedFileSeen) (notify.Alert, error) {
	destination := targetID
	if target, err := a.store.GetDeploymentTarget(ctx, tenantID, targetID); err == nil {
		destination = target.Name
	} else if !store.IsNotFound(err) {
		return notify.Alert{}, err
	}
	alert := notify.Alert{Kind: notify.KindHostFileChanged, TenantID: tenantID, Subject: destination + " on " + agentName,
		Severity: notify.AlertSeverityCritical}
	cert, err := a.store.GetCertificateByFingerprint(ctx, tenantID, files[0].Fingerprint)
	if err != nil && !store.IsNotFound(err) {
		return notify.Alert{}, err
	}
	if err == nil {
		alert.CertificateID, alert.Serial = cert.ID, cert.Serial
		if cert.OwnerID != nil {
			if owner, ownerErr := a.store.GetOwner(ctx, tenantID, *cert.OwnerID); ownerErr == nil {
				alert.OwnerID, alert.OwnerName, alert.OwnerEmail = owner.ID, owner.Name, owner.Email
			} else if !store.IsNotFound(ownerErr) {
				return notify.Alert{}, ownerErr
			}
		}
	}
	lines := make([]string, 0, len(files))
	var all []string
	key := false
	for _, f := range files {
		lines = append(lines, f.Path+": "+projections.HostFileDifference(f.Differences, int(f.Mode), int(f.WantMode)))
		all = append(all, f.Differences...)
		key = key || f.PrivateKey
	}
	alert.Detail = fmt.Sprintf("On host %s, destination %s, a file that trstctl installed is no longer as it was left. %s. %s "+
		"Put the files back from Home, or run: trstctl-cli hosts files list. If something else looks after them now, hand them over there.",
		agentName, destination, strings.Join(lines, ". "), projections.HostFileConsequence(all, key))
	return alert, nil
}
