// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type applicationTickets struct {
	server      *Server
	bindings    map[[3]string]config.ApplicationTicketBinding
	credentials integrationCredentialResolver
	clientFor   func(config.ApplicationTicketBinding) (*http.Client, error)
}

func (s *Server) configureApplicationTickets(d Deps) error {
	if err := errors.Join(config.ValidateApplicationTickets(d.ApplicationTickets)...); err != nil {
		return err
	}
	t := &applicationTickets{server: s, bindings: map[[3]string]config.ApplicationTicketBinding{}, credentials: integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}}
	for _, b := range d.ApplicationTickets {
		b.PrivateEgressCIDRs = append([]string(nil), b.PrivateEgressCIDRs...)
		t.bindings[[3]string{b.TenantID, b.ApplicationID, b.System}] = b
	}
	t.clientFor = func(b config.ApplicationTicketBinding) (*http.Client, error) {
		client, err := cloudHTTPClient(b.Endpoint, b.AllowPrivateEndpoint, b.PrivateEgressCIDRs)
		if err != nil {
			return nil, err
		}
		if d.EgressGuard.Enabled() {
			client.Transport = d.EgressGuard.WrapTransport(client.Transport)
		}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return client, nil
	}
	s.applicationTickets = t
	return nil
}

func (t *applicationTickets) binding(update cbom.TicketUpdate) (config.ApplicationTicketBinding, string, error) {
	b, ok := t.bindings[[3]string{update.TenantID, update.ApplicationID, update.System}]
	if !ok || !b.Enabled {
		return b, "", api.ErrTicketBinding
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return b, "", err
	}
	return b, "sha256:" + crypto.SHA256Hex(raw), nil
}

func (t *applicationTickets) Queue(ctx context.Context, tenantID, key string, sel cbom.TicketSelection, checkPrivate func() error) (api.ApplicationTicketStatus, error) {
	var out api.ApplicationTicketStatus
	if strings.TrimSpace(key) == "" || !sel.Valid() {
		return out, cbom.ErrTicketChanged
	}
	_, update, err := api.CurrentTicketUpdate(ctx, t.server.store, tenantID, sel)
	if err != nil {
		return out, err
	}
	b, digest, err := t.binding(update)
	if err != nil {
		return out, err
	}
	if b.AllowPrivateEndpoint {
		if err := checkPrivate(); err != nil {
			return out, err
		}
	}
	cmd := orchestrator.ApplicationTicketCommand{ID: orchestrator.TicketRequestID(tenantID, key), Selection: sel, BindingDigest: digest}
	if err := t.server.orch.RequestApplicationTicket(ctx, tenantID, cmd); err != nil {
		return out, err
	}
	return api.ApplicationTicketStatus{RequestID: cmd.ID, Selection: sel, Status: "queued"}, nil
}

func (t *applicationTickets) command(ctx context.Context, tenantID, id string) (orchestrator.ApplicationTicketCommand, events.Event, error) {
	var cmd orchestrator.ApplicationTicketCommand
	if parsed, err := uuid.Parse(id); err != nil || parsed.String() != id {
		return cmd, events.Event{}, pgx.ErrNoRows
	}
	ev, ok, err := t.server.log.EventByID(ctx, id)
	if err != nil {
		return cmd, ev, err
	}
	if !ok || ev.TenantID != tenantID || ev.Type != orchestrator.EventApplicationTicketRequested || ev.SchemaVersion != 1 {
		return cmd, ev, pgx.ErrNoRows
	}
	if json.Unmarshal(ev.Data, &cmd) != nil || cmd.ID != id || !cmd.Selection.Valid() {
		return cmd, ev, errors.New("invalid retained application ticket command")
	}
	return cmd, ev, nil
}

// A completed queue row does not prove a change. Require the independently
// fetched report and its saved inventory revision, or an explicit conflict.
func (t *applicationTickets) result(ctx context.Context, tenantID string, cmd orchestrator.ApplicationTicketCommand, out *api.ApplicationTicketStatus, recoverReview bool) (bool, error) {
	id := orchestrator.TicketResultID(cmd.ID)
	ev, ok, err := t.server.log.EventByID(ctx, id)
	if err != nil || !ok {
		return false, err
	}
	invalid := errors.New("ticket receipt does not match the original request")
	if ev.TenantID != tenantID || ev.SchemaVersion != 1 {
		return false, invalid
	}
	switch ev.Type {
	case orchestrator.EventApplicationTicketStopped:
		var stopped orchestrator.ApplicationTicketStop
		if json.Unmarshal(ev.Data, &stopped) != nil || stopped.RequestID != cmd.ID || (stopped.Reason != "conflict" && stopped.Reason != "superseded") {
			return false, invalid
		}
		out.Status = stopped.Reason
	case projections.EventApplicationCatalogReviewed:
		var rev projections.ApplicationCatalogReviewed
		if json.Unmarshal(ev.Data, &rev) != nil || rev.TicketOperation != cmd.ID || !rev.ValidFor(tenantID) || rev.PreviousReviewID != cmd.Selection.ReviewID || rev.Catalog.ApplicationID != cmd.Selection.ApplicationID {
			return false, invalid
		}
		raw, err := json.Marshal(rev.Catalog)
		if err != nil || "sha256:"+crypto.SHA256Hex(raw) != rev.CatalogSHA256 {
			return false, invalid
		}
		// Never repeat a remote change after its receipt is durable. A
		// worker can replay the saved event if the SQL commit failed.
		// Polling the status endpoint must stay read-only.
		stored := func() (bool, error) {
			return t.server.store.ApplicationReviewRecorded(ctx, tenantID, rev.Catalog.ApplicationID, rev.Receipt(ev))
		}
		ready, err := stored()
		if err != nil {
			return false, err
		}
		if !ready && recoverReview {
			if err := t.server.proj.Apply(ctx, ev); err != nil {
				return false, err
			}
			if ready, err = stored(); err != nil {
				return false, err
			}
			if !ready {
				return false, errors.New("ticket receipt is pending inventory recovery")
			}
		}
		if !ready {
			out.Status = "recovery_required"
			return true, nil
		}
		out.Status = "observed"
		out.CatalogFile = string(raw)
		out.CatalogDigest = rev.CatalogSHA256
		out.ResultReviewID = id
	default:
		return false, invalid
	}
	return true, nil
}

func (t *applicationTickets) Status(ctx context.Context, tenantID, id string) (api.ApplicationTicketStatus, error) {
	var status api.ApplicationTicketStatus
	cmd, _, err := t.command(ctx, tenantID, id)
	if err != nil {
		return status, err
	}
	status.RequestID = id
	status.Selection = cmd.Selection
	row, err := t.server.store.GetOutboxAttemptByKey(ctx, tenantID, orchestrator.DestinationApplicationTicket, id)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		status.Status = "recovery_required"
	case err != nil:
		return status, err
	default:
		status.Attempts = row.Attempts
		status.Status = row.Status
	}
	if found, err := t.result(ctx, tenantID, cmd, &status, false); err != nil || found {
		return status, err
	}
	if status.Status == "delivered" {
		return status, errors.New("ticket delivery has no observation or conflict receipt")
	}
	return status, nil
}

func (t *applicationTickets) Deliver(ctx context.Context, msg orchestrator.Message) error {
	if t == nil {
		return orchestrator.DefiniteNoEffect(api.ErrTicketBinding)
	}
	tenantID := msg.TenantID
	cmd, ev, err := t.command(ctx, tenantID, msg.IdempotencyKey)
	if err != nil {
		return orchestrator.DefiniteNoEffect(err)
	}
	if !bytes.Equal(ev.Data, msg.Payload) {
		return orchestrator.DefiniteNoEffect(errors.New("ticket payload changed"))
	}
	if found, err := t.result(ctx, tenantID, cmd, &api.ApplicationTicketStatus{}, true); err != nil || found {
		return err
	}
	cat, update, err := api.CurrentTicketUpdate(ctx, t.server.store, tenantID, cmd.Selection)
	if errors.Is(err, cbom.ErrTicketChanged) {
		return t.server.orch.StopApplicationTicket(ctx, tenantID, cmd.ID, "superseded")
	}
	if err != nil {
		return orchestrator.DefiniteNoEffect(err)
	}
	b, digest, err := t.binding(update)
	if err != nil || digest != cmd.BindingDigest {
		return orchestrator.DefiniteNoEffect(api.ErrTicketBinding)
	}
	reading, err := t.exchange(ctx, b, cmd.ID, update)
	if errors.Is(err, errTicketSuperseded) {
		return t.server.orch.StopApplicationTicket(ctx, tenantID, cmd.ID, "superseded")
	}
	if errors.Is(err, cbom.ErrTicketChanged) {
		return t.server.orch.StopApplicationTicket(ctx, tenantID, cmd.ID, "conflict")
	}
	if err != nil {
		return err
	}
	err = t.server.orch.RecordApplicationTicket(ctx, cmd, cat, update, reading)
	if errors.Is(err, cbom.ErrTicketChanged) || errors.Is(err, orchestrator.ErrTicketConflict) {
		return t.server.orch.StopApplicationTicket(ctx, tenantID, cmd.ID, "conflict")
	}
	if errors.Is(err, store.ErrCatalogReviewConflict) || errors.Is(err, orchestrator.ErrCatalogUnavailable) {
		return t.server.orch.StopApplicationTicket(ctx, tenantID, cmd.ID, "superseded")
	}
	return err
}
