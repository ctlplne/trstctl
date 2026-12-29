// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/secrettext"
)

var errTicketSuperseded = errors.New("the application changed during ticket readback")

// exchange talks only to the operator's ticket bridge. A fresh GET after
// a PATCH is the receipt. Read first on every attempt to recover a write
// whose response was lost. A different revision requires human review.
func (t *applicationTickets) exchange(ctx context.Context, b config.ApplicationTicketBinding, op string, u cbom.TicketUpdate) (cbom.TicketReading, error) {
	var zero cbom.TicketReading
	client, err := t.clientFor(b)
	if err != nil {
		return zero, orchestrator.DefiniteNoEffect(err)
	}
	credential, err := t.credentials.resolveBounded(ctx, b.TenantID, b.TokenRef, 8192)
	if err != nil {
		return zero, orchestrator.DefiniteNoEffect(errors.New("ticket binding credential is unavailable"))
	}
	defer credential.Destroy()
	q := url.Values{"case_id": {u.CaseID}, "ticket_id": {u.TicketID}}
	endpoint := b.Endpoint + "?" + q.Encode()
	request := func(method string, payload []byte) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, errors.New("invalid ticket binding")
		}
		req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", credential.Bytes()))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Cache-Control", "no-cache, no-store")
		if method == http.MethodPatch {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("If-Match", `"`+u.Revision+`"`)
			req.Header.Set("Idempotency-Key", op)
		}
		resp, err := client.Do(req) // #nosec G704 -- the operator's configured ticket binding, through the egress-guarded client (CWE-918)
		if err != nil {
			return nil, errors.New("ticket request interrupted, check delivery status")
		}
		return resp, nil
	}
	read := func() (cbom.TicketReading, error) {
		resp, err := request(http.MethodGet, nil)
		if err != nil {
			return zero, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return zero, errors.New("ticket readback unavailable")
		}
		const limit = 32768
		raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		var r cbom.TicketReading
		if err != nil || len(raw) > limit || cbom.DecodeTicketReading(raw, &r) != nil || u.ValidateReading(time.Now().UTC(), r) != nil || resp.Header.Get("ETag") != `"`+r.Report.Revision+`"` {
			return zero, errors.New("invalid, expired or mismatched ticket observation")
		}
		return r, nil
	}
	current, err := read()
	if err != nil {
		return zero, err
	}
	if u.Action == "refresh" || u.Confirmed(op, current) {
		return current, nil
	}
	if current.LastOperation == op || !u.Before(current) {
		return zero, cbom.ErrTicketChanged
	}
	// The remote read can take seconds. A changed review or a recovered
	// listener can make the requested action obsolete in that time.
	if _, _, err := t.server.api.CurrentTicketUpdate(ctx, u.TenantID, u.TicketSelection); err != nil {
		if errors.Is(err, cbom.ErrTicketChanged) {
			return zero, errTicketSuperseded
		}
		return zero, err
	}
	payload, err := json.Marshal(u)
	if err != nil {
		return zero, orchestrator.DefiniteNoEffect(err)
	}
	resp, err := request(http.MethodPatch, payload)
	if err != nil {
		return zero, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusPreconditionFailed {
		return zero, cbom.ErrTicketChanged
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return zero, errors.New("ticket change has no confirmed response")
	}
	after, err := read()
	if err != nil {
		return zero, err
	}
	if !u.Confirmed(op, after) {
		if after.Report.Revision == u.Revision && u.Before(after) {
			return zero, errors.New("ticket update has not appeared on readback")
		}
		return zero, cbom.ErrTicketChanged
	}
	return after, nil
}
