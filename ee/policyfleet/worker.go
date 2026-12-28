// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
	"trstctl.com/trstctl/internal/tenantturns"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/trust"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenantseal"
)

const (
	tickInterval  = 10 * time.Second
	checkInterval = 5 * time.Minute
	fetchTimeout  = time.Minute
	checksAtOnce  = 2
)

// ReportNow builds and signs how this installation stands for one center.
func (s *Service) ReportNow(ctx context.Context, tenantID, centerID string) (Signed, error) {
	c, err := s.Center(ctx, tenantID, centerID)
	if err != nil {
		return Signed{}, err
	}
	if _, err := s.signerKeys(ctx); err != nil {
		return Signed{}, err
	}
	exemptions, err := s.Exemptions(ctx, tenantID)
	if err != nil {
		return Signed{}, err
	}
	// The place of the history that the report was made at: it grows with every
	// change, survives a restart and does not depend on a clock.
	sequence, err := s.Log.LastSequence(ctx)
	if err != nil {
		return Signed{}, err
	}
	now := s.now()
	report := Report{EnrollmentID: c.ID, Sequence: int64(sequence), // #nosec G115 -- a log position is far below MaxInt64.
		IssuedAt: now, Kinds: c.Kinds,
		Ended: c.EndedAt != nil, State: c.State, Why: c.Why, Items: c.Items, Drift: c.Drift}
	if c.Offer != nil {
		report.OfferSequence = c.Offer.Sequence
		if c.Offer.Release != nil {
			report.ReleaseID = c.Offer.Release.ID
		}
	}
	if top := c.applied(); top != nil {
		report.Follows = top.Number
	}
	for _, e := range exemptions {
		if e.CenterID != centerID || len(report.Exemptions) >= maxReportItems {
			continue
		}
		report.Exemptions = append(report.Exemptions, ReportedExemption{ID: e.ID, Object: e.Object, AccountableOwner: e.AccountableOwner,
			Reason: e.Reason, CompensatingControl: e.CompensatingControl, EndsAt: e.EndsAt, Closed: e.ClosedAt != nil,
			Expired: e.ClosedAt == nil && !e.EndsAt.After(now)})
	}
	return seal(s.Signer, reportFormat, report)
}

// client reaches one center: its own origin only, through the outbound guard,
// trusting the authority that was registered for it.
func (s *Service) client(c Center) (*http.Client, error) {
	if s.Client != nil {
		return s.Client(c)
	}
	options := netsec.SafeClientOptions{}
	if len(c.Egress) > 0 {
		prefixes, err := netsec.PrivateEgressWithinCeiling(c.Egress, s.Ceiling)
		if err != nil {
			return nil, refuse("The private network named for this center is outside what the operator allows now.")
		}
		options.AllowPrivateCIDRs = prefixes
	}
	transport := netsec.SafeTransportWithOptions(options)
	if c.CAPEM != "" {
		trusted, err := mtls.HTTPTransportForServerName([]byte(c.CAPEM), "")
		if err != nil {
			return nil, refuse("The certificate authority named for this center cannot be read.")
		}
		trusted.DialContext, trusted.DialTLSContext, trusted.DisableKeepAlives = transport.DialContext, nil, true
		transport = trusted
	}
	bound, err := netsec.BindTransportToOrigin(c.URL, trust.HardenTransport(transport))
	if err != nil {
		return nil, refuse("The address of this center cannot be used.")
	}
	return netsec.ClientFor(bound, fetchTimeout, func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }), nil
}

// call sends one request to a center with the sealed access key.
func (s *Service) call(ctx context.Context, tenantID string, c *Center, method, path, key string, body []byte) (*http.Response, error) {
	var sealed, token []byte
	if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT sealed FROM policyfleet_credentials WHERE tenant_id = $1 AND center_id = $2`, tenantID, c.ID).Scan(&sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}); err != nil {
		return nil, err
	}
	if len(sealed) == 0 || s.Crypto == nil {
		return nil, refuse("The access key for %s is no longer here. End taking part and accept a new card with a key.", c.Name)
	}
	if err := s.Crypto.WithTenant(ctx, tenantID, func(cipher tenantseal.Cipher) error {
		var err error
		token, err = cipher.Open(sealed, credentialAAD(tenantID, c.ID))
		return err
	}); err != nil {
		return nil, err
	}
	defer secret.Wipe(token)
	client, err := s.client(*c)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, c.URL+path, bytes.NewReader(body))
	if err != nil {
		return nil, refuse("The address of this center cannot be used.")
	}
	request.Header.Set("Authorization", "Bearer "+string(token))
	if key != "" {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
	}
	// #nosec G704 -- the address was named by an administrator of this installation and the client holds it to the outbound guard and to one origin.
	response, err := client.Do(request)
	if err != nil {
		return nil, refuse("%s did not answer. Check that it is running and that this installation can reach its address.", c.Name)
	}
	return response, nil
}

func answerError(c *Center, status int) error {
	switch status {
	case http.StatusUnauthorized:
		return refuse("%s no longer accepts the access key. Ask its administrator for a new one.", c.Name)
	case http.StatusForbidden, http.StatusNotFound:
		return refuse("%s refused: this installation is not one of its sites any more, or the key is for another one.", c.Name)
	}
	return refuse("%s answered with an error (HTTP %d).", c.Name, status)
}

// Check fetches the newest offer of a center with an address, checks it, and
// looks for drift. A failure to reach the center is recorded in words.
func (s *Service) Check(ctx context.Context, tenantID, id string) (*Center, error) {
	c, err := s.Center(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if c.EndedAt == nil && c.URL != "" {
		if err := s.fetch(ctx, tenantID, c); err != nil {
			if recorded := s.noteRefusal(ctx, tenantID, id, EventCheckFailed, err); recorded != nil {
				return nil, recorded
			}
			var said refusal
			if !errors.As(err, &said) {
				return nil, err
			}
		}
	}
	return s.CheckDrift(ctx, tenantID, id)
}

func (s *Service) fetch(ctx context.Context, tenantID string, c *Center) error {
	limited, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	response, err := s.call(limited, tenantID, c, http.MethodGet, "/api/v1/policy-fleet/offers/"+c.ID, "", nil)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return answerError(c, response.StatusCode)
	}
	var offer Signed
	if err := json.NewDecoder(io.LimitReader(response.Body, maxDocumentBytes)).Decode(&offer); err != nil {
		return refuse("The answer of %s is not a policy offer.", c.Name)
	}
	if _, err := s.Receive(ctx, tenantID, c.ID, offer); err != nil {
		return err
	}
	// A center that answers again clears what was noted when it did not.
	_, err = s.amend(ctx, tenantID, c.ID, func(_ context.Context, _ pgx.Tx, c *Center) (string, error) {
		if c.LastError == "" {
			return "", nil
		}
		c.LastError = ""
		return EventOfferReceived, nil
	})
	return err
}

// Runner is the worker that asks the centers and watches for drift, and the
// outbox handler that sends reports. The service arrives once the API is built.
type Runner struct {
	mu      sync.Mutex
	service *Service
	checked map[string]time.Time
}

// Use hands the runner its service.
func (r *Runner) Use(s *Service) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.service = s
}

func (r *Runner) current() *Service {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.service
}

// Name implements server.BackgroundWorker.
func (r *Runner) Name() string { return "policy_fleet" }

// Run works until ctx ends. It runs on the leader.
func (r *Runner) Run(ctx context.Context) error {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if s := r.current(); s != nil && s.changes() != nil {
			if err := r.Round(ctx, s); err != nil && s.Logger != nil && ctx.Err() == nil {
				s.Logger.Warn("central policy could not finish its checks", slog.String("error", err.Error()))
			}
		}
	}
}

// due remembers when each center was checked. It starts empty after a restart,
// so every center is checked soon after it.
func (r *Runner) due(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.checked == nil {
		r.checked = map[string]time.Time{}
	}
	if last, ok := r.checked[key]; ok && now.Sub(last) < checkInterval {
		return false
	}
	r.checked[key] = now
	return true
}

// Round checks every center that is due and announces ended exemptions, a few at
// a time. A lapsed license still receives a take back and watches for drift.
func (r *Runner) Round(ctx context.Context, s *Service) error {
	tenants, err := s.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var failures []error
	fail := func(err error) {
		if err != nil {
			mu.Lock()
			failures = append(failures, err)
			mu.Unlock()
		}
	}
	var organizations []string
	waiting := map[string][]string{}
	for _, tenant := range tenants {
		fail(s.ExpireExemptions(ctx, tenant.TenantID))
		centers, err := s.Centers(ctx, tenant.TenantID)
		if err != nil {
			fail(err)
			continue
		}
		organizations = append(organizations, tenant.TenantID)
		for _, c := range centers {
			if c.EndedAt == nil && r.due(tenant.TenantID+"/"+c.ID, s.now()) {
				waiting[tenant.TenantID] = append(waiting[tenant.TenantID], c.ID)
			}
		}
	}
	// No budget: each center that is due is marked as tried, so none of them is put off.
	tenantturns.Run(ctx, organizations, waiting, checksAtOnce, 0, func(ctx context.Context, tenantID, centerID string) {
		_, err := s.Check(ctx, tenantID, centerID)
		fail(err)
	})
	return errors.Join(failures...)
}

// DeliverLicensed sends a queued report.
func (r *Runner) DeliverLicensed(ctx context.Context, m orchestrator.Message) (bool, error) {
	if m.Destination != ReportDestination {
		return false, nil
	}
	s := r.current()
	if s == nil {
		return true, orchestrator.DeferDelivery(errors.New("policyfleet: not ready yet"))
	}
	var command reportCommand
	if err := json.Unmarshal(m.Payload, &command); err != nil {
		return true, orchestrator.DefiniteNoEffect(errors.New("policyfleet: invalid report command"))
	}
	if _, err := uuid.Parse(command.CenterID); err != nil {
		return true, orchestrator.DefiniteNoEffect(errors.New("policyfleet: invalid report command"))
	}
	return true, s.Send(ctx, m.TenantID, command.CenterID)
}

// Send delivers how this installation stands now, so a late or repeated delivery
// says nothing old. The center refuses a report that is not newer.
func (s *Service) Send(ctx context.Context, tenantID, centerID string) error {
	c, err := s.Center(ctx, tenantID, centerID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if c.URL == "" {
		return nil
	}
	signed, err := s.ReportNow(ctx, tenantID, centerID)
	if err != nil {
		return err
	}
	body, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	response, err := s.call(limited, tenantID, c, http.MethodPost, "/api/v1/policy-fleet/offers/"+c.ID+"/report",
		"policy-fleet-report-"+uuid.NewString(), body)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	switch {
	case response.StatusCode == http.StatusOK || response.StatusCode == http.StatusConflict:
	case c.EndedAt != nil && (response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusForbidden):
		// The center no longer knows this site: the goodbye is not needed.
	default:
		return answerError(c, response.StatusCode)
	}
	if c.EndedAt != nil {
		return s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM policyfleet_credentials WHERE tenant_id = $1 AND center_id = $2`, tenantID, centerID)
			return err
		})
	}
	return nil
}
