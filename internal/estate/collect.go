// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/trust"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/tenantturns"
)

const (
	collectInterval = 5 * time.Second
	collectTimeout  = 10 * time.Minute
	collectAtOnce   = 2
	collectPerRound = 20
)

// Collector fetches from the installations that have an address when they are
// due, and reads the exports that wait. It runs on the leader; the service
// arrives once the API is built.
type Collector struct {
	mu      sync.Mutex
	service *Service
}

// Use hands the collector its service.
func (c *Collector) Use(s *Service) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.service = s
}

// Name implements server.BackgroundWorker.
func (c *Collector) Name() string { return "estate_collector" }

// Run collects until ctx ends. Collecting and reading each have a loop of their own: a slow
// address holds up no export that waits to be read.
func (c *Collector) Run(ctx context.Context) error {
	var group sync.WaitGroup
	for _, job := range []func(*Service, context.Context) error{(*Service).CollectDue, (*Service).ReadUploads} {
		group.Add(1)
		go func() {
			defer group.Done()
			c.every(ctx, job)
		}()
	}
	group.Wait()
	return nil
}

func (c *Collector) every(ctx context.Context, job func(*Service, context.Context) error) {
	ticker := time.NewTicker(collectInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		c.mu.Lock()
		s := c.service
		c.mu.Unlock()
		if s == nil {
			continue
		}
		if err := job(s, ctx); err != nil && s.Logger != nil && ctx.Err() == nil {
			s.Logger.Warn("estate collection could not finish", slog.String("error", err.Error()))
		}
	}
}

// CollectDue collects from every installation that is due, a few at a time and the
// organizations in turn.
func (s *Service) CollectDue(ctx context.Context) error {
	tenants, err := s.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var failures []error
	var organizations []string
	waiting := map[string][]string{}
	for _, t := range tenants {
		organizations = append(organizations, t.TenantID)
		if err := s.Store.WithTenant(ctx, t.TenantID, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT i.installation_id FROM estate_installations i
				WHERE i.tenant_id = $1 AND i.method = 'network' AND i.removed_at IS NULL AND i.next_collect_at <= $2
					AND (i.collect_once OR (i.schedule_enabled AND i.schedule_sequence > 0))
					AND NOT EXISTS (SELECT 1 FROM estate_uploads u WHERE u.tenant_id = $1 AND u.installation_id = i.installation_id
						AND u.state IN ('queued', 'working') AND `+authorizedUpload+`)
				ORDER BY i.next_collect_at LIMIT $3`, t.TenantID, s.now(), collectPerRound)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return err
				}
				waiting[t.TenantID] = append(waiting[t.TenantID], id)
			}
			return rows.Err()
		}); err != nil {
			failures = append(failures, err)
		}
	}
	var mu sync.Mutex
	tenantturns.Run(ctx, organizations, waiting, collectAtOnce, collectTimeout, func(ctx context.Context, tenantID, installationID string) {
		if err := s.Collect(ctx, tenantID, installationID); err != nil {
			mu.Lock()
			failures = append(failures, err)
			mu.Unlock()
		}
	})
	return errors.Join(failures...)
}

// Collect fetches one installation's export and keeps it for reading. A failure
// to collect is recorded on the installation, in words; it returns an error only
// when even that could not be recorded.
func (s *Service) Collect(ctx context.Context, tenantID, installationID string) error {
	i, schedule, err := s.startCollection(ctx, tenantID, installationID)
	if errors.Is(err, ErrNotFound) || (err == nil && i.ID == "") {
		return nil
	}
	if err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	bundle, err := s.fetch(limited, tenantID, i)
	if err == nil {
		_, err = s.changeCollection(limited, tenantID, installationID, func(ctx context.Context, current Installation) error {
			if schedule != nil && (!current.ScheduleEnabled || current.scheduleSequence != *schedule) {
				return nil
			}
			_, err := s.receive(ctx, tenantID, installationID, bundle, MethodNetwork, schedule)
			return err
		})
	}
	if err == nil || ctx.Err() != nil {
		return nil
	}
	return s.collectFailed(ctx, tenantID, i.ID, s.sentence(i.ID, err))
}

// collectFailed records why a collection brought nothing and when to try again.
func (s *Service) collectFailed(ctx context.Context, tenantID, installationID, sentence string) error {
	i, err := (Register{s.Store}).Installation(ctx, tenantID, installationID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.record(ctx, tenantID, EventCollectFailed, CollectFailed{InstallationID: i.ID, Error: sentence,
		NextAt: s.now().Add(min(i.Interval, time.Hour))})
}

// client reaches one installation: its own origin only, through the outbound
// guard, trusting the authority that was registered for it.
func (s *Service) client(i Installation) (*http.Client, error) {
	options := netsec.SafeClientOptions{}
	if len(i.Egress) > 0 {
		prefixes, err := netsec.PrivateEgressWithinCeiling(i.Egress, s.Ceiling)
		if err != nil {
			return nil, refuse("The private network registered for this installation is outside what the operator allows now.")
		}
		options.AllowPrivateCIDRs = prefixes
	}
	u, err := url.Parse(i.URL)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(i.URL, "#") || u.Hostname() == "" || u.Scheme != "https" {
		return nil, refuse("Use an HTTPS address with a host. Remove any username, password, query or fragment.")
	}
	if netsec.ValidatePublicHTTPSURLWithOptions(i.URL, options) != nil || (len(i.Egress) == 0 && netsec.IsLoopbackHost(strings.TrimSuffix(u.Hostname(), "."))) {
		return nil, refuse("The center cannot use this address. Choose a reachable HTTPS host. For a private network, specify an approved range in private_egress_cidrs.")
	}
	transport := netsec.SafeTransportWithOptions(options)
	if i.CAPEM != "" {
		trusted, err := mtls.HTTPTransportForServerName([]byte(i.CAPEM), "")
		if err != nil {
			return nil, refuse("The certificate authority registered for this installation cannot be read.")
		}
		trusted.DialContext, trusted.DialTLSContext, trusted.DisableKeepAlives = transport.DialContext, nil, true
		transport = trusted
	}
	// A pinned authority is still subject to the runtime distrust list.
	bound, err := netsec.BindTransportToOrigin(i.URL, trust.HardenTransport(transport))
	if err != nil {
		return nil, refuse("The address of this installation cannot be used.")
	}
	return netsec.ClientFor(bound, collectTimeout, func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }), nil
}

func (s *Service) fetch(ctx context.Context, tenantID string, i Installation) (Bundle, error) {
	var none Bundle
	var sealed, token []byte
	if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT sealed FROM estate_credentials WHERE tenant_id = $1 AND installation_id = $2`, tenantID, i.ID).Scan(&sealed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}); err != nil {
		return none, err
	}
	if len(sealed) == 0 || s.Crypto == nil {
		return none, refuse("The access key for this installation is no longer here. Remove the installation and register it again with a key.")
	}
	if err := s.Crypto.WithTenant(ctx, tenantID, func(c tenantseal.Cipher) error {
		var err error
		token, err = c.Open(sealed, credentialAAD(tenantID, i.ID))
		return err
	}); err != nil {
		return none, err
	}
	defer secret.Wipe(token)
	client, err := s.client(i)
	if err != nil {
		return none, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, i.URL+"/api/v1/estate/shares/"+i.ShareID+"/export", nil)
	if err != nil {
		return none, refuse("The address of this installation cannot be used.")
	}
	request.Header.Set("Authorization", "Bearer "+string(token))
	// #nosec G704 -- the address was registered by an administrator of the estate and the client holds it to the outbound guard and to one origin.
	response, err := client.Do(request)
	if errors.Is(err, netsec.ErrSSRFBlocked) {
		return none, refuse("The outbound network policy blocked this address. Check the installation name, its resolved addresses and the approved private_egress_cidrs.")
	}
	if err != nil {
		return none, refuse("The installation did not answer. Check that it is running and that this center can reach its address.")
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return none, refuse("The installation no longer accepts the access key. Ask its administrator for a new one, then register again.")
	case http.StatusForbidden, http.StatusNotFound:
		return none, refuse("The installation refused: the agreement has ended or is for another reader. Ask its administrator.")
	default:
		return none, refuse("The installation answered with an error (HTTP %d).", response.StatusCode)
	}
	var bundle Bundle
	if err := json.NewDecoder(io.LimitReader(response.Body, maxBundleBytes+(1<<20))).Decode(&bundle); err != nil {
		return none, refuse("The answer of the installation is not an estate export, or is too large.")
	}
	return bundle, nil
}
