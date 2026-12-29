// SPDX-License-Identifier: LicenseRef-trstctl-EE

package adcsforests

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto/mtls"
	adcsdiscovery "trstctl.com/trstctl/internal/discovery/adcs"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// A read that the relay has not answered after this long leaves the forest unknown.
	readPatience = 15 * time.Minute
	// A relay that has not reported for this long is not connected.
	relaySilence = 5 * time.Minute
	// What was read longer ago than this is not known now.
	readFresh = 24 * time.Hour
	// How often each forest is read again.
	readEvery  = 6 * time.Hour
	maxForests = 100
)

// Forest is one registered forest.
type Forest struct {
	ID              string
	Name            string
	DNSName         string
	SourceID        string
	RelayID         string
	CAConfigs       []string
	CreatedAt       time.Time
	ReadID          string
	ReadRequestedAt *time.Time
	OKAt            *time.Time
	FailedSince     *time.Time
	LastError       string
	TrustError      string
	TrustsAt        *time.Time
	Rejected        int
}

// Reach says whether a forest is known now, or unknown since when and why. A
// forest that cannot be reached keeps what was read before; it is never shown
// as empty.
type Reach struct {
	Known bool       `json:"known"`
	Since *time.Time `json:"since,omitempty"`
	AsOf  *time.Time `json:"as_of,omitempty"`
	Why   string     `json:"why,omitempty"`
}

// reach is what the forest's last reads and its relay say at now.
func reach(f Forest, relayFound bool, lastSeen *time.Time, now time.Time) Reach {
	unknown := func(since time.Time, why string) Reach {
		return Reach{Since: &since, AsOf: f.OKAt, Why: why}
	}
	switch {
	case f.LastError != "":
		since := f.CreatedAt
		if f.FailedSince != nil {
			since = *f.FailedSince
		}
		return unknown(since, "The last read failed: "+f.LastError+".")
	case !relayFound:
		since := f.CreatedAt
		if f.OKAt != nil {
			since = *f.OKAt
		}
		return unknown(since, "The forest's relay is no longer enrolled. Enroll a relay in this forest and set it on the discovery source.")
	case lastSeen == nil:
		return unknown(f.CreatedAt, "The forest's relay has never connected.")
	case now.Sub(*lastSeen) > relaySilence:
		return unknown(*lastSeen, "The forest's relay is not connected.")
	case f.ReadID != "" && f.ReadRequestedAt != nil && now.Sub(*f.ReadRequestedAt) > readPatience:
		return unknown(*f.ReadRequestedAt, "The relay has not answered the read. Check that it runs with --relay-claim and --adcs-certutil.")
	case f.OKAt == nil && f.ReadID != "":
		return unknown(f.CreatedAt, "The first read is running.")
	case f.OKAt == nil:
		return unknown(f.CreatedAt, "It has not been read yet. Choose Read now.")
	case now.Sub(*f.OKAt) > readFresh:
		return unknown(f.OKAt.Add(readFresh), "The last complete read is more than a day old.")
	}
	return Reach{Known: true, AsOf: f.OKAt}
}

func (s *Service) reachOf(ctx context.Context, tenantID string, f Forest) (Reach, error) {
	agent, err := s.Store.GetAgent(ctx, tenantID, f.RelayID)
	if err != nil && !store.IsNotFound(err) {
		return Reach{}, err
	}
	return reach(f, err == nil, agent.LastSeenAt, s.now()), nil
}

const forestColumns = `forest_id::text, name, dns_name, source_id::text, relay_agent_id::text, ca_configs, created_at,
	coalesce(read_id::text, ''), read_requested_at, ok_at, failed_since, last_error, trust_error, trusts_at, rows_rejected`

func scanForest(row pgx.Row) (Forest, error) {
	var f Forest
	err := row.Scan(&f.ID, &f.Name, &f.DNSName, &f.SourceID, &f.RelayID, &f.CAConfigs, &f.CreatedAt,
		&f.ReadID, &f.ReadRequestedAt, &f.OKAt, &f.FailedSince, &f.LastError, &f.TrustError, &f.TrustsAt, &f.Rejected)
	return f, err
}

// Forests lists the tenant's forests by name.
func (s *Service) Forests(ctx context.Context, tenantID string) ([]Forest, error) {
	out := []Forest{}
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+forestColumns+` FROM adcs_forests WHERE tenant_id = $1 AND removed_at IS NULL ORDER BY name, forest_id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			f, err := scanForest(rows)
			if err != nil {
				return err
			}
			out = append(out, f)
		}
		return rows.Err()
	})
	return out, err
}

// Forest reads one forest.
func (s *Service) Forest(ctx context.Context, tenantID, id string) (Forest, error) {
	all, err := s.Forests(ctx, tenantID)
	for _, f := range all {
		if f.ID == id {
			return f, nil
		}
	}
	if err == nil {
		err = ErrNotFound
	}
	return Forest{}, err
}

// ForestRequest adds a forest.
type ForestRequest struct {
	Name      string   `json:"name"`
	DNSName   string   `json:"dns_name"`
	SourceID  string   `json:"source_id"`
	CAConfigs []string `json:"ca_configs"`
}

// sourceIntent is what the forest's AD CS discovery source says about reaching
// its directory. The forest uses the source's own credential and relay.
func (s *Service) sourceIntent(ctx context.Context, tenantID, sourceID string) (adcsdiscovery.InventoryIntent, error) {
	source, err := s.Store.GetDiscoverySource(ctx, tenantID, sourceID)
	if store.IsNotFound(err) {
		return adcsdiscovery.InventoryIntent{}, refuse("The forest's discovery source no longer exists. Add an AD CS source for the forest again.")
	} else if err != nil {
		return adcsdiscovery.InventoryIntent{}, err
	}
	if source.Kind != adcsdiscovery.SourceKind {
		return adcsdiscovery.InventoryIntent{}, invalid("Choose an AD CS discovery source.")
	}
	intent, err := adcsdiscovery.ResolveInventoryIntent(source.Config)
	if err != nil {
		return intent, refuse("The discovery source is not complete. Save it again in Discovery.")
	}
	if intent.RequiredAgentID == "" {
		return intent, refuse("The discovery source names no relay. Set the relay inside this forest on the source (relay_agent_id) and save it.")
	}
	return intent, nil
}

// AddForest registers a forest from its discovery source.
func (s *Service) AddForest(ctx context.Context, tenantID, id string, req ForestRequest) (Forest, error) {
	if err := s.writable(); err != nil {
		return Forest{}, err
	}
	name, dns := strings.TrimSpace(req.Name), strings.ToLower(strings.Trim(strings.TrimSpace(req.DNSName), "."))
	if name == "" || len(name) > 100 || dns == "" || len(dns) > 253 || strings.ContainsAny(dns, " /\\") {
		return Forest{}, invalid("Name the forest and give its DNS name, such as corp.example.")
	}
	var configs []string
	for _, config := range req.CAConfigs {
		config = strings.TrimSpace(config)
		if !relay.ValidCAConfig(config) {
			return Forest{}, invalid("Each authority is written HOST\\CA-Name, as certutil -config names it.")
		}
		if !slices.ContainsFunc(configs, func(c string) bool { return strings.EqualFold(c, config) }) {
			configs = append(configs, config)
		}
	}
	if len(configs) == 0 || len(configs) > 32 {
		return Forest{}, invalid("Name 1 to 32 authorities of the forest.")
	}
	sourceID, err := uuid.Parse(req.SourceID)
	if err != nil {
		return Forest{}, invalid("Choose the forest's AD CS discovery source.")
	}
	intent, err := s.sourceIntent(ctx, tenantID, sourceID.String())
	if err != nil {
		return Forest{}, err
	}
	existing, err := s.Forests(ctx, tenantID)
	if err != nil {
		return Forest{}, err
	}
	for _, f := range existing {
		switch {
		case f.ID == id:
			return f, nil
		case strings.EqualFold(f.Name, name):
			return Forest{}, refuse("A forest has this name already. Give each forest its own name.")
		case strings.EqualFold(f.DNSName, dns):
			return Forest{}, refuse("The forest " + f.Name + " has this DNS name already.")
		case f.SourceID == sourceID.String():
			return Forest{}, refuse("This discovery source belongs to the forest " + f.Name + ". Each forest has its own source.")
		}
	}
	if len(existing) >= maxForests {
		return Forest{}, refuse("This organization has 100 forests, the most that one holds.")
	}
	saved := ForestSaved{ForestID: id, Name: name, DNSName: dns, SourceID: sourceID.String(), RelayAgentID: intent.RequiredAgentID, CAConfigs: configs}
	if err := record(ctx, s.Store, s.Log, tenantID, id, EventForestSaved, saved, nil); err != nil {
		return Forest{}, err
	}
	return s.Forest(ctx, tenantID, id)
}

// RemoveForest forgets a forest and what was read from it.
func (s *Service) RemoveForest(ctx context.Context, tenantID, id string) (Forest, error) {
	f, err := s.Forest(ctx, tenantID, id)
	if err != nil {
		return f, err
	}
	programs, err := s.Programs(ctx, tenantID)
	if err != nil {
		return f, err
	}
	for _, p := range programs {
		if slices.ContainsFunc(p.Plan.Groups, func(g Group) bool { return g.ForestID == id }) {
			return f, refuse("The program " + p.Name + " uses this forest. Remove the forest's groups from it first.")
		}
	}
	return f, record(ctx, s.Store, s.Log, tenantID, id, EventForestRemoved, ForestRef{ForestID: id}, nil)
}

// Read asks the forest's relay to read it now. readID names this read, so that
// the same request queues one.
func (s *Service) Read(ctx context.Context, tenantID, forestID, readID string) (Forest, error) {
	if err := s.writable(); err != nil {
		return Forest{}, err
	}
	f, err := s.Forest(ctx, tenantID, forestID)
	if err != nil {
		return f, err
	}
	if f.ReadID == readID {
		return f, nil
	}
	if f.ReadID != "" && f.ReadRequestedAt != nil && s.now().Sub(*f.ReadRequestedAt) < readPatience {
		return f, refuse("A read of " + f.Name + " is running. Wait for it to end.")
	}
	if !slices.Contains(s.Claimable, relay.KindADCSForestRead) {
		return f, refuse("The control plane does not hand forest reads to relays. Add adcs.forest_read to agent_channel.claimable_job_kinds and restart.")
	}
	intent, err := s.sourceIntent(ctx, tenantID, f.SourceID)
	if err != nil {
		return f, err
	}
	agent, err := s.Store.GetAgent(ctx, tenantID, intent.RequiredAgentID)
	if store.IsNotFound(err) {
		return f, refuse("The source's relay is not enrolled. Enroll a relay inside " + f.DNSName + " and set it on the source.")
	} else if err != nil {
		return f, err
	}
	if !slices.Contains(agent.Roles, mtls.AgentRoleNetwork) {
		return f, refuse("The source's relay does not have the network role. Enroll it as a network relay.")
	}
	job := relay.ADCSForestReadIntent{ReadID: readID, ForestID: f.ID, SourceID: f.SourceID, URL: intent.URL,
		ConfigurationDN: intent.ConfigurationDN, BindDN: intent.BindDN, PasswordRef: intent.PasswordRef, TLSCARef: intent.TLSCARef,
		TLSServerName: intent.TLSServerName, CAConfigs: f.CAConfigs, RequiredAgentID: intent.RequiredAgentID}
	err = record(ctx, s.Store, s.Log, tenantID, readID, EventReadQueued, ReadQueued{ForestID: f.ID, ReadID: readID},
		func(ctx context.Context, tx pgx.Tx) error { return s.enqueue(ctx, tx, tenantID, job) })
	if err != nil {
		return f, err
	}
	return s.Forest(ctx, tenantID, forestID)
}

func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID string, job relay.ADCSForestReadIntent) error {
	payload, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: relay.KindADCSForestRead,
		IdempotencyKey: "adcs-forest-read:" + job.ReadID + ":" + itoa(job.Page), Payload: payload,
		RequiredAgentRole: mtls.AgentRoleNetwork, RequiredAgentID: job.RequiredAgentID})
	return err
}

// RecordPage records one page from a relay and queues the next one. A page of a
// read that another one replaced, or of a removed forest, records nothing.
func (s *Service) RecordPage(ctx context.Context, tenantID string, intent relay.ADCSForestReadIntent, report relay.ADCSForestReport) error {
	f, err := s.Forest(ctx, tenantID, intent.ForestID)
	if errors.Is(err, ErrNotFound) || (err == nil && f.ReadID != intent.ReadID) {
		return nil
	} else if err != nil {
		return err
	}
	next := intent
	next.Page, next.CAIndex, next.AfterRequestID = intent.Page+1, report.CAIndex, report.AfterID
	return record(ctx, s.Store, s.Log, tenantID, intent.ReadID+":"+itoa(intent.Page), EventReadPage,
		ReadPage{ForestID: intent.ForestID, Report: report}, func(ctx context.Context, tx pgx.Tx) error {
			// A lapsed license lets the read that runs finish.
			if report.Done || report.Error != "" {
				return nil
			}
			return s.enqueue(ctx, tx, tenantID, next)
		})
}

// ReadDue reads again every forest whose last attempt is old. A lapsed license
// starts no read.
func (s *Service) ReadDue(ctx context.Context) error {
	if s.Mode != nil && s.Mode() != license.ModeEnabled {
		return nil
	}
	tenants, err := s.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, t := range tenants {
		forests, err := s.Forests(ctx, t.TenantID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, f := range forests {
			if f.ReadRequestedAt != nil && s.now().Sub(*f.ReadRequestedAt) < readEvery {
				continue
			}
			var said refusal
			window := s.now().Truncate(readEvery)
			_, err := s.Read(ctx, t.TenantID, f.ID, uuid.NewSHA1(idSpace, []byte(f.ID+window.Format(time.RFC3339))).String())
			// A forest that cannot be read now shows as unknown; it is not a failure of the program.
			if err != nil && !errors.As(err, &said) {
				failures = append(failures, err)
			}
		}
	}
	return errors.Join(failures...)
}

// Reader reads forests again on its schedule. It runs on the leader; the service
// arrives once the API is built.
type Reader struct {
	mu      sync.Mutex
	service *Service
}

// Use hands the reader its service.
func (r *Reader) Use(s *Service) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.service = s
}

func (r *Reader) get() *Service {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.service
}

// RecordPage hands a relay's page to the service.
func (r *Reader) RecordPage(ctx context.Context, tenantID string, intent relay.ADCSForestReadIntent, report relay.ADCSForestReport) error {
	s := r.get()
	if s == nil {
		return errors.New("adcsforests: not ready yet")
	}
	return s.RecordPage(ctx, tenantID, intent, report)
}

// Name implements server.BackgroundWorker.
func (r *Reader) Name() string { return "adcs_forest_reader" }

// Run reads until ctx ends.
func (r *Reader) Run(ctx context.Context) error {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		s := r.get()
		if s == nil {
			continue
		}
		if err := s.ReadDue(ctx); err != nil && s.Logger != nil && ctx.Err() == nil {
			s.Logger.Warn("a scheduled forest read could not be queued", slog.String("error", err.Error()))
		}
	}
}
