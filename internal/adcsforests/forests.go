// SPDX-License-Identifier: BUSL-1.1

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
	ScheduleEnabled bool
	ReadID          string
	readPage        int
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
	case f.Rejected > 0:
		since := f.CreatedAt
		if f.ReadRequestedAt != nil {
			since = *f.ReadRequestedAt
		}
		return unknown(since, "The last read rejected certificate rows. Resolve them and read the forest again.")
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
	case f.readPage > 0 && f.ReadRequestedAt != nil && f.ReadID == "":
		return unknown(*f.ReadRequestedAt, "The read stopped before its last page. Choose Read now.")
	case f.OKAt == nil && f.ReadID != "":
		return unknown(f.CreatedAt, "The first read is running.")
	case f.ReadID != "":
		since := *f.OKAt
		if f.ReadRequestedAt != nil {
			since = *f.ReadRequestedAt
		}
		return unknown(since, "A new read is running. Wait for the result.")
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
	result := reach(f, err == nil, agent.LastSeenAt, s.now())
	if result.Known {
		intent, err := s.sourceIntent(ctx, tenantID, f.SourceID)
		var said refusal
		if err != nil && !errors.As(err, &said) {
			return Reach{}, err
		}
		if err != nil || intent.RequiredAgentID != f.RelayID {
			return Reach{Since: f.OKAt, AsOf: f.OKAt, Why: "Review the forest's discovery source and relay, then choose Read now."}, nil
		}
	}
	return result, nil
}

const forestColumns = `forest_id::text, name, dns_name, source_id::text, relay_agent_id::text, ca_configs, created_at,
	schedule_enabled, CASE WHEN read_mode = 'manual' OR (read_mode = 'scheduled' AND schedule_enabled)
        THEN coalesce(read_id::text, '') ELSE '' END, read_page, read_requested_at, ok_at, failed_since, last_error, trust_error, trusts_at, rows_rejected`

func scanForest(row pgx.Row) (Forest, error) {
	var f Forest
	err := row.Scan(&f.ID, &f.Name, &f.DNSName, &f.SourceID, &f.RelayID, &f.CAConfigs, &f.CreatedAt,
		&f.ScheduleEnabled, &f.ReadID, &f.readPage, &f.ReadRequestedAt, &f.OKAt, &f.FailedSince, &f.LastError, &f.TrustError, &f.TrustsAt, &f.Rejected)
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
	return resolveSource(source.Kind, source.Config)
}

func resolveSource(kind string, config json.RawMessage) (adcsdiscovery.InventoryIntent, error) {
	if kind != adcsdiscovery.SourceKind {
		return adcsdiscovery.InventoryIntent{}, invalid("Choose an AD CS discovery source.")
	}
	intent, err := adcsdiscovery.ResolveInventoryIntent(config)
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
	return f, recordChecked(ctx, s.Store, s.Log, tenantID, id, EventForestRemoved, ForestRef{ForestID: id},
		checkForest(tenantID, id, nil), nil)
}

// checkForest serializes read and schedule changes for one live forest.
// Check the current row inside the event transaction: an earlier listing can
// predate removal, revocation, another manual request or a relay report.
func checkForest(tenantID, forestID string, check func(pgx.Tx, Forest) error) func(context.Context, pgx.Tx) error {
	return func(ctx context.Context, tx pgx.Tx) error {
		f, err := scanForest(tx.QueryRow(ctx, `SELECT `+forestColumns+` FROM adcs_forests
            WHERE tenant_id = $1 AND forest_id = $2 AND removed_at IS NULL FOR UPDATE`, tenantID, forestID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil || check == nil {
			return err
		}
		return check(tx, f)
	}
}

// A registration cannot grant a removed or reassigned relay new work.
// Check the live source under the same transaction as the schedule, read
// or page. Historical event replay does not require a live source.
func checkSource(ctx context.Context, tx pgx.Tx, tenantID string, f Forest, job *relay.ADCSForestReadIntent) error {
	var kind string
	var config []byte
	err := tx.QueryRow(ctx, `SELECT kind,config FROM discovery_sources
        WHERE tenant_id=$1 AND id=$2 AND deleted_at IS NULL FOR SHARE`, tenantID, f.SourceID).Scan(&kind, &config)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse("The forest's discovery source no longer exists. Add an AD CS source for the forest again.")
	}
	if err != nil {
		return err
	}
	source, err := resolveSource(kind, config)
	if err != nil {
		return err
	}
	if source.RequiredAgentID != f.RelayID {
		return refuse("The discovery source now names a different relay. Review the source and restore the forest's relay before reading.")
	}
	if job != nil && !job.MatchesSource(config) {
		return refuse("The discovery source changed during this read. Review the source and choose Read now.")
	}
	return nil
}

// SetSchedule is the only command that enables recurring reads. Stopping
// the schedule recalls an outstanding scheduled job, including a live lease.
func (s *Service) SetSchedule(ctx context.Context, tenantID, forestID, command string, enabled bool) (Forest, error) {
	check := checkForest(tenantID, forestID, func(tx pgx.Tx, f Forest) error {
		if !enabled {
			return nil
		}
		return checkSource(ctx, tx, tenantID, f, nil)
	})
	err := recordChecked(ctx, s.Store, s.Log, tenantID, command, EventScheduleSet, ScheduleSet{ForestID: forestID, Enabled: enabled}, check, nil)
	if err != nil {
		return Forest{}, err
	}
	return s.Forest(ctx, tenantID, forestID)
}

// recallRead is projected with the event that stops, removes or replaces a
// read. Limit the recall to the old read ID so replay cannot cancel newer work.
func recallRead(ctx context.Context, tx pgx.Tx, tenantID, forestID string, seq int64, at time.Time, scheduledOnly bool) error {
	_, err := tx.Exec(ctx, `UPDATE outbox o SET status = 'cancelled', agent_recalled_at = $4, last_error = 'adcs_forest_read_stopped'
        FROM adcs_forests f
        WHERE o.tenant_id = $1 AND f.tenant_id = $1 AND f.forest_id = $2 AND f.event_sequence < $3
          AND f.removed_at IS NULL AND f.read_id IS NOT NULL AND (NOT $5 OR f.read_mode = 'scheduled')
          AND o.destination = $6 AND o.status = 'pending' AND o.claim_completed_at IS NULL
          AND starts_with(o.idempotency_key, $7 || f.read_id::text || ':')`,
		tenantID, forestID, seq, at, scheduledOnly, relay.KindADCSForestRead, store.ADCSForestReadKeyPrefix)
	return err
}

var errStaleRead = errors.New("adcsforests: read is no longer current")

// Read asks the forest's relay to read it now. readID names this read, so that
// the same request queues one.
func (s *Service) Read(ctx context.Context, tenantID, forestID, readID string) (Forest, error) {
	return s.read(ctx, tenantID, forestID, readID, false)
}

func (s *Service) read(ctx context.Context, tenantID, forestID, readID string, scheduled bool) (Forest, error) {
	f, err := s.Forest(ctx, tenantID, forestID)
	if err != nil {
		return f, err
	}
	if f.ReadID == readID || (scheduled && !f.ScheduleEnabled) {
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
	if intent.RequiredAgentID != f.RelayID {
		return f, refuse("The discovery source now names a different relay. Review the source and restore the forest's relay before reading.")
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
	check := checkForest(tenantID, forestID, func(tx pgx.Tx, current Forest) error {
		if current.ReadID == readID || (scheduled && !current.due(s.now())) {
			return errStaleRead
		}
		if current.ReadID != "" && current.ReadRequestedAt != nil && s.now().Sub(*current.ReadRequestedAt) < readPatience {
			return refuse("A read of " + current.Name + " is running. Wait for it to end.")
		}
		return checkSource(ctx, tx, tenantID, current, &job)
	})
	err = recordChecked(ctx, s.Store, s.Log, tenantID, readID, EventReadAuthorized,
		ReadAuthorized{ForestID: f.ID, ReadID: readID, Scheduled: scheduled}, check,
		func(ctx context.Context, tx pgx.Tx) error { return s.enqueue(ctx, tx, tenantID, job) })
	if err != nil && !errors.Is(err, errStaleRead) {
		return f, err
	}
	return s.Forest(ctx, tenantID, forestID)
}

func (s *Service) enqueue(ctx context.Context, tx pgx.Tx, tenantID string, job relay.ADCSForestReadIntent) error {
	// A duplicate command may return an older event that the projection
	// ignored. Never resurrect it when the outbox has since been drained.
	if err := checkForest(tenantID, job.ForestID, func(_ pgx.Tx, f Forest) error {
		if f.ReadID != job.ReadID || f.readPage != job.Page {
			return errStaleRead
		}
		return nil
	})(ctx, tx); err != nil {
		return err
	}
	payload, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: relay.KindADCSForestRead,
		IdempotencyKey: store.ADCSForestReadKeyPrefix + job.ReadID + ":" + itoa(job.Page), Payload: payload,
		RequiredAgentRole: mtls.AgentRoleNetwork, RequiredAgentID: job.RequiredAgentID})
	return err
}

// A page describes one authority. A change of CAIndex names the next
// authority to read, starting at the beginning. Never publish an empty
// remainder merely because a relay marked an earlier authority done.
func checkAuthorityPage(job relay.ADCSForestReadIntent, page relay.ADCSForestReport) error {
	if page.Error != "" {
		return nil
	}
	if job.CAIndex < 0 || job.CAIndex >= len(job.CAConfigs) {
		return invalid("This page does not identify a configured authority.")
	}
	if page.Done {
		if job.CAIndex != len(job.CAConfigs)-1 || page.CAIndex != job.CAIndex {
			return invalid("The relay ended the read before covering every authority.")
		}
	} else if page.CAIndex != job.CAIndex && (page.CAIndex != job.CAIndex+1 || page.AfterID != 0) {
		return invalid("The relay skipped an authority or its first requests.")
	}
	for _, c := range page.Certificates {
		if c.CAConfig != job.CAConfigs[job.CAIndex] {
			return invalid("A certificate came from a different authority than the one requested for this page.")
		}
	}
	return nil
}

// RecordPage records one page from a relay and queues the next one. A page of a
// read that another one replaced, or of a removed forest, records nothing.
func (s *Service) RecordPage(ctx context.Context, tenantID string, intent relay.ADCSForestReadIntent, report relay.ADCSForestReport) error {
	check := checkForest(tenantID, intent.ForestID, func(tx pgx.Tx, f Forest) error {
		if f.ReadID == "" || f.ReadID != intent.ReadID || f.readPage != intent.Page ||
			f.RelayID != intent.RequiredAgentID || f.SourceID != intent.SourceID || !slices.Equal(f.CAConfigs, intent.CAConfigs) {
			return errStaleRead
		}
		if err := checkSource(ctx, tx, tenantID, f, &intent); err != nil {
			var said refusal
			if errors.As(err, &said) {
				return errStaleRead
			}
			return err
		}
		if err := relay.ValidateADCSForestReport(intent, report); err != nil {
			return err
		}
		return checkAuthorityPage(intent, report)
	})
	next := intent
	next.Page, next.CAIndex, next.AfterRequestID = intent.Page+1, report.CAIndex, report.AfterID
	err := recordChecked(ctx, s.Store, s.Log, tenantID, intent.ReadID+":"+itoa(intent.Page), EventReadPage,
		ReadPage{ForestID: intent.ForestID, Report: report}, check, func(ctx context.Context, tx pgx.Tx) error {
			// Only a completed or failed read stops paging.
			if report.Done || report.Error != "" {
				return nil
			}
			return s.enqueue(ctx, tx, tenantID, next)
		})
	if errors.Is(err, ErrNotFound) || errors.Is(err, errStaleRead) {
		return nil
	}
	return err
}

func (f Forest) due(now time.Time) bool {
	return f.ScheduleEnabled && (f.ReadRequestedAt == nil || now.Sub(*f.ReadRequestedAt) >= readEvery)
}

// ReadDue only reads forests whose operator explicitly enabled the schedule.
func (s *Service) ReadDue(ctx context.Context) error {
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
			if !f.due(s.now()) {
				continue
			}
			var said refusal
			window := s.now().Truncate(readEvery)
			_, err := s.read(ctx, t.TenantID, f.ID, uuid.NewSHA1(idSpace, []byte("scheduled:"+f.ID+window.Format(time.RFC3339))).String(), true)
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
