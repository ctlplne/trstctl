// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package appliancehsm is the control plane's part of keys made in the HSM of
// an F5 BIG-IP: the license, the plan of each job, the record of each key and
// its removal, and the warnings to owners. The work on a device is in the
// device package below it, which a relay agent carries without this one.
package appliancehsm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"trstctl.com/trstctl/ee/appliancehsm/device"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Outbox queues a relay's job in the transaction that records why.
type Outbox interface {
	EnqueueIfAbsent(context.Context, pgx.Tx, orchestrator.Entry) (bool, error)
}

// Service is the control plane's part of keys in an appliance's HSM.
type Service struct {
	Store  *store.Store
	Log    *events.Log
	Outbox Outbox
	Logger *slog.Logger
	// Mode is the license mode of the feature, and Ends the day from which no
	// new renewal of this kind starts.
	Mode func() license.Mode
	Ends func() (time.Time, bool)
	Now  func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) enabled() bool { return s.Mode == nil || s.Mode() == license.ModeEnabled }

const licenseEnded = "The Enterprise license has ended, so no new renewal with a key in the HSM starts. What is installed keeps working " +
	"and can be rolled back. Renew the license to renew these certificates again."

// ValidateDestination refuses settings that F5's documents do not cover.
func (s *Service) ValidateDestination(_ string, config []byte) error {
	if !s.enabled() {
		return errors.New(strings.TrimSuffix(licenseEnded, "."))
	}
	set, err := device.ParseSettings(config)
	if err != nil {
		return err
	}
	_, err = device.Check(set, "")
	return err
}

// DestinationSaved records who decided the set-up.
func (s *Service) DestinationSaved(ctx context.Context, tenantID, targetID, actor string, config []byte) error {
	digest := crypto.SHA256Hex(append([]byte(actor+"\x00"), config...))
	return record(ctx, s.Store, s.Log, tenantID, targetID+":"+digest+":"+fmt.Sprint(s.now().UnixNano()), EventDestinationSet,
		DestinationSet{TargetID: targetID, SetUpBy: actor}, nil)
}

// Gate says why a renewal at a destination with keys in an HSM is held.
func (s *Service) Gate(_ context.Context, _ string, target store.DeploymentTarget) (store.RenewalBlock, error) {
	why := ""
	if !s.enabled() {
		why = licenseEnded
	} else if err := s.ValidateDestination(target.Type, target.Config); err != nil {
		why = err.Error()
	}
	if why == "" {
		return store.RenewalBlock{}, nil
	}
	return store.RenewalBlock{Code: store.BlockApplianceHSM, Reason: "the destination " + target.Name +
		" makes its keys in the device's HSM, and that cannot be done now. " + strings.TrimSuffix(why, ".")}, nil
}

// JobPlan says what one claimed job may do; nil allows nothing. A job that
// takes something back or away keeps its plan after a license ended.
func (s *Service) JobPlan(ctx context.Context, tenantID string, job connector.HSMResult, config []byte) (*connector.HSMPlan, error) {
	set, err := device.ParseSettings(config)
	if err != nil {
		return nil, nil
	}
	plan := set.Plan()
	switch job.JobKind {
	case relay.KindEndpointRenew:
		object := connector.ApplianceKeyObjectName(job.TargetID, job.JobID)
		if !s.enabled() || object == "" {
			return nil, nil
		}
		if err := record(ctx, s.Store, s.Log, tenantID, job.JobKey, EventJobPlanned,
			JobPlanned{TargetID: job.TargetID, IdentityID: job.IdentityID, KeyObject: object + ".key", JobKey: job.JobKey}, nil); err != nil {
			return nil, err
		}
	case relay.KindConnectorTest:
		if !s.enabled() {
			return nil, nil
		}
	case relay.KindConnectorRollback:
		if plan.Rollback, err = s.rollbackObjects(ctx, tenantID, job); err != nil {
			return nil, err
		}
	case connector.ApplianceHSMRemoveKind:
		keys, err := s.keys(ctx, tenantID, `WHERE k.tenant_id = $1 AND k.removal_job = $2 AND k.state = 'removing'`, job.JobKey)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			plan.Remove = append(plan.Remove, connector.HSMObjects{Key: k.KeyObject, Cert: k.cert, Chain: k.chain, KeyID: k.KeyID,
				Storage: k.KeyStorage, Partition: k.Partition})
		}
	default:
		return nil, nil
	}
	return &plan, nil
}

// rollbackObjects finds what the slot served before the certificate that is
// rolled back, or nil where no record says.
func (s *Service) rollbackObjects(ctx context.Context, tenantID string, job connector.HSMResult) (*connector.HSMObjects, error) {
	if job.Fingerprint != "" {
		keys, err := s.keys(ctx, tenantID, `WHERE k.tenant_id = $1 AND k.target_id::text || ' ' || k.fingerprint = $2`,
			job.TargetID+" "+job.Fingerprint)
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			p := k.previous
			if p.Key == "" || p.Cert == "" {
				continue
			}
			// The names that trstctl gives carry the certificate's fingerprint.
			if mark := connector.FingerprintFromObjectName(p.Cert); mark != "" && !strings.HasPrefix(job.PredecessorFingerprint, mark) {
				continue
			}
			return &p, nil
		}
	}
	keys, err := s.keys(ctx, tenantID, `WHERE k.tenant_id = $1 AND k.target_id::text || ' ' || k.fingerprint = $2`,
		job.TargetID+" "+job.PredecessorFingerprint)
	if err != nil || len(keys) == 0 {
		return nil, err
	}
	k := keys[0]
	return &connector.HSMObjects{Key: k.KeyObject, Cert: k.cert, Chain: k.chain, KeyID: k.KeyID, Storage: k.KeyStorage}, nil
}

// Reported records what a job did.
func (s *Service) Reported(ctx context.Context, tenantID string, result connector.HSMResult) error {
	overlap := time.Duration(device.DefaultOverlapDays) * 24 * time.Hour
	target, err := s.Store.GetDeploymentTarget(ctx, tenantID, result.TargetID)
	if err == nil {
		if set, err := device.ParseSettings(target.Config); err == nil {
			overlap = set.Overlap
		}
	} else if !store.IsNotFound(err) {
		return err
	}
	report, err := s.ofThisJob(ctx, tenantID, result, target)
	if err != nil || report.Empty() {
		return err
	}
	return record(ctx, s.Store, s.Log, tenantID, fmt.Sprintf("%s:%d:%s", result.JobKey, result.Attempt, result.Outcome), EventJobReported,
		JobReported{TargetID: result.TargetID, IdentityID: result.IdentityID, JobKind: result.JobKind, JobKey: result.JobKey,
			Attempt: result.Attempt, Outcome: result.Outcome, Agent: result.AgentName, Fingerprint: result.Fingerprint,
			OverlapSeconds: int64(overlap / time.Second), Report: report}, nil)
}

// ofThisJob is the part of a report that its job can speak of: the key that
// this job may have made or that its plan named, and certificates only under
// the names that trstctl gives at the destination. Anything else is dropped.
func (s *Service) ofThisJob(ctx context.Context, tenantID string, result connector.HSMResult,
	target store.DeploymentTarget) (connector.HSMReport, error) {
	var makes, restores, removes []string
	switch result.JobKind {
	case relay.KindEndpointRenew:
		if object := connector.ApplianceKeyObjectName(result.TargetID, result.JobID); object != "" {
			makes = []string{object + ".key"}
			removes = makes
		}
	case relay.KindConnectorRollback:
		back, err := s.rollbackObjects(ctx, tenantID, result)
		if err != nil {
			return connector.HSMReport{}, err
		}
		if back != nil {
			restores = []string{back.Key}
		}
	case connector.ApplianceHSMRemoveKind:
		keys, err := s.keys(ctx, tenantID, `WHERE k.tenant_id = $1 AND k.removal_job = $2`, result.JobKey)
		if err != nil {
			return connector.HSMReport{}, err
		}
		for _, k := range keys {
			removes = append(removes, k.KeyObject)
		}
	}
	bases := device.ObjectBases(target.Config)
	keep := func(o connector.HSMObjects, keys []string) (connector.HSMObjects, bool) {
		if !slices.Contains(keys, o.Key) {
			return o, false
		}
		if !device.OwnCertificate(o.Cert, bases...) {
			o.Cert = ""
		}
		if !device.OwnCertificate(o.Chain, bases...) {
			o.Chain = ""
		}
		return o, true
	}
	out := result.Report
	out.Made, out.Restored, out.Removed, out.Remained, out.Kept = nil, nil, nil, nil, nil
	if made := result.Report.Made; made != nil {
		if o, ok := keep(*made, makes); ok {
			out.Made = &o
		}
	}
	if restored := result.Report.Restored; restored != nil {
		if o, ok := keep(*restored, restores); ok {
			out.Restored = &o
		}
	}
	for _, list := range []struct {
		from []connector.HSMObjects
		to   *[]connector.HSMObjects
	}{{result.Report.Removed, &out.Removed}, {result.Report.Remained, &out.Remained}, {result.Report.Kept, &out.Kept}} {
		for _, o := range list.from {
			if o, ok := keep(o, removes); ok {
				*list.to = append(*list.to, o)
			}
		}
	}
	// What a slot served before counts only with the change that replaced it.
	out.Bound = out.Bound && out.Made != nil
	if out.Made == nil && out.Restored == nil {
		out.Previous = nil
	}
	return out, nil
}

// Key is one key that trstctl had made in an HSM.
type Key struct {
	TargetID    string     `json:"target_id"`
	Destination string     `json:"destination,omitempty"`
	KeyObject   string     `json:"key_object"`
	IdentityID  string     `json:"identity_id,omitempty"`
	State       string     `json:"state"`
	Custody     string     `json:"custody,omitempty"`
	KeyID       string     `json:"key_id,omitempty"`
	KeyStorage  string     `json:"key_storage,omitempty"`
	Partition   string     `json:"partition,omitempty"`
	Unit        string     `json:"unit,omitempty"`
	Fingerprint string     `json:"certificate_fingerprint,omitempty"`
	PreviousKey string     `json:"previous_key_object,omitempty"`
	MadeAt      *time.Time `json:"made_at,omitempty"`
	BoundAt     *time.Time `json:"bound_at,omitempty"`
	ReadAt      *time.Time `json:"read_at,omitempty"`
	KeepUntil   *time.Time `json:"keep_until,omitempty"`
	RemovedAt   *time.Time `json:"removed_at,omitempty"`
	Why         string     `json:"why,omitempty"`
	SetUpBy     string     `json:"set_up_by,omitempty"`
	MarkedBy    string     `json:"removal_marked_by,omitempty"`
	MarkedAt    *time.Time `json:"removal_marked_at,omitempty"`
	LicenseNote string     `json:"license_note,omitempty"`

	cert, chain, job string
	previous         connector.HSMObjects
}

func (s *Service) keys(ctx context.Context, tenantID, where string, args ...any) ([]Key, error) {
	var out []Key
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		out = nil
		rows, err := tx.Query(ctx, `SELECT k.target_id::text, coalesce(t.name, ''), k.key_object, k.identity_id, k.state, k.key_id,
				k.key_storage, k.key_partition, k.unit, k.fingerprint, k.previous, k.made_at, k.bound_at, k.read_at, k.keep_until,
				k.removed_at, k.why, coalesce(d.set_up_by, ''), k.marked_by, k.marked_at, k.cert, k.chain, k.removal_job
			FROM appliance_hsm_keys k
			LEFT JOIN deployment_targets t ON t.tenant_id = k.tenant_id AND t.id = k.target_id
			LEFT JOIN appliance_hsm_destinations d ON d.tenant_id = k.tenant_id AND d.target_id = k.target_id
			`+where+` ORDER BY k.target_id, k.event_sequence DESC, k.key_object`, append([]any{tenantID}, args...)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k Key
			var previous []byte
			if err := rows.Scan(&k.TargetID, &k.Destination, &k.KeyObject, &k.IdentityID, &k.State, &k.KeyID, &k.KeyStorage, &k.Partition,
				&k.Unit, &k.Fingerprint, &previous, &k.MadeAt, &k.BoundAt, &k.ReadAt, &k.KeepUntil, &k.RemovedAt, &k.Why, &k.SetUpBy,
				&k.MarkedBy, &k.MarkedAt, &k.cert, &k.chain, &k.job); err != nil {
				return err
			}
			var p *connector.HSMObjects
			if json.Unmarshal(previous, &p) == nil && p != nil {
				k.previous, k.PreviousKey = *p, p.Key
			}
			out = append(out, k)
		}
		return rows.Err()
	})
	return out, err
}

// Keys lists every key with its custody as read from the device.
func (s *Service) Keys(ctx context.Context, tenantID string) ([]Key, error) {
	keys, err := s.keys(ctx, tenantID, `WHERE k.tenant_id = $1 AND k.state <> 'planned'`)
	note := ""
	if ends, ok := s.ends(); ok {
		note = "No new renewal with a key in the HSM starts from " + ends.Format("2 January 2006") + ". Renew the license before this certificate is due."
	}
	for i := range keys {
		k := &keys[i]
		if (k.KeyStorage == "fips" || k.KeyStorage == "nethsm") && k.ReadAt != nil {
			k.Custody = "made in the HSM of the BIG-IP, never left it; read from the device on " + k.ReadAt.UTC().Format("2 January 2006 at 15:04 UTC")
		}
		if k.State == StateInUse {
			k.LicenseNote = note
		}
	}
	return keys, err
}

// warnAhead is how long before new renewals stop that owners are told.
const warnAhead = 60 * 24 * time.Hour

func (s *Service) ends() (time.Time, bool) {
	if s.Ends == nil {
		return time.Time{}, false
	}
	at, ok := s.Ends()
	return at, ok && at.Sub(s.now()) <= warnAhead
}

var errNoSuchKey = errors.New("no such key remains in a network HSM")

// MarkRemoved records that the administrator of the HSM removed a key there.
func (s *Service) MarkRemoved(ctx context.Context, tenantID, targetID, keyObject, actor string) (Key, error) {
	find := func() (Key, bool, error) {
		keys, err := s.keys(ctx, tenantID, `WHERE k.tenant_id = $1 AND k.target_id::text || ' ' || k.key_object = $2`, targetID+" "+keyObject)
		if err != nil || len(keys) == 0 {
			return Key{}, false, err
		}
		return keys[0], true, nil
	}
	k, ok, err := find()
	if err != nil {
		return Key{}, err
	}
	if !ok || (k.State != StateRemains && k.State != StateCleared) {
		return Key{}, errNoSuchKey
	}
	if k.State == StateRemains {
		if err := record(ctx, s.Store, s.Log, tenantID, targetID+":"+keyObject, EventRemovalMarked,
			RemovalMarked{TargetID: targetID, KeyObject: keyObject, MarkedBy: actor}, nil); err != nil {
			return Key{}, err
		}
		k, _, err = find()
	}
	return k, err
}

// jobEnded reports whether a queued job will not run again.
func (s *Service) jobEnded(ctx context.Context, tenantID, key string) (bool, error) {
	var pending bool
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2 AND status = 'pending')`,
			tenantID, key).Scan(&pending)
	})
	return !pending, err
}

// Sweep asks relays to remove the keys whose overlap ended and the keys that a
// job which will not run again left behind, and tells owners ahead of a license
// that ends.
func (s *Service) Sweep(ctx context.Context) error {
	tenants, err := s.Store.ListTenants(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, t := range tenants {
		failures = append(failures, s.sweepTenant(ctx, t.TenantID), s.warnOwners(ctx, t.TenantID))
	}
	return errors.Join(failures...)
}

func (s *Service) sweepTenant(ctx context.Context, tenantID string) error {
	keys, err := s.keys(ctx, tenantID, `WHERE k.tenant_id = $1 AND k.state IN ('planned', 'made', 'kept', 'removing')`)
	if err != nil {
		return err
	}
	now := s.now()
	due := map[string][]string{}
	for _, k := range keys {
		ripe := k.State == StateKept && k.KeepUntil != nil && !k.KeepUntil.After(now)
		if k.State != StateKept {
			if ripe, err = s.jobEnded(ctx, tenantID, k.job); err != nil {
				return err
			}
		}
		if ripe {
			due[k.TargetID] = append(due[k.TargetID], k.KeyObject)
		}
	}
	for targetID, objects := range due {
		if err := s.queueRemoval(ctx, tenantID, targetID, objects); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) queueRemoval(ctx context.Context, tenantID, targetID string, objects []string) error {
	target, err := s.Store.GetDeploymentTarget(ctx, tenantID, targetID)
	if store.IsNotFound(err) || (err == nil && !target.Enabled) {
		return nil
	}
	if err != nil {
		return err
	}
	agent, err := s.Store.ValidateRelayTargetAssignment(ctx, tenantID, target.Type, target.Config)
	if err != nil {
		return nil // no relay to ask; the keys stay as recorded
	}
	var config struct {
		PasswordRef string `json:"password_ref"`
	}
	if err := json.Unmarshal(target.Config, &config); err != nil {
		return err
	}
	slices.Sort(objects)
	// Once an hour for the same keys, so that a removal that keeps failing is
	// not asked for again and again.
	key := "hsm-remove:" + targetID + ":" + crypto.SHA256Hex([]byte(strings.Join(objects, " ")))[:16] + ":" + fmt.Sprint(s.now().Unix()/3600)
	payload, err := json.Marshal(map[string]any{"connector": target.Type, "target": target.Name, "target_id": target.ID,
		"target_revision": target.RevisionID, "target_config": target.Config, "credential_refs": []string{config.PasswordRef},
		connector.NeedsApplianceHSMField: true})
	if err != nil {
		return err
	}
	return record(ctx, s.Store, s.Log, tenantID, key, EventRemovalQueued, RemovalQueued{TargetID: targetID, JobKey: key, KeyObjects: objects},
		func(ctx context.Context, tx pgx.Tx) error {
			_, err := s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: connector.ApplianceHSMRemoveKind,
				IdempotencyKey: key, Payload: payload, EffectLane: orchestrator.ConnectorTargetEffectLane(target.ID),
				RequiredAgentRole: "network", RequiredAgentID: agent})
			return err
		})
}

// warnOwners tells the owner of each certificate that is delivered to a
// destination with keys in an HSM, once, that its renewals will stop.
func (s *Service) warnOwners(ctx context.Context, tenantID string) error {
	ends, ok := s.ends()
	if !ok {
		return nil
	}
	targets, err := s.Store.ListDeploymentTargets(ctx, tenantID)
	if err != nil {
		return err
	}
	at := map[string]string{}
	for _, t := range targets {
		if t.Type == "f5" && connector.KeysInHSM(t.Config) {
			at[t.ID] = t.Name
		}
	}
	if len(at) == 0 {
		return nil
	}
	identities, err := s.Store.ListIdentities(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, identity := range identities {
		var attrs struct {
			TargetID string `json:"deployment_target_id"`
		}
		_ = json.Unmarshal(identity.Attributes, &attrs)
		name, concerned := at[attrs.TargetID]
		if !concerned {
			continue
		}
		var owner store.Owner
		if found, err := s.Store.GetOwner(ctx, tenantID, identity.OwnerID); err == nil {
			owner = found
		} else if !store.IsNotFound(err) {
			return err
		}
		key := "appliance-hsm-license:" + identity.ID + ":" + ends.Format("2006-01-02")
		day := ends.Format("2 January 2006")
		payload, err := json.Marshal(notify.Alert{Kind: notify.KindRenewalFailed, TenantID: tenantID, OperationID: key,
			IdentityID: identity.ID, Subject: identity.Name, OwnerID: identity.OwnerID, OwnerName: owner.Name, OwnerEmail: owner.Email,
			NotAfter: ends, Severity: notify.AlertSeverityWarning,
			Detail: identity.Name + " is renewed with a key in the HSM of " + name + ". From " + day + " no such renewal starts, because the " +
				"Enterprise license ends. The certificate in service keeps working until it expires. Renew the license before then, or " +
				"plan another way to renew it. See /identities?identity=" + identity.ID + "."})
		if err != nil {
			return err
		}
		if err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
			done, err := s.Store.OutboxKeyQueuedTx(ctx, tx, tenantID, key)
			if err != nil || done {
				return err
			}
			_, err = s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: notify.DestinationRenewalFailure,
				IdempotencyKey: key, Payload: payload})
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}
