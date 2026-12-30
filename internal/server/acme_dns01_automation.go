// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/crypto/secret"
	dnsacmedns "trstctl.com/trstctl/internal/dns/acmedns"
	dnsakamai "trstctl.com/trstctl/internal/dns/akamai"
	dnsazuredns "trstctl.com/trstctl/internal/dns/azuredns"
	dnscloudflare "trstctl.com/trstctl/internal/dns/cloudflare"
	"trstctl.com/trstctl/internal/dns/egress"
	dnsgoogledns "trstctl.com/trstctl/internal/dns/googledns"
	dnsns1 "trstctl.com/trstctl/internal/dns/ns1"
	dnsrfc2136 "trstctl.com/trstctl/internal/dns/rfc2136"
	dnsroute53 "trstctl.com/trstctl/internal/dns/route53"
	dnsultradns "trstctl.com/trstctl/internal/dns/ultradns"
	dnswebhook "trstctl.com/trstctl/internal/dns/webhook"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

const (
	destinationACMEDNS01Present = "acme.dns01.present"
	destinationACMEDNS01Cleanup = "acme.dns01.cleanup"

	eventACMEDNS01PluginPresented = "acme.dns01.plugin.presented"
	eventACMEDNS01PluginCleaned   = "acme.dns01.plugin.cleaned"
	eventACMEDNS01PluginDenied    = "acme.dns01.plugin.denied"
	eventACMEDNS01PluginFailed    = "acme.dns01.plugin.failed"

	dnsPluginDetailInvocationDenied = "invocation_denied"
	dnsPluginDetailDelegateFailed   = "delegate_failed"

	acmeDNS01OutboxPollInterval = 20 * time.Millisecond
	acmeDNS01OutboxWait         = 30 * time.Second
)

type servedACMEDNS01Automation struct {
	store                *store.Store
	log                  *events.Log
	outbox               *orchestrator.Outbox
	kek                  sealKeyWrapper
	crypto               tenantseal.Access
	plugins              *PluginManager
	privateEgressCeiling []string

	cnameResolver acme.CNAMEResolver
	caaResolver   acme.CAAResolver
	txtResolvers  []acme.Resolver
	// zones asks the name servers of a record; nil asks only txtResolvers.
	zones *acme.AuthoritativeDNS
	// resolverNamed says that the operator set the validation resolver.
	resolverNamed bool
	// propagationInterval spaces the propagation checks; zero uses the default.
	propagationInterval time.Duration
	// blind holds the DNS provider entries whose records cannot be seen here
	// although a CA saw them.
	blind sync.Map
}

type acmeDNS01OutboxPayload struct {
	ConfigID                      string          `json:"config_id"`
	ConfigName                    string          `json:"config_name,omitempty"`
	Provider                      string          `json:"provider"`
	Domain                        string          `json:"domain"`
	Zone                          string          `json:"zone,omitempty"`
	ChallengeDomain               string          `json:"challenge_domain,omitempty"`
	DelegationTarget              string          `json:"delegation_target,omitempty"`
	RecordName                    string          `json:"record_name"`
	Value                         string          `json:"value"`
	CredentialRefs                json.RawMessage `json:"credential_refs,omitempty"`
	Config                        json.RawMessage `json:"config,omitempty"`
	AllowPrivateEndpoint          bool            `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs            []string        `json:"private_egress_cidrs,omitempty"`
	PrivateEgressAdmissionVersion int             `json:"private_egress_admission_version,omitempty"`
	QualificationID               string          `json:"qualification_id,omitempty"`
	QualificationStatus           string          `json:"qualification_status,omitempty"`
	PropagationStatus             string          `json:"propagation_status,omitempty"`
	FailureStage                  string          `json:"failure_stage,omitempty"`
	ErrorCategory                 string          `json:"error_category,omitempty"`
	RecoveryOf                    string          `json:"recovery_of,omitempty"`
	LookedAt                      string          `json:"looked_at,omitempty"`
	// PersistDelegationTarget (P1-L4) is the CNAME target the config's
	// _validation-persist names point at, when it is not DelegationTarget.
	PersistDelegationTarget string `json:"persist_delegation_target,omitempty"`
	// PublishBefore (Unix seconds) ends the time in which a queued publish may
	// still happen: later, the order that asked for the record is over.
	PublishBefore int64 `json:"publish_before,omitempty"`
	egressOptions netsec.SafeClientOptions
}

type acmeDNS01RecordEvent struct {
	ConfigID        string `json:"config_id"`
	Provider        string `json:"provider"`
	Domain          string `json:"domain"`
	RecordName      string `json:"record_name"`
	OutboxID        int64  `json:"outbox_id"`
	QualificationID string `json:"qualification_id,omitempty"`
}

func newServedACMEDNS01Automation(st *store.Store, log *events.Log, outbox *orchestrator.Outbox, kek sealKeyWrapper, plugins *PluginManager, tenantCrypto ...tenantseal.Access) *servedACMEDNS01Automation {
	var access tenantseal.Access
	if len(tenantCrypto) > 0 {
		access = tenantCrypto[0]
	}
	return &servedACMEDNS01Automation{store: st, log: log, outbox: outbox, kek: kek, crypto: access, plugins: plugins}
}

func (a *servedACMEDNS01Automation) Present(ctx context.Context, tenantID, domain, _ string, keyAuth string) (func(context.Context) error, error) {
	if a == nil || a.store == nil || a.outbox == nil {
		return nil, errors.New("acme: served dns-01 automation is not configured")
	}
	tenantID = strings.TrimSpace(tenantID)
	domain = strings.TrimSpace(domain)
	if tenantID == "" || domain == "" {
		return nil, errors.New("acme: served dns-01 automation requires tenant and domain")
	}
	// Standard ACME clients may publish their own proof. Only a zone the tenant
	// actually configured belongs to this publisher. The caller still runs the
	// DNS-01 validator; this does not authorize an order or accept a TXT value.
	_, managed, err := a.AllowedMethods(ctx, tenantID, domain)
	if err != nil {
		return nil, err
	}
	if !managed {
		return nil, nil
	}
	cfg, err := a.selectProviderConfig(ctx, tenantID, domain)
	if err != nil {
		return nil, err
	}
	if err := a.enforceLiveCAA(ctx, domain, cfg); err != nil {
		return nil, err
	}
	recordName := acme.DNS01RecordName(domain)
	value := acme.DNS01RecordValue(keyAuth)
	return a.presentRecord(ctx, tenantID, cfg, domain, recordName, value)
}

// presentRecord publishes one TXT record and returns its retraction. The removal
// is queued with the publish, so that the record goes also when nobody retracts it.
//
// Split out of Present so the upstream client solver (epic B7) publishes
// through exactly this path rather than a second one. Two publish paths would
// drift, and the one that drifts is always the one exercised less — which here
// would be the one that runs unattended every validation cycle.
func (a *servedACMEDNS01Automation) presentRecord(ctx context.Context, tenantID string, cfg store.ACMEDNS01ProviderConfig, domain, recordName, value string) (func(context.Context) error, error) {
	payload, presentKey, cleanupKey := dns01Publication(cfg, domain, recordName, value)
	if err := a.queuePublish(ctx, tenantID, presentKey, cleanupKey, payload); err != nil {
		return nil, fmt.Errorf("acme: dns-01 present %s: %w", recordName, err)
	}
	if _, err := a.waitOutboxDeliveredRecord(ctx, tenantID, destinationACMEDNS01Present, presentKey); err != nil {
		// Refused, abandoned or lost on the way: whatever did reach the zone
		// goes now rather than at the end of the waiting time.
		err = errors.Join(err, a.outbox.Expedite(context.WithoutCancel(ctx), tenantID, cleanupKey))
		err = a.zoneRetry(tenantID, payload, err)
		return nil, fmt.Errorf("acme: dns-01 present %s: %w", recordName, err)
	}
	return func(cleanupCtx context.Context) error {
		if err := a.outbox.Expedite(cleanupCtx, tenantID, cleanupKey); err != nil {
			return err
		}
		_, err := a.waitOutboxDeliveredRecord(cleanupCtx, tenantID, destinationACMEDNS01Cleanup, cleanupKey)
		return err
	}, nil
}

// presentStanding publishes a record that is meant to stay, such as the one of
// dns-persist-01. No removal is queued for it.
func (a *servedACMEDNS01Automation) presentStanding(ctx context.Context, tenantID string, cfg store.ACMEDNS01ProviderConfig, domain, recordName, value string) error {
	payload, presentKey, _ := dns01Publication(cfg, domain, recordName, value)
	if err := a.enqueueAndWait(ctx, tenantID, destinationACMEDNS01Present, presentKey, payload); err != nil {
		return fmt.Errorf("acme: present the standing record %s: %w", recordName, a.zoneRetry(tenantID, payload, err))
	}
	return nil
}

// zoneRetry keeps the parent order from spending its next validation
// attempt waiting for the circuit that just blocked its TXT update.
func (a *servedACMEDNS01Automation) zoneRetry(tenantID string, payload acmeDNS01OutboxPayload, err error) error {
	if delay := a.outbox.CircuitRetryDelay(tenantID, dns01Lane(payload)); delay > 0 {
		return orchestrator.RetryNoSoonerThan(err, delay)
	}
	return err
}

// dns01Publication is the command that publishes one TXT record, with its key and
// the key of its removal.
func dns01Publication(cfg store.ACMEDNS01ProviderConfig, domain, recordName, value string) (payload acmeDNS01OutboxPayload, presentKey, cleanupKey string) {
	payload = acmeDNS01OutboxPayload{
		ConfigID:                      cfg.ID,
		Provider:                      cfg.Provider,
		Domain:                        domain,
		Zone:                          cfg.Zone,
		ChallengeDomain:               cfg.ChallengeDomain,
		DelegationTarget:              cfg.DelegationTarget,
		RecordName:                    recordName,
		Value:                         value,
		CredentialRefs:                cfg.CredentialRefs,
		Config:                        cfg.Config,
		AllowPrivateEndpoint:          cfg.AllowPrivateEndpoint,
		PrivateEgressCIDRs:            append([]string(nil), cfg.PrivateEgressCIDRs...),
		PrivateEgressAdmissionVersion: cfg.PrivateEgressAdmissionVersion,
	}
	payload.PersistDelegationTarget = cfg.PersistDelegationTarget
	// The key carries a per-publish nonce, and it has to.
	//
	// Keyed on (config, record, value) alone, a SECOND solve of the same
	// authorization — a retried order, the same token, therefore the same key
	// authorization and the same TXT value — found the earlier row already
	// enqueued and delivered, and returned success. But that first publish had
	// been retracted when its attempt finished, so the solver reported a record
	// live in DNS that was not there, the authority found nothing, and the
	// authorization went invalid with no failure anywhere in trstctl.
	//
	// AN-5 is preserved where it is meant to apply: a retried DELIVERY of one
	// enqueued row is still deduplicated by the same key. What is no longer
	// deduplicated is two separate publish intents, which are genuinely two
	// effects because the first one was undone. Republishing an identical TXT
	// value is an upsert at every supported provider, so the cost of being
	// wrong in this direction is nothing.
	publishNonce := uuid.NewString()
	presentKey = acmeDNS01IdempotencyKey(destinationACMEDNS01Present, cfg.ID, recordName, value+"#"+publishNonce)
	// The cleanup pairs with THIS publish, so it carries the same nonce: a
	// retraction deduplicated against an earlier attempt's cleanup would leave
	// this attempt's record live in public DNS.
	cleanupKey = acmeDNS01IdempotencyKey(destinationACMEDNS01Cleanup, cfg.ID, recordName, value+"#"+publishNonce)
	return payload, presentKey, cleanupKey
}

// dns01RecordKept is how long a published record may stand before trstctl removes
// it on its own, when the order that needed it never asked: after a crash, a
// restart or an abandoned order. A provider with a long propagation budget
// keeps its records longer (dns01KeptFor).
const dns01RecordKept = 15 * time.Minute

// queuePublish records the publish and its removal in one transaction, so no
// record can reach a zone without its removal already being queued.
func (a *servedACMEDNS01Automation) queuePublish(ctx context.Context, tenantID, presentKey, cleanupKey string, payload acmeDNS01OutboxPayload) error {
	removal, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	kept := time.Now().UTC().Add(dns01KeptFor(payload.Config))
	payload.PublishBefore = kept.Unix()
	publish, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := a.outbox.EnqueueIfAbsent(ctx, tx, dns01Entry(tenantID, destinationACMEDNS01Present, presentKey, payload, publish)); err != nil {
			return err
		}
		later := dns01Entry(tenantID, destinationACMEDNS01Cleanup, cleanupKey, payload, removal)
		later.NotBefore = kept
		_, err := a.outbox.EnqueueIfAbsent(ctx, tx, later)
		return err
	})
}

func dns01Entry(tenantID, destination, key string, payload acmeDNS01OutboxPayload, body []byte) orchestrator.Entry {
	return orchestrator.Entry{TenantID: tenantID, Destination: destination, IdempotencyKey: key, Payload: body,
		EffectLane: dns01Lane(payload)}
}

// dns01Lane is the one lane of a zone, whatever is done to it: a record set is read
// and written back, so a publish and a removal side by side could undo each other.
// One DNS server's trouble holds back its own zone only.
func dns01Lane(payload acmeDNS01OutboxPayload) string {
	if zone := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(payload.Zone), ".")); zone != "" {
		return "acme.dns01:zone:" + zone
	}
	return "acme.dns01:config:" + payload.ConfigID
}

// pairedDNS01Key is the key of the publish that belongs to a removal, or of the
// removal that belongs to a publish.
func pairedDNS01Key(key, from, to string) string { return to + strings.TrimPrefix(key, from) }

// publishIsOver says whether a queued publish must not happen any more: its time
// has passed, or its removal is already due or done.
func (a *servedACMEDNS01Automation) publishIsOver(ctx context.Context, m orchestrator.Message, payload acmeDNS01OutboxPayload) (bool, error) {
	now := time.Now().UTC()
	if payload.PublishBefore != 0 && now.Unix() >= payload.PublishBefore {
		return true, nil
	}
	return a.outboxRowExists(ctx, m.TenantID,
		pairedDNS01Key(m.IdempotencyKey, destinationACMEDNS01Present, destinationACMEDNS01Cleanup),
		`(status <> 'pending' OR next_attempt_at <= $3)`, now)
}

func (a *servedACMEDNS01Automation) outboxRowExists(ctx context.Context, tenantID, key, condition string, args ...any) (bool, error) {
	var found bool
	err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2 AND `+condition+`)`,
			append([]any{tenantID, key}, args...)...).Scan(&found)
	})
	return found, err
}

func (a *servedACMEDNS01Automation) Deliver(ctx context.Context, m orchestrator.Message) error {
	if a == nil || a.store == nil || a.log == nil {
		return errors.New("server: acme dns-01 automation is not configured")
	}
	var payload acmeDNS01OutboxPayload
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return fmt.Errorf("server: decode acme dns-01 payload: %w", err)
	}
	if payload.ConfigID == "" || payload.Provider == "" || payload.Domain == "" || payload.RecordName == "" || payload.Value == "" {
		return errors.New("server: acme dns-01 payload requires config_id, provider, domain, record_name, and value")
	}
	switch m.Destination {
	case destinationACMEDNS01Present:
		if over, err := a.publishIsOver(ctx, m, payload); err != nil || over {
			return err
		}
	case destinationACMEDNS01Cleanup:
		// A publish that is running now could land after this removal.
		if running, err := a.outboxRowExists(ctx, m.TenantID,
			pairedDNS01Key(m.IdempotencyKey, destinationACMEDNS01Cleanup, destinationACMEDNS01Present), `status = 'processing'`); err != nil {
			return err
		} else if running {
			return orchestrator.CommandFailure(errors.New("server: the publish of this record is still running"), false)
		}
		var err error
		if payload, err = a.currentAuthorityForRemoval(ctx, m.TenantID, payload); err != nil {
			return orchestrator.KeepTrying(orchestrator.CommandFailure(err, false))
		}
	}
	// A removal stays owed until it succeeds.
	owed := func(err error) error {
		if m.Destination == destinationACMEDNS01Cleanup {
			return orchestrator.KeepTrying(err)
		}
		return err
	}
	provider, err := a.providerForPayload(ctx, m.TenantID, payload)
	if err != nil {
		return owed(orchestrator.CommandFailure(err, false))
	}
	provider, err = a.wrapDelegatedDNS01Provider(payload, provider)
	if err != nil {
		return owed(orchestrator.CommandFailure(err, false))
	}
	ctx, health := watchReceiver(ctx)
	health.keepAnswer = true
	refused := func(err error) error { return owed(orchestrator.WithAnswer(health.judge(err), health.dnsAnswer(err))) }
	switch m.Destination {
	case destinationACMEDNS01Present:
		if err := provider.PresentTXT(ctx, payload.RecordName, payload.Value); err != nil {
			return refused(err)
		}
		return a.appendRecordEvent(ctx, m, payload, projections.EventACMEDNS01RecordPresented)
	case destinationACMEDNS01Cleanup:
		if err := provider.CleanupTXT(ctx, payload.RecordName, payload.Value); err != nil {
			return refused(err)
		}
		return a.appendRecordEvent(ctx, m, payload, projections.EventACMEDNS01RecordCleaned)
	default:
		return fmt.Errorf("server: unsupported acme dns-01 outbox destination %q", m.Destination)
	}
}

// selectProviderConfigForUpstream is selectProviderConfig plus the upstream
// consent check (epic B7).
//
// A separate entry point rather than a flag, so the consent requirement cannot
// be forgotten at a call site: the upstream solver has no way to reach the
// unchecked selector by accident.
func (a *servedACMEDNS01Automation) selectProviderConfigForUpstream(ctx context.Context, tenantID, domain string) (store.ACMEDNS01ProviderConfig, error) {
	// The domain keeps its "*." here. Stripping it before selection — which an
	// earlier version did — silently disabled the selector's own wildcard
	// filter, because that filter is guarded by acme.IsWildcard(domain). A zone
	// with two configs, only one of them wildcard-capable, could then pick the
	// wrong one and fail the order while a config that would have worked sat
	// right beside it.
	cfg, err := a.selectProviderConfig(ctx, tenantID, domain, upstreamDVConsented)
	if err != nil {
		return store.ACMEDNS01ProviderConfig{}, err
	}
	return cfg, nil
}

// upstreamDVConsented filters selection to configs an operator has enabled for
// upstream domain validation.
//
// Consent is evaluated among configs at the most specific matching scope. Two
// configs at that same scope can differ in consent, but a broad parent config
// must not override a child's explicit refusal. The error when nothing is
// consented still names the flag, so the operator can repair the right scope.
func upstreamDVConsented(cfg store.ACMEDNS01ProviderConfig) bool { return cfg.AllowUpstreamDV }

func (a *servedACMEDNS01Automation) selectProviderConfig(ctx context.Context, tenantID, domain string, extra ...func(store.ACMEDNS01ProviderConfig) bool) (store.ACMEDNS01ProviderConfig, error) {
	configs, err := a.store.ListACMEDNS01ProviderConfigs(ctx, tenantID)
	if err != nil {
		return store.ACMEDNS01ProviderConfig{}, err
	}
	matches := mostSpecificDNS01ProviderConfigs(configs, domain)
	if len(matches) == 0 {
		return store.ACMEDNS01ProviderConfig{}, fmt.Errorf("%w: %s", acme.ErrNoDNS01ProviderConfig, domain)
	}
	rejectedByExtra := false
	methodBlocked := false
	wildcardBlocked := false
	eligible := make([]store.ACMEDNS01ProviderConfig, 0, len(matches))
	for _, cfg := range matches {
		if !stringIn(acme.ChallengeDNS01, cfg.AllowedMethods) {
			methodBlocked = true
			continue
		}
		if acme.IsWildcard(domain) && !cfg.AllowWildcards {
			wildcardBlocked = true
			continue
		}
		if !allExtraPredicatesPass(cfg, extra) {
			// Remembered so the error can say WHY: a config covering this zone
			// exists and was rejected by an operator-settable flag, which is a
			// different problem from no config at all.
			rejectedByExtra = true
			continue
		}
		eligible = append(eligible, cfg)
	}
	if len(eligible) == 1 {
		return eligible[0], nil
	}
	if len(eligible) > 1 {
		return store.ACMEDNS01ProviderConfig{}, fmt.Errorf(
			"server: multiple DNS-01 provider configs cover %s at the same specificity; narrow their zones or remove the duplicate", domain)
	}
	if rejectedByExtra {
		return store.ACMEDNS01ProviderConfig{}, fmt.Errorf(
			"server: a DNS-01 provider config covers %s at the most specific scope but none is enabled for upstream "+
				"domain validation; enable allow_upstream_dv on the one that should publish "+
				"challenge records into that zone on an external CA's behalf", domain)
	}
	if wildcardBlocked {
		return store.ACMEDNS01ProviderConfig{}, fmt.Errorf("%w: most-specific provider config for %s denies wildcard issuance", acme.ErrNoDNS01ProviderConfig, domain)
	}
	if methodBlocked {
		return store.ACMEDNS01ProviderConfig{}, fmt.Errorf("%w: most-specific provider config for %s does not allow dns-01", acme.ErrNoDNS01ProviderConfig, domain)
	}
	return store.ACMEDNS01ProviderConfig{}, fmt.Errorf("%w: %s", acme.ErrNoDNS01ProviderConfig, domain)
}

func mostSpecificDNS01ProviderConfigs(configs []store.ACMEDNS01ProviderConfig, domain string) []store.ACMEDNS01ProviderConfig {
	best := 0
	var matches []store.ACMEDNS01ProviderConfig
	for _, cfg := range configs {
		specificity := acme.DNS01ZoneMatchSpecificity(cfg.Zone, cfg.ChallengeDomain, domain)
		if specificity == 0 || specificity < best {
			continue
		}
		if specificity > best {
			best = specificity
			matches = matches[:0]
		}
		matches = append(matches, cfg)
	}
	return matches
}

func allExtraPredicatesPass(cfg store.ACMEDNS01ProviderConfig, extra []func(store.ACMEDNS01ProviderConfig) bool) bool {
	for _, ok := range extra {
		if ok != nil && !ok(cfg) {
			return false
		}
	}
	return true
}

func (a *servedACMEDNS01Automation) AllowedMethods(ctx context.Context, tenantID, domain string) ([]string, bool, error) {
	if a == nil || a.store == nil {
		return nil, false, nil
	}
	tenantID = strings.TrimSpace(tenantID)
	domain = strings.TrimSpace(domain)
	if tenantID == "" || domain == "" {
		return nil, false, nil
	}
	configs, err := a.store.ListACMEDNS01ProviderConfigs(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	matches := mostSpecificDNS01ProviderConfigs(configs, domain)
	if len(matches) == 0 {
		return nil, false, nil
	}
	allowed := map[string]bool{}
	wildcard := acme.IsWildcard(domain)
	dns01Providers := 0
	for _, cfg := range matches {
		if wildcard && !cfg.AllowWildcards {
			continue
		}
		for _, method := range cfg.AllowedMethods {
			method = strings.TrimSpace(strings.ToLower(method))
			// A wildcard validates over DNS only: dns-01, or dns-persist-01,
			// whose standing record must then carry policy=wildcard (P1-L3).
			if wildcard && method != acme.ChallengeDNS01 && method != acme.ChallengeDNSPersist01 {
				continue
			}
			if method != "" {
				allowed[method] = true
				if method == acme.ChallengeDNS01 {
					dns01Providers++
				}
			}
		}
	}
	if dns01Providers > 1 {
		return nil, true, fmt.Errorf("server: multiple DNS-01 provider configs cover %s at the same specificity; narrow their zones or remove the duplicate", domain)
	}
	methods := make([]string, 0, len(allowed))
	for _, method := range []string{acme.ChallengeHTTP01, acme.ChallengeDNS01, acme.ChallengeTLSALPN01, acme.ChallengeDNSPersist01} {
		if allowed[method] {
			methods = append(methods, method)
		}
	}
	return methods, true, nil
}

// CheckDNS01CAA checks the managed zone policy when the ACME client supplies
// its own TXT record. It performs no provider write.
func (a *servedACMEDNS01Automation) CheckDNS01CAA(ctx context.Context, tenantID, domain string) error {
	if _, managed, err := a.AllowedMethods(ctx, tenantID, domain); err != nil || !managed {
		return err
	}
	cfg, err := a.selectProviderConfig(ctx, tenantID, domain)
	if err == nil {
		return a.enforceLiveCAA(ctx, domain, cfg)
	}
	if !errors.Is(err, acme.ErrNoDNS01ProviderConfig) {
		return err
	}
	// The managed domain allows only other methods (for example dns-persist-01
	// alone), so no dns-01 config is selectable. The CAA policy still applies
	// (M0084): enforce the issuer of every most-specific config that covers the
	// name, whatever methods it allows.
	configs, listErr := a.store.ListACMEDNS01ProviderConfigs(ctx, tenantID)
	if listErr != nil {
		return listErr
	}
	wildcard := acme.IsWildcard(domain)
	for _, c := range mostSpecificDNS01ProviderConfigs(configs, domain) {
		if wildcard && !c.AllowWildcards {
			continue
		}
		if err := a.enforceLiveCAA(ctx, domain, c); err != nil {
			return err
		}
	}
	return nil
}

// CheckTenantCAA applies the tenant's own CAA issuer, when it has set one, to
// one name of an order (M0084). mail checks an S/MIME order's mail domain
// against the issuemail property.
func (a *servedACMEDNS01Automation) CheckTenantCAA(ctx context.Context, tenantID, name string, mail bool) error {
	policy, found, err := a.store.ACMECAAPolicyFor(ctx, tenantID)
	if err != nil {
		return err
	}
	issuer := strings.TrimSpace(policy.IssuerDomain)
	if !found || issuer == "" {
		return nil
	}
	resolver := a.caaResolver
	if resolver == nil {
		resolver = acme.DefaultCAAResolver()
	}
	checker := acme.CAAChecker{Resolver: resolver, IssuerDomain: issuer, Mail: mail}
	if err := checker.Check(ctx, name, acme.IsWildcard(name)); err != nil {
		return fmt.Errorf("acme: the tenant CAA policy rejected %s: %w", name, err)
	}
	return nil
}

func (a *servedACMEDNS01Automation) enforceLiveCAA(ctx context.Context, domain string, cfg store.ACMEDNS01ProviderConfig) error {
	issuer := strings.TrimSpace(cfg.CAAIssuerDomain)
	if issuer == "" {
		return nil
	}
	resolver := a.caaResolver
	if resolver == nil {
		resolver = acme.DefaultCAAResolver()
	}
	checker := acme.CAAChecker{Resolver: resolver, IssuerDomain: issuer}
	if err := checker.Check(ctx, domain, acme.IsWildcard(domain)); err != nil {
		return fmt.Errorf("acme: live CAA policy rejected %s: %w", domain, err)
	}
	return nil
}

func (a *servedACMEDNS01Automation) enqueueAndWait(ctx context.Context, tenantID, destination, idempotencyKey string, payload acmeDNS01OutboxPayload) error {
	_, err := a.enqueueAndWaitRecord(ctx, tenantID, destination, idempotencyKey, payload)
	return err
}

func (a *servedACMEDNS01Automation) enqueueAndWaitRecord(ctx context.Context, tenantID, destination, idempotencyKey string, payload acmeDNS01OutboxPayload) (orchestrator.Record, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return orchestrator.Record{}, err
	}
	if err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := a.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: tenantID, Destination: destination, IdempotencyKey: idempotencyKey, Payload: body,
			EffectLane: dns01Lane(payload),
		})
		return err
	}); err != nil {
		return orchestrator.Record{}, err
	}
	return a.waitOutboxDeliveredRecord(ctx, tenantID, destination, idempotencyKey)
}

func (a *servedACMEDNS01Automation) waitOutboxDeliveredRecord(ctx context.Context, tenantID, destination, idempotencyKey string) (orchestrator.Record, error) {
	// A delivery to a CA may take hours; one change of the zone may not.
	waitCtx, cancel := context.WithTimeout(ctx, acmeDNS01OutboxWait)
	defer cancel()

	ticker := time.NewTicker(acmeDNS01OutboxPollInterval)
	defer ticker.Stop()
	// What the DNS side last said, which a wait that runs out still reports.
	var last orchestrator.Record
	timedOut := func(cause error) error {
		if strings.HasPrefix(last.LastError, dnsAnswerPrefix) {
			return dnsRefusal(last.LastError)
		}
		return fmt.Errorf("outbox delivery timed out: %w", cause)
	}
	for {
		rec, ok, err := a.outboxRecord(waitCtx, tenantID, destination, idempotencyKey)
		if err != nil {
			if waitCtx.Err() != nil {
				return last, timedOut(waitCtx.Err())
			}
			return rec, err
		}
		if ok {
			last = rec
			// A change that the DNS side refused a few times keeps being tried
			// in the background; the caller is told now instead of after its
			// whole wait.
			refused := strings.HasPrefix(rec.LastError, dnsAnswerPrefix)
			switch {
			case rec.Status == "delivered":
				return rec, nil
			case rec.Status == "failed" && rec.LastError == "":
				return rec, errors.New("outbox delivery failed")
			case rec.Status == "failed" && !refused:
				return rec, errors.New(rec.LastError)
			case rec.Status == "failed" || rec.Status == "pending" && rec.Attempts >= 3 && refused:
				return rec, dnsRefusal(rec.LastError)
			}
		}
		select {
		case <-waitCtx.Done():
			return last, timedOut(waitCtx.Err())
		case <-ticker.C:
		}
	}
}

// dnsRefusal carries the DNS side's sentence to the order, which shows it.
func dnsRefusal(sentence string) error { return ca.Answered(errors.New(sentence), sentence) }

func (a *servedACMEDNS01Automation) outboxRecord(ctx context.Context, tenantID, destination, idempotencyKey string) (orchestrator.Record, bool, error) {
	var rec orchestrator.Record
	var facts []byte
	err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT id, tenant_id::text, destination, payload, idempotency_key, status, attempts, COALESCE(last_error, ''), last_error_facts
			   FROM outbox
			  WHERE tenant_id = $1 AND destination = $2 AND idempotency_key = $3
			  ORDER BY id
			  LIMIT 1`, tenantID, destination, idempotencyKey).
			Scan(&rec.ID, &rec.TenantID, &rec.Destination, &rec.Payload, &rec.IdempotencyKey, &rec.Status, &rec.Attempts, &rec.LastError, &facts)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return orchestrator.Record{}, false, nil
	}
	if err != nil {
		return orchestrator.Record{}, false, err
	}
	// The class alone says nothing a person can act on.
	if answer := orchestrator.ReceiverAnswer(facts); answer != "" {
		rec.LastError = answer
	}
	return rec, true, nil
}

// currentAuthorityForRemoval removes a record with what the provider config says
// now: an operator who repairs a credential, an endpoint or a network grant must
// not leave the earlier records behind. It stays the same config, provider and
// zone, and the command still removes only the value that it names.
func (a *servedACMEDNS01Automation) currentAuthorityForRemoval(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acmeDNS01OutboxPayload, error) {
	current, err := a.store.GetACMEDNS01ProviderConfig(ctx, tenantID, payload.ConfigID)
	if err != nil {
		return payload, fmt.Errorf("server: DNS-01 provider config is unavailable: %w", err)
	}
	if current.Provider != payload.Provider || current.Zone != payload.Zone {
		return payload, errors.New("server: the DNS-01 provider config now names another provider or zone; remove the record by hand")
	}
	payload.Config, payload.CredentialRefs = current.Config, current.CredentialRefs
	payload.AllowPrivateEndpoint, payload.PrivateEgressAdmissionVersion = current.AllowPrivateEndpoint, current.PrivateEgressAdmissionVersion
	payload.PrivateEgressCIDRs = append([]string(nil), current.PrivateEgressCIDRs...)
	return payload, nil
}

func (a *servedACMEDNS01Automation) providerForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	if a.store == nil {
		return nil, errors.New("server: DNS-01 store is unavailable")
	}
	current, err := a.store.GetACMEDNS01ProviderConfig(ctx, tenantID, payload.ConfigID)
	if err != nil {
		return nil, fmt.Errorf("server: DNS-01 provider config is unavailable: %w", err)
	}
	// A queued intent cannot borrow a later private grant or keep using a
	// removed one. Compare the exact projected config and recheck today's
	// operator ceiling on every attempt, before any credential is redeemed.
	if current.Provider != payload.Provider || !sameDNS01JSON(current.Config, payload.Config) ||
		!sameDNS01JSON(current.CredentialRefs, payload.CredentialRefs) ||
		current.AllowPrivateEndpoint != payload.AllowPrivateEndpoint ||
		!slices.Equal(current.PrivateEgressCIDRs, payload.PrivateEgressCIDRs) ||
		current.PrivateEgressAdmissionVersion != payload.PrivateEgressAdmissionVersion {
		return nil, errors.New("server: DNS-01 provider config changed after enqueue")
	}
	if current.AllowPrivateEndpoint {
		if current.PrivateEgressAdmissionVersion != 1 {
			return nil, errors.New("server: DNS-01 private egress has no admitted authority")
		}
		prefixes, err := netsec.PrivateEgressWithinCeiling(current.PrivateEgressCIDRs, a.privateEgressCeiling)
		if err != nil {
			return nil, errors.New("server: DNS-01 private egress exceeds the current operator ceiling")
		}
		payload.egressOptions.AllowPrivateCIDRs = prefixes
	} else if len(current.PrivateEgressCIDRs) != 0 || current.PrivateEgressAdmissionVersion != 0 {
		return nil, errors.New("server: DNS-01 private egress has inconsistent authority")
	}
	if err := egress.Validate(payload.Provider, payload.Config, payload.egressOptions); err != nil {
		return nil, err
	}
	switch payload.Provider {
	case "route53":
		return a.route53ProviderForPayload(ctx, tenantID, payload)
	case "googledns":
		return a.googleDNSProviderForPayload(ctx, tenantID, payload)
	case "azuredns":
		return a.azureDNSProviderForPayload(ctx, tenantID, payload)
	case "cloudflare":
		return a.cloudflareProviderForPayload(ctx, tenantID, payload)
	case "rfc2136":
		return a.rfc2136ProviderForPayload(ctx, tenantID, payload)
	case "webhook":
		return a.webhookProviderForPayload(ctx, tenantID, payload)
	case "ns1":
		return a.ns1ProviderForPayload(ctx, tenantID, payload)
	case "akamai":
		return a.akamaiProviderForPayload(ctx, tenantID, payload)
	case "ultradns":
		return a.ultradnsProviderForPayload(ctx, tenantID, payload)
	case "acmedns":
		return a.acmeDNSProviderForPayload(ctx, tenantID, payload)
	default:
		if a.plugins != nil && a.plugins.HasDNS(payload.Provider) {
			return a.pluginProviderForPayload(ctx, tenantID, payload)
		}
		return nil, fmt.Errorf("server: acme dns-01 provider %q is not wired for order-time automation", payload.Provider)
	}
}

func sameDNS01JSON(a, b json.RawMessage) bool {
	var first, second any
	return json.Unmarshal(a, &first) == nil && json.Unmarshal(b, &second) == nil && reflect.DeepEqual(first, second)
}

func (a *servedACMEDNS01Automation) route53ProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		HostedZoneID string `json:"hosted_zone_id"`
		AccessKeyID  string `json:"access_key_id,omitempty"`
		Endpoint     string `json:"endpoint,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode route53 dns-01 config: %w", err)
	}
	accessKeyID := strings.TrimSpace(cfg.AccessKeyID)
	if accessKeyID == "" {
		var err error
		accessKeyID, err = a.secretRefString(ctx, tenantID, payload.CredentialRefs, "aws_access_key_ref")
		if err != nil {
			return nil, err
		}
	}
	secretAccessKey, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "aws_secret_key_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(secretAccessKey)
	sessionToken, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "aws_session_token_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(sessionToken)
	if err := requireACMEDNS01Fields("route53", map[string]string{
		"hosted_zone_id": cfg.HostedZoneID,
		"access_key_id":  accessKeyID,
	}); err != nil {
		return nil, err
	}
	if len(secretAccessKey) == 0 {
		return nil, errors.New("server: route53 dns-01 credential ref aws_secret_key_ref is required")
	}
	opts := []dnsroute53.Option{dnsroute53.WithHTTPClient(dnsAPIClient(payload.egressOptions))}
	if endpoint := strings.TrimSpace(cfg.Endpoint); endpoint != "" {
		opts = append(opts, dnsroute53.WithEndpoint(endpoint))
	}
	return dnsroute53.New(cfg.HostedZoneID, dnsroute53.Credentials{
		AccessKeyID: accessKeyID, SecretAccessKey: secretAccessKey, SessionToken: sessionToken,
	}, opts...), nil
}

func (a *servedACMEDNS01Automation) googleDNSProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Project     string `json:"project"`
		ManagedZone string `json:"managed_zone"`
		Endpoint    string `json:"endpoint,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode googledns dns-01 config: %w", err)
	}
	token, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "oauth_token_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(token)
	if err := requireACMEDNS01Fields("googledns", map[string]string{"project": cfg.Project, "managed_zone": cfg.ManagedZone}); err != nil {
		return nil, err
	}
	if len(token) == 0 {
		return nil, errors.New("server: googledns dns-01 credential ref oauth_token_ref is required")
	}
	opts := []dnsgoogledns.Option{dnsgoogledns.WithHTTPClient(dnsAPIClient(payload.egressOptions))}
	if endpoint := strings.TrimSpace(cfg.Endpoint); endpoint != "" {
		opts = append(opts, dnsgoogledns.WithEndpoint(endpoint))
	}
	return dnsgoogledns.New(cfg.Project, cfg.ManagedZone, dnsgoogledns.Credentials{BearerToken: token}, opts...), nil
}

func (a *servedACMEDNS01Automation) azureDNSProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		SubscriptionID string `json:"subscription_id"`
		ResourceGroup  string `json:"resource_group"`
		Zone           string `json:"zone,omitempty"`
		Endpoint       string `json:"endpoint,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode azuredns dns-01 config: %w", err)
	}
	if strings.TrimSpace(cfg.Zone) == "" {
		cfg.Zone = payloadZoneFallback(payload)
	}
	token, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "aad_token_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(token)
	if err := requireACMEDNS01Fields("azuredns", map[string]string{"subscription_id": cfg.SubscriptionID, "resource_group": cfg.ResourceGroup, "zone": cfg.Zone}); err != nil {
		return nil, err
	}
	if len(token) == 0 {
		return nil, errors.New("server: azuredns dns-01 credential ref aad_token_ref is required")
	}
	opts := []dnsazuredns.Option{dnsazuredns.WithHTTPClient(dnsAPIClient(payload.egressOptions))}
	if endpoint := strings.TrimSpace(cfg.Endpoint); endpoint != "" {
		opts = append(opts, dnsazuredns.WithEndpoint(endpoint))
	}
	return dnsazuredns.New(cfg.SubscriptionID, cfg.ResourceGroup, cfg.Zone, dnsazuredns.Credentials{BearerToken: token}, opts...), nil
}

func (a *servedACMEDNS01Automation) cloudflareProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		ZoneID   string `json:"zone_id"`
		Endpoint string `json:"endpoint,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode cloudflare dns-01 config: %w", err)
	}
	token, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "api_token_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(token)
	if err := requireACMEDNS01Fields("cloudflare", map[string]string{"zone_id": cfg.ZoneID}); err != nil {
		return nil, err
	}
	if len(token) == 0 {
		return nil, errors.New("server: cloudflare dns-01 credential ref api_token_ref is required")
	}
	opts := []dnscloudflare.Option{dnscloudflare.WithHTTPClient(dnsAPIClient(payload.egressOptions))}
	if endpoint := strings.TrimSpace(cfg.Endpoint); endpoint != "" {
		opts = append(opts, dnscloudflare.WithEndpoint(endpoint))
	}
	return dnscloudflare.New(cfg.ZoneID, dnscloudflare.Credentials{APIToken: token}, opts...), nil
}

func (a *servedACMEDNS01Automation) rfc2136ProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Server      string `json:"server"`
		Zone        string `json:"zone,omitempty"`
		TSIGKeyName string `json:"tsig_key_name,omitempty"`
		TTL         uint32 `json:"ttl,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode rfc2136 dns-01 config: %w", err)
	}
	if strings.TrimSpace(cfg.Zone) == "" {
		cfg.Zone = payloadZoneFallback(payload)
	}
	tsigSecret, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "tsig_secret_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(tsigSecret)
	if err := requireACMEDNS01Fields("rfc2136", map[string]string{"server": cfg.Server, "zone": cfg.Zone}); err != nil {
		return nil, err
	}
	opts := []dnsrfc2136.Option{dnsrfc2136.WithEgressPolicy(payload.egressOptions)}
	if cfg.TTL > 0 {
		opts = append(opts, dnsrfc2136.WithTTL(cfg.TTL))
	}
	return dnsrfc2136.New(cfg.Server, cfg.Zone, dnsrfc2136.Credentials{KeyName: cfg.TSIGKeyName, Secret: tsigSecret}, opts...), nil
}

func (a *servedACMEDNS01Automation) webhookProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Endpoint string `json:"endpoint"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode webhook dns-01 config: %w", err)
	}
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	if cfg.Endpoint == "" {
		return nil, errors.New("server: webhook dns-01 config requires endpoint")
	}
	token, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "bearer_token_ref")
	if err != nil {
		return nil, err
	}
	provider := dnswebhook.New(cfg.Endpoint, dnswebhook.Credentials{BearerToken: token}, dnswebhook.WithHTTPClient(dnsAPIClient(payload.egressOptions)))
	secret.Wipe(token)
	return provider, nil
}

func (a *servedACMEDNS01Automation) ns1ProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Zone     string `json:"zone,omitempty"`
		Endpoint string `json:"endpoint,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode ns1 dns-01 config: %w", err)
	}
	if strings.TrimSpace(cfg.Zone) == "" {
		cfg.Zone = payloadZoneFallback(payload)
	}
	apiKey, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "api_key_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(apiKey)
	if err := requireACMEDNS01Fields("ns1", map[string]string{"zone": cfg.Zone}); err != nil {
		return nil, err
	}
	if len(apiKey) == 0 {
		return nil, errors.New("server: ns1 dns-01 credential ref api_key_ref is required")
	}
	opts := []dnsns1.Option{dnsns1.WithHTTPClient(dnsAPIClient(payload.egressOptions))}
	if endpoint := strings.TrimSpace(cfg.Endpoint); endpoint != "" {
		opts = append(opts, dnsns1.WithEndpoint(endpoint))
	}
	return dnsns1.New(cfg.Zone, dnsns1.Credentials{APIKey: apiKey}, opts...), nil
}

func (a *servedACMEDNS01Automation) akamaiProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Zone     string `json:"zone,omitempty"`
		Endpoint string `json:"endpoint"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode akamai dns-01 config: %w", err)
	}
	if strings.TrimSpace(cfg.Zone) == "" {
		cfg.Zone = payloadZoneFallback(payload)
	}
	clientToken, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "client_token_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(clientToken)
	clientSecret, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "client_secret_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(clientSecret)
	accessToken, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "access_token_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(accessToken)
	if err := requireACMEDNS01Fields("akamai", map[string]string{"zone": cfg.Zone, "endpoint": cfg.Endpoint}); err != nil {
		return nil, err
	}
	if len(clientToken) == 0 || len(clientSecret) == 0 || len(accessToken) == 0 {
		return nil, errors.New("server: akamai dns-01 credential refs client_token_ref, client_secret_ref, and access_token_ref are required")
	}
	return dnsakamai.New(cfg.Zone, dnsakamai.Credentials{
		ClientToken: clientToken, ClientSecret: clientSecret, AccessToken: accessToken,
	}, dnsakamai.WithEndpoint(cfg.Endpoint), dnsakamai.WithHTTPClient(dnsAPIClient(payload.egressOptions))), nil
}

func (a *servedACMEDNS01Automation) ultradnsProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Zone     string `json:"zone,omitempty"`
		Endpoint string `json:"endpoint,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode ultradns dns-01 config: %w", err)
	}
	if strings.TrimSpace(cfg.Zone) == "" {
		cfg.Zone = payloadZoneFallback(payload)
	}
	token, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "bearer_token_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(token)
	if err := requireACMEDNS01Fields("ultradns", map[string]string{"zone": cfg.Zone}); err != nil {
		return nil, err
	}
	if len(token) == 0 {
		return nil, errors.New("server: ultradns dns-01 credential ref bearer_token_ref is required")
	}
	opts := []dnsultradns.Option{dnsultradns.WithHTTPClient(dnsAPIClient(payload.egressOptions))}
	if endpoint := strings.TrimSpace(cfg.Endpoint); endpoint != "" {
		opts = append(opts, dnsultradns.WithEndpoint(endpoint))
	}
	return dnsultradns.New(cfg.Zone, dnsultradns.Credentials{BearerToken: token}, opts...), nil
}

func (a *servedACMEDNS01Automation) acmeDNSProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Subdomain string `json:"subdomain"`
		Endpoint  string `json:"endpoint,omitempty"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode acmedns dns-01 config: %w", err)
	}
	username, err := a.secretRefString(ctx, tenantID, payload.CredentialRefs, "username_ref")
	if err != nil {
		return nil, err
	}
	password, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "password_ref")
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(password)
	if err := requireACMEDNS01Fields("acmedns", map[string]string{"subdomain": cfg.Subdomain}); err != nil {
		return nil, err
	}
	if username == "" || len(password) == 0 {
		return nil, errors.New("server: acmedns dns-01 credential refs username_ref and password_ref are required")
	}
	opts := []dnsacmedns.Option{dnsacmedns.WithHTTPClient(dnsAPIClient(payload.egressOptions))}
	if endpoint := strings.TrimSpace(cfg.Endpoint); endpoint != "" {
		opts = append(opts, dnsacmedns.WithEndpoint(endpoint))
	}
	return dnsacmedns.New(cfg.Subdomain, dnsacmedns.Credentials{Username: username, Password: password}, opts...), nil
}

func (a *servedACMEDNS01Automation) pluginProviderForPayload(ctx context.Context, tenantID string, payload acmeDNS01OutboxPayload) (acme.DNSProvider, error) {
	var cfg struct {
		Endpoint string `json:"endpoint"`
	}
	if err := decodeACMEDNS01ProviderConfig(payload.Config, &cfg); err != nil {
		return nil, fmt.Errorf("server: decode DNS plugin provider config: %w", err)
	}
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("server: DNS provider plugin %q config requires endpoint", payload.Provider)
	}
	token, err := a.secretRef(ctx, tenantID, payload.CredentialRefs, "bearer_token_ref")
	if err != nil {
		return nil, err
	}
	provider := dnswebhook.New(cfg.Endpoint, dnswebhook.Credentials{BearerToken: token}, dnswebhook.WithHTTPClient(dnsAPIClient(payload.egressOptions)))
	secret.Wipe(token)
	return &dns01PluginProvider{
		plugins: a.plugins, log: a.log, tenantID: tenantID, provider: payload.Provider,
		delegate: provider,
	}, nil
}

type dns01PluginProvider struct {
	plugins  *PluginManager
	log      *events.Log
	tenantID string
	provider string
	delegate acme.DNSProvider
}

var _ acme.DNSProvider = (*dns01PluginProvider)(nil)

func (p *dns01PluginProvider) PresentTXT(ctx context.Context, name, value string) error {
	if err := p.plugins.InvokeDNS(ctx, p.provider, dnsPluginPresentEntrypoint); err != nil {
		return errors.Join(err, p.appendEvent(ctx, eventACMEDNS01PluginDenied, name, dnsPluginDetailInvocationDenied))
	}
	if err := p.delegate.PresentTXT(ctx, name, value); err != nil {
		return errors.Join(err, p.appendEvent(ctx, eventACMEDNS01PluginFailed, name, dnsPluginDetailDelegateFailed))
	}
	return p.appendEvent(ctx, eventACMEDNS01PluginPresented, name, "")
}

func (p *dns01PluginProvider) CleanupTXT(ctx context.Context, name, value string) error {
	if err := p.plugins.InvokeDNS(ctx, p.provider, dnsPluginCleanupEntrypoint); err != nil {
		return errors.Join(err, p.appendEvent(ctx, eventACMEDNS01PluginDenied, name, dnsPluginDetailInvocationDenied))
	}
	if err := p.delegate.CleanupTXT(ctx, name, value); err != nil {
		return errors.Join(err, p.appendEvent(ctx, eventACMEDNS01PluginFailed, name, dnsPluginDetailDelegateFailed))
	}
	return p.appendEvent(ctx, eventACMEDNS01PluginCleaned, name, "")
}

func (p *dns01PluginProvider) appendEvent(ctx context.Context, eventType, recordName, detail string) error {
	if p.log == nil {
		return nil
	}
	switch eventType {
	case eventACMEDNS01PluginPresented, eventACMEDNS01PluginCleaned,
		eventACMEDNS01PluginDenied, eventACMEDNS01PluginFailed:
	default:
		return fmt.Errorf("server: unsupported DNS plugin audit event type %q", eventType)
	}
	switch detail {
	case "", dnsPluginDetailInvocationDenied, dnsPluginDetailDelegateFailed:
	default:
		return fmt.Errorf("server: unsupported DNS plugin audit diagnostic %q", detail)
	}
	data, err := json.Marshal(struct {
		Provider   string `json:"provider"`
		RecordName string `json:"record_name"`
		Detail     string `json:"detail,omitempty"`
	}{Provider: p.provider, RecordName: recordName, Detail: detail})
	if err != nil {
		return fmt.Errorf("server: marshal DNS plugin audit event: %w", err)
	}
	if _, err := p.log.Append(ctx, events.Event{Type: eventType, TenantID: p.tenantID, Data: data}); err != nil {
		return fmt.Errorf("server: append DNS plugin audit event %q: %w", eventType, err)
	}
	return nil
}

func decodeACMEDNS01ProviderConfig(raw json.RawMessage, out any) error {
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func requireACMEDNS01Fields(provider string, fields map[string]string) error {
	for name, value := range fields {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("server: %s dns-01 config requires %s", provider, name)
		}
	}
	return nil
}

func payloadZoneFallback(payload acmeDNS01OutboxPayload) string {
	for _, zone := range []string{payload.Zone, payload.ChallengeDomain} {
		if zone = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zone)), "."); zone != "" {
			return zone
		}
	}
	domain := strings.TrimSuffix(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(payload.Domain)), "*."), ".")
	if domain != "" {
		return domain
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(strings.TrimSpace(payload.RecordName), "_acme-challenge.")), ".")
}

func (a *servedACMEDNS01Automation) wrapDelegatedDNS01Provider(payload acmeDNS01OutboxPayload, provider acme.DNSProvider) (acme.DNSProvider, error) {
	target := strings.TrimSuffix(strings.TrimSpace(payload.DelegationTarget), ".")
	if target == "" {
		return provider, nil
	}
	// P1-L4: a _validation-persist name points at the config's persist
	// delegation target when it names one; otherwise at the same target as
	// _acme-challenge.
	persist := strings.TrimSuffix(strings.TrimSpace(payload.PersistDelegationTarget), ".")
	if persist != "" && strings.HasPrefix(strings.ToLower(payload.RecordName), "_validation-persist.") {
		target = persist
	}
	resolver := a.cnameResolver
	if resolver == nil {
		resolver = netsec.ExactResolver{}
	}
	return acme.DelegatingProvider{
		Base: provider,
		Resolver: acmeDNS01ExpectedCNAMEResolver{
			resolver:   resolver,
			wantTarget: target,
		},
	}, nil
}

type acmeDNS01ExpectedCNAMEResolver struct {
	resolver   acme.CNAMEResolver
	wantTarget string
}

func (r acmeDNS01ExpectedCNAMEResolver) LookupCNAME(ctx context.Context, name string) (string, error) {
	if r.resolver == nil {
		return "", errors.New("server: acme dns-01 delegation requires a CNAME resolver")
	}
	got, err := r.resolver.LookupCNAME(ctx, name)
	if err != nil {
		return "", err
	}
	want := strings.TrimSuffix(strings.TrimSpace(r.wantTarget), ".")
	got = strings.TrimSuffix(strings.TrimSpace(got), ".")
	if want == "" {
		return "", errors.New("server: acme dns-01 delegation target is empty")
	}
	if !strings.EqualFold(got, want) {
		return "", fmt.Errorf("server: acme dns-01 delegation target mismatch for %s: got %q, want %q", name, got, want)
	}
	return got, nil
}

func (a *servedACMEDNS01Automation) secretRef(ctx context.Context, tenantID string, refsJSON json.RawMessage, field string) ([]byte, error) {
	var refs map[string]string
	if len(refsJSON) > 0 {
		if err := json.Unmarshal(refsJSON, &refs); err != nil {
			return nil, fmt.Errorf("server: decode acme dns-01 credential refs: %w", err)
		}
	}
	ref := strings.TrimSpace(refs[field])
	if ref == "" {
		return nil, nil
	}
	reference, err := credref.Parse(ref)
	if err != nil {
		return nil, fmt.Errorf("server: acme dns-01 credential ref %q: %w", field, err)
	}
	if a.kek == nil {
		return nil, errors.New("server: acme dns-01 credential references require the secret store KEK")
	}
	sealed, err := readFormerlyLiteralSecretReference(ctx, a.store, tenantID, reference)
	if err != nil {
		return nil, err
	}
	value, err := openTenantValue(ctx, a.crypto, a.kek, tenantID, sealed, []byte(tenantID+"/secret-store/"+reference.Name))
	if err != nil {
		return nil, err
	}
	return value, nil
}

func (a *servedACMEDNS01Automation) secretRefString(ctx context.Context, tenantID string, refsJSON json.RawMessage, field string) (string, error) {
	value, err := a.secretRef(ctx, tenantID, refsJSON, field)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(value)
	return strings.TrimSpace(string(value)), nil
}

func (a *servedACMEDNS01Automation) appendRecordEvent(ctx context.Context, m orchestrator.Message, payload acmeDNS01OutboxPayload, eventType string) error {
	body, err := json.Marshal(newACMEDNS01RecordEvent(m, payload))
	if err != nil {
		return err
	}
	_, err = a.log.Append(ctx, events.Event{Type: eventType, TenantID: m.TenantID, Data: body})
	return err
}

// newACMEDNS01RecordEvent builds the tenant-visible record event. M0067: its
// outbox_id is an opaque handle, never the deployment-global outbox identity.
func newACMEDNS01RecordEvent(m orchestrator.Message, payload acmeDNS01OutboxPayload) acmeDNS01RecordEvent {
	return acmeDNS01RecordEvent{
		ConfigID: payload.ConfigID, Provider: payload.Provider, Domain: payload.Domain,
		RecordName: payload.RecordName, OutboxID: orchestrator.OpaqueOutboxHandle(m.TenantID, m.IdempotencyKey),
		QualificationID: payload.QualificationID,
	}
}

func acmeDNS01IdempotencyKey(destination, configID, recordName, value string) string {
	return destination + ":" + configID + ":" + recordName + ":" + value
}

func dns01ConfigMatchesDomain(cfg store.ACMEDNS01ProviderConfig, domain string) bool {
	return acme.DNS01ZoneCovers(cfg.Zone, cfg.ChallengeDomain, domain)
}

func stringIn(needle string, haystack []string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}
