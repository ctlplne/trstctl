// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/adcsforests"
	agentapi "trstctl.com/trstctl/internal/agentid/api"
	agentdelegation "trstctl.com/trstctl/internal/agentid/delegation"
	agentbrokerstore "trstctl.com/trstctl/internal/agentid/delegation/brokerstore"
	_ "trstctl.com/trstctl/internal/agentid/delegation/eventpolicy" // registers the AGID delegation privacy policies (kept out of the signer link, AN-4)
	agentstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	agentorch "trstctl.com/trstctl/internal/agentid/orchestrator"
	agentreach "trstctl.com/trstctl/internal/agentid/reach"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cmdbsync"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	decommission "trstctl.com/trstctl/internal/decommission"
	_ "trstctl.com/trstctl/internal/decommission/depstate/eventpolicy" // registers the VDEC dependency-state privacy policies (AN-4)
	decommissionstore "trstctl.com/trstctl/internal/decommission/store"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/estate"
	"trstctl.com/trstctl/internal/kmip"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	pqc "trstctl.com/trstctl/internal/pqc"
	pqccbom "trstctl.com/trstctl/internal/pqc/cbomposture"
	pqcmigration "trstctl.com/trstctl/internal/pqcmigration"
	pqcruntime "trstctl.com/trstctl/internal/pqcruntime"
	"trstctl.com/trstctl/internal/projections"
	reconcile "trstctl.com/trstctl/internal/reconcile"
	reconcileapi "trstctl.com/trstctl/internal/reconcile/api"
	reconcileplanremediation "trstctl.com/trstctl/internal/reconcile/plan/remediation"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	_ "trstctl.com/trstctl/internal/reconcile/witness/eventpolicy" // registers the XREC witness privacy policies (AN-4)
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
	successionapi "trstctl.com/trstctl/internal/succession/api"
	successionbackground "trstctl.com/trstctl/internal/succession/background"
	successionorch "trstctl.com/trstctl/internal/succession/orchestrator"
	successionstore "trstctl.com/trstctl/internal/succession/store"
)

// attach_families.go is the core attach seam. The patent-pending families — PCAS
// (succession), AGID (agent delegation), XREC (reconcile), VDEC (verifiable
// decommission) — and PQC are part of the free core, so they
// wire in every build: no license and no build tag switches them off. The ee/
// seam carries only what a signed license adds.

// attachAll is the composition root handed to the server: the core families
// first, then whatever the signed license attaches through the tagged ee/ seam
// (attachEE), which the trstctl_core twin reduces to a no-op.
func attachAll(ctx context.Context, cfg *config.Config, log *slog.Logger, lic *license.Manager, deps *server.Deps) error {
	if err := attachFamilies(cfg, log, deps); err != nil {
		return err
	}
	if deps.RestoreDrill != nil {
		deps.RestoreDrill = server.RestoreDrillRunnerWithMigrations(cfg, extraMigrationSources(), attachEEProjectionOptions)
	}
	return attachEE(ctx, cfg, log, lic, deps)
}

// attachFamilies wires the core families, one named stage each.
func attachFamilies(cfg *config.Config, log *slog.Logger, deps *server.Deps) error {
	attachPCAS(cfg, log, deps)
	attachAgentDelegation(cfg, log, deps)
	if err := attachReconcile(cfg, log, deps); err != nil {
		return err
	}
	if err := attachVerifiableDecommission(log, deps); err != nil {
		return err
	}
	attachPQC(cfg, log, deps)
	attachKMIP(deps)
	attachEstate(log, deps)
	attachADCSForests(cfg, log, deps)
	attachCMDBSync(log, deps)
	return nil
}

// These workers share the API's tenant-scoped dependencies. The relay and
// outbox callbacks stay attached even before the first worker tick.
func attachEstate(log *slog.Logger, deps *server.Deps) {
	collector := &estate.Collector{}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(estate.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, collector)
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &estate.Service{Store: d.Store, Log: d.Log, Crypto: d.TenantCrypto, Signer: d.ArtifactSigner,
				Ceiling: d.PrivateEgressCeiling, Logger: log}
			collector.Use(service)
			return []api.Option{api.WithEstate(service)}, nil
		})
}

func attachCMDBSync(log *slog.Logger, deps *server.Deps) {
	runner := &cmdbsync.Runner{}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(cmdbsync.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, runner)
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory,
		func(editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) { return runner, nil })
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &cmdbsync.Service{Store: d.Store, Log: d.Log, Outbox: d.Outbox, Crypto: d.TenantCrypto,
				Ceiling: d.PrivateEgressCeiling, Egress: deps.EgressGuard, Logger: log}
			runner.Use(service)
			return []api.Option{api.WithCMDBSync(service)}, nil
		})
}

func attachADCSForests(cfg *config.Config, log *slog.Logger, deps *server.Deps) {
	reader := &adcsforests.Reader{}
	var claimable []string
	if cfg != nil {
		claimable = cfg.AgentChannel.ClaimableJobKinds
	}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(adcsforests.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, reader)
	deps.ADCSForestPages = reader.RecordPage
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &adcsforests.Service{Store: d.Store, Log: d.Log, Outbox: d.Outbox, Signer: d.ArtifactSigner,
				Claimable: claimable, Logger: log}
			reader.Use(service)
			return []api.Option{api.WithADCSForests(service)}, nil
		})
}

// attachPCAS is the Proof-Carrying Algorithm Succession stage (HARNESS §1.6.6).
// The succession API/orchestrator and the succession store migrations key off
// deps.EnablePCAS.
func attachPCAS(cfg *config.Config, log *slog.Logger, deps *server.Deps) {
	deps.EnablePCAS = true
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, successionstore.AuthorityProjectionOptions(deps.Store)...)
	// Attach the PCAS external API (request-succession, chain fetch, RP acks)
	// through the feature-neutral route seam, composing with any other API routes
	// (e.g. PQC migration) already registered.
	// AUD-7: the pcas.{recovery,federation,kem}.outbox_topic keys were
	// validated, printed, and never read — enqueue and dispatch both used
	// hardcoded constants. Both sides now resolve the SAME operator
	// configuration; blanks keep the canonical defaults.
	pcasCfg := attachConfig(cfg).PCAS
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory, successionapi.NewAPIOptionsFactory(
		successionapi.WithOutboxTopics(pcasCfg.Recovery.OutboxTopic, pcasCfg.Federation.OutboxTopic, pcasCfg.KEM.OutboxTopic)))
	// Register the PCAS succession worker on the server outbox dispatcher (INT-04),
	// composing with any other outbox handler: a pcas.succession-request message is
	// drained here and minted over the signer transport, then recorded + published;
	// pcas.rp-publish is acknowledged. This makes the succession worker a real
	// production caller — a POST to request-succession yields a record.
	cosigners := make([]successionorch.WorkloadCoSignerEndpoint, 0, len(pcasCfg.WorkloadCoSigners))
	for _, cs := range pcasCfg.WorkloadCoSigners {
		cosigners = append(cosigners, successionorch.WorkloadCoSignerEndpoint{
			TenantID: cs.TenantID, IdentityID: cs.IdentityID, Address: cs.Address,
			TLSCertFile: cs.TLSCertFile, TLSKeyFile: cs.TLSKeyFile, PeerCAFile: cs.PeerCAFile,
			PeerPinHex: cs.PeerPinHex, ServerName: cs.ServerName,
		})
	}
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, successionorch.NewLicensedOutboxFactory(
		successionorch.WithBreadthTopics(pcasCfg.Recovery.OutboxTopic, pcasCfg.Federation.OutboxTopic, pcasCfg.KEM.OutboxTopic),
		successionorch.WithWorkloadCoSigners(successionorch.NewConfiguredWorkloadCoSigners(cosigners))))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, successionbackground.NewWorkers(successionbackground.Options{
		Store: deps.Store, Log: deps.Log, Signer: deps.Signer, PCAS: pcasCfg,
	})...)
	if log != nil {
		log.Info("PCAS attached")
	}
}

// attachAgentDelegation is the AGID stage of the core attach seam, a named
// stage so the seam reads one family at a time.
func attachAgentDelegation(cfg *config.Config, log *slog.Logger, deps *server.Deps) {
	if cfg != nil && cfg.Signer.TrustOperatorCommand != "" {
		deps.PrepareSignerTrust = func() (string, []byte, error) {
			key, public, err := agentorch.PrepareReachabilityVerdictKey(deps.SignerKeyStoreDir, deps.KEK)
			return key.ID, public.DER, err
		}
	}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions,
		projections.WithEventProjection(agentstore.NewRootAnchorProjection(deps.Store)),
		projections.WithEventProjection(agentstore.NewAttestorProjection(deps.Store)))
	{
		// Core activation point for Agent Identity Lifecycle Enforcement (AGID).
		// Every build attaches the feature-neutral chain-bound
		// broker issuance precondition (the internal/agentid delegation gate) via the core
		// broker.WithIssuancePrecondition seam. The broker consults it ONLY on its
		// chain-bound issuance path; the free single-hop attested-ephemeral badge
		// (broker.Issue) is never routed through it, so this attach neither gates, moves,
		// nor degrades the free badge (INV-A10 zero removal). This attaches the REAL
		// AGID-07b chain-verifying precondition (brokerstore.BrokerPrecondition) in its
		// fail-closed default form: it consults the AGID-04 in-signer gate, the S10.1
		// policy gate, the sub-hour TTL ceiling, and the attestation-replay defense before
		// any key op — but until AGID-INT-WIRE provisions those dependencies it refuses
		// every chain-bound request (never an unverified chain-bound credential, INV-A1).
		// deps.BrokerIssuancePrecondition is consumed by the feature-neutral broker
		// construction (internal/server), which passes it via broker.WithIssuancePrecondition.
		// Every build runs this block now that AGID ships in the core.
		deps.BrokerIssuancePrecondition = agentbrokerstore.NewFailClosedBrokerPrecondition()
		// B-7: the AGID-05 task-envelope gate for the broker's single-hop path.
		// Until now only the chain-bound path could bind a credential to one
		// authorized task; the broker could not carry an envelope at all. The
		// gate reuses the same in-signer verification the delegation gate runs
		// (requester signature over canonical bytes, resolved through an
		// operator-provisioned trust store the caller cannot inject into, plus
		// the expiry window) and returns the digest the credential binds.
		// Every build attaches this gate. An envelope must pass signature,
		// trust and expiry checks before the broker can issue a credential
		// bound to the authorized task.
		deps.BrokerTaskEnvelopeGate = agentdelegation.NewTenantBrokerTaskEnvelopeGate(
			agentdelegation.NewDurableTaskEnvelopeTrustStore(cfg.Signer.KeyStoreDir).TenantTrustLookup,
		)
		// AGID-INT-CALL: attach the AGID external API and outbox worker so the two
		// AGID user journeys are reachable from this control-plane binary and every internal/agentid
		// mechanism gains a PRODUCTION CALLER (the reachability bar), like the core PCAS
		// stage above. The API (request-issuance / request-revocation + read models) attaches
		// through the feature-neutral route seam; the worker registers on the outbox dispatcher
		// (INT-04). A POST to /api/v1/agent-delegation/issuances now enqueues an
		// agentid.issue-chain-bound message that the worker drains and drives through
		// reach.NewEngine + broker.IssueChainBound (the "chains of authority" feature); a POST to
		// /api/v1/agent-delegation/revocations enqueues an agentid.revoke-directive message the
		// worker drives through revoke.NewCascade -> NewExecutor -> NewTerminalTransition (the
		// "verifiable kill"). The chain-bound in-signer key op stays fail-closed until
		// AGID-INT-WIRE provisions the signer gate + anchors, but the call path to every
		// mechanism now exists. The single-hop broker.Issue path is untouched and ungated
		// (INV-A10 zero removal); this only adds seams, removes nothing.
		deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory, agentapi.NewAPIOptionsFactory())
		// C0053: the operator's per-class reachability ceilings. Config
		// validation has already refused a malformed ceiling, so an error here
		// keeps the tenant-only default rather than widening anything.
		ceilings, ceilingErr := agentReachCeilingPolicy(cfg)
		if ceilingErr != nil && log != nil {
			log.Warn("agent delegation reach ceilings not applied", "error", ceilingErr)
		}
		deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory,
			agentorch.NewLicensedOutboxFactory(agentorch.WithReachCeilingPolicy(ceilings)))
		// C0284: the periodic follow-on sweep re-chases every recent revocation
		// directive, including zero-job and terminal ones.
		if sweeper, err := agentorch.NewFollowOnSweeper(deps.Store, deps.Log, 0, log); err == nil {
			deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, sweeper)
		} else if log != nil {
			log.Warn("agent delegation follow-on sweep not attached", "error", err)
		}
		if log != nil {
			log.Info("agent delegation attached")
		}
	}
}

// agentReachCeilingPolicy builds the chain-bound issuance reachability policy
// from agent_delegation.reach_ceilings. Nil means "not configured": the worker
// keeps its tenant-only bound. Once any ceiling is configured, a class with no
// entry uses the default, and with no default it has no ceiling and is refused.
// Every configured ceiling also keeps the one-tenant bound.
func agentReachCeilingPolicy(cfg *config.Config) (*agentreach.CeilingPolicy, error) {
	if cfg == nil {
		return nil, nil
	}
	c := cfg.AgentDelegation.ReachCeilings
	if c.Default == nil && len(c.Classes) == 0 {
		return nil, nil
	}
	build := func(in config.AgentReachCeiling) (agentreach.Ceiling, error) {
		sensitivity, err := agentreach.ParseSensitivity(in.MaxSensitivity)
		if err != nil {
			return agentreach.Ceiling{}, err
		}
		if in.MaxCardinality < 0 {
			return agentreach.Ceiling{}, fmt.Errorf("max_cardinality must not be negative")
		}
		return agentreach.Ceiling{MaxCardinality: in.MaxCardinality, MaxSensitivity: sensitivity,
			MaxTenantSpan: 1, ProhibitedLabels: append([]string(nil), in.ProhibitedLabels...)}, nil
	}
	byClass := make(map[string]agentreach.Ceiling, len(c.Classes))
	for class, in := range c.Classes {
		ceiling, err := build(in)
		if err != nil {
			return nil, fmt.Errorf("agent_delegation.reach_ceilings.classes[%q]: %w", class, err)
		}
		byClass[class] = ceiling
	}
	policy := agentreach.NewCeilingPolicy(byClass)
	if c.Default != nil {
		ceiling, err := build(*c.Default)
		if err != nil {
			return nil, fmt.Errorf("agent_delegation.reach_ceilings.default: %w", err)
		}
		policy = policy.WithFallbackCeiling(ceiling)
	}
	return policy, nil
}

// The one-shot rebuild/restore entry points do not call attachFamilies, so the
// trust, inventory, forest and sync projections must also be registered here.
func coreRecoveryProjectionOptions(st *corestore.Store) []projections.Option {
	if st == nil {
		return nil
	}
	return []projections.Option{
		projections.WithEventProjection(agentstore.NewRootAnchorProjection(st)),
		projections.WithEventProjection(agentstore.NewAttestorProjection(st)),
		projections.WithEventProjection(estate.NewProjection(st)),
		projections.WithEventProjection(adcsforests.NewProjection(st)),
		projections.WithEventProjection(cmdbsync.NewProjection(st)),
	}
}

func attachReconcile(cfg *config.Config, log *slog.Logger, deps *server.Deps) error {
	// The XREC stage of the core attach seam; later XREC cards extend it here
	// rather than scattering wiring.
	overrideKeys, err := reconcileOverrideKeysFromConfig(reconcileConfigOf(cfg))
	if err != nil {
		return err
	}
	runtime, err := reconcile.NewRuntime(reconcile.RuntimeConfig{
		Store: deps.Store,
		Log:   deps.Log,
		// C4: witness recording and quarantine admission are idempotent per
		// (round, authority pair); a replayed round re-derives the same keys
		// and no-ops (AN-5).
		Idempotency: orchestrator.NewIdempotency(deps.Store),
		Signer:      deps.Signer,
		Logger:      log,
		// AUD-1: this was the missing half. The rounds worker registered, hit a
		// len(Schedules)==0 guard on its first tick and blocked for the life of
		// the process — zero rounds, zero witnesses, and a served agreement
		// report answering "0 open witnesses" forever while an operator
		// watched a healthy worker in the roster. There was no config key to
		// populate schedules; now there is, and an empty one still reports
		// collecting=false rather than letting silence read as agreement.
		Schedules: reconcileSchedulesFromConfig(reconcileConfigOf(cfg)),
		// A10: external Vault authorities named with a source block observe a
		// real server; the rest keep failing closed.
		VaultSources: reconcileVaultSourcesFromConfig(reconcileConfigOf(cfg)),
		// A124: external KMIP servers named with a kmip source block.
		KMIPSources: reconcileKMIPSourcesFromConfig(reconcileConfigOf(cfg)),
		// A218: external CA ledgers and the inventory scoped to their CAs.
		EJBCASources:         reconcileEJBCASourcesFromConfig(reconcileConfigOf(cfg)),
		StepCASources:        reconcileStepCASourcesFromConfig(reconcileConfigOf(cfg)),
		InventoryAuthorities: reconcileInventoryAuthoritiesFromConfig(reconcileConfigOf(cfg)),
		// A168: AWS KMS accounts and the managed-key inventory they are
		// compared with.
		CloudKMSSources:       reconcileAWSKMSSourcesFromConfig(reconcileConfigOf(cfg)),
		ManagedKeyAuthorities: reconcileManagedKeyAuthoritiesFromConfig(reconcileConfigOf(cfg)),
		// A168-L1: Cloud KMS key rings and Key Vault vaults.
		GCPKMSSources:     reconcileGCPKMSSourcesFromConfig(reconcileConfigOf(cfg)),
		AzureKVKeySources: reconcileAzureKVKeySourcesFromConfig(reconcileConfigOf(cfg)),
		// N0054: the operator keys whose signed override may release a
		// quarantine. None configured means no override is accepted.
		QuarantineOverrideKeys: overrideKeys,
	})
	if err != nil {
		return err
	}
	deps.IssuanceAdmission = runtime.IssuanceAdmission
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, runtime.ProjectionOptions...)
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, runtime.BackgroundWorkers...)
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, runtime.RemediationOutboxFactory)
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, runtime.QuarantineOutboxFactory)
	// C4: the agreement surface. Until this line the drift projection
	// accumulated every authority's divergence history and no route could read
	// it, so XREC could detect that two authorities disagreed and had no way to
	// tell anybody.
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		reconcileapi.NewAPIOptionsFactory(runtime.DriftProjection, runtime.RoundsScheduledByTenant, runtime.QuarantineManager))
	if log != nil {
		log.Info("XREC reconciliation attached")
	}
	return nil
}

// reconcileConfigOf tolerates a nil config so a caller that never loaded one
// schedules nothing rather than panicking — fail closed, not fail loud.
// reconcileOverrideKeysFromConfig reads each configured quarantine override
// key's PEM public key file (N0054). A key that cannot be read or parsed stops
// startup rather than leaving an override path the operator believes exists.
func reconcileOverrideKeysFromConfig(c config.Reconcile) (map[string]crypto.PublicKey, error) {
	if len(c.QuarantineOverrideKeys) == 0 {
		return nil, nil
	}
	out := make(map[string]crypto.PublicKey, len(c.QuarantineOverrideKeys))
	for _, k := range c.QuarantineOverrideKeys {
		id := strings.TrimSpace(k.KeyID)
		pemBytes, err := os.ReadFile(strings.TrimSpace(k.PublicKeyFile))
		if err != nil {
			return nil, fmt.Errorf("reconcile.quarantine_override_keys %q: %w", id, err)
		}
		pub, err := crypto.ParsePublicKeyPEM(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("reconcile.quarantine_override_keys %q: %w", id, err)
		}
		out[id] = pub
	}
	return out, nil
}

func reconcileConfigOf(cfg *config.Config) config.Reconcile {
	if cfg == nil {
		return config.Reconcile{}
	}
	return cfg.Reconcile
}

// reconcileVaultSourcesFromConfig collects the vault source blocks across all
// schedules, one per authority id (config validation already rejects two
// different sources for one id).
func reconcileVaultSourcesFromConfig(c config.Reconcile) []reconcile.VaultSourceConfig {
	seen := map[string]bool{}
	var out []reconcile.VaultSourceConfig
	for _, s := range c.Schedules {
		for _, a := range s.Authorities {
			id := strings.TrimSpace(a.AuthorityID)
			if a.Source == nil || id == "" || seen[id] || strings.TrimSpace(a.Source.Kind) != config.ReconcileSourceKindVault {
				continue
			}
			seen[id] = true
			vs := reconcile.VaultSourceConfig{
				AuthorityID:           id,
				Address:               strings.TrimSpace(a.Source.Address),
				Namespace:             strings.TrimSpace(a.Source.Namespace),
				TokenFile:             strings.TrimSpace(a.Source.TokenFile),
				KVMounts:              append([]string(nil), a.Source.KVMounts...),
				PKIMounts:             append([]string(nil), a.Source.PKIMounts...),
				TransitMounts:         append([]string(nil), a.Source.TransitMounts...),
				AllowInsecureLoopback: a.Source.AllowInsecureLoopback,
			}
			for _, cidr := range a.Source.PrivateEndpointCIDRs {
				if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
					vs.PrivateEndpointCIDRs = append(vs.PrivateEndpointCIDRs, p)
				}
			}
			out = append(out, vs)
		}
	}
	return out
}

// reconcileKMIPSourcesFromConfig collects the kmip source blocks across all
// schedules, one per authority id, as the vault sources are collected.
func reconcileKMIPSourcesFromConfig(c config.Reconcile) []reconcile.KMIPSourceConfig {
	seen := map[string]bool{}
	var out []reconcile.KMIPSourceConfig
	for _, s := range c.Schedules {
		for _, a := range s.Authorities {
			id := strings.TrimSpace(a.AuthorityID)
			if a.Source == nil || id == "" || seen[id] || strings.TrimSpace(a.Source.Kind) != config.ReconcileSourceKindKMIP {
				continue
			}
			seen[id] = true
			ks := reconcile.KMIPSourceConfig{
				AuthorityID:    id,
				Address:        strings.TrimSpace(a.Source.Address),
				ServerName:     strings.TrimSpace(a.Source.ServerName),
				CAFile:         strings.TrimSpace(a.Source.CAFile),
				ClientCertFile: strings.TrimSpace(a.Source.ClientCertFile),
				ClientKeyFile:  strings.TrimSpace(a.Source.ClientKeyFile),
				MaxObjects:     a.Source.MaxObjects,
				AllowTLS12:     a.Source.AllowTLS12,
				AllowLoopback:  a.Source.AllowInsecureLoopback,
			}
			for _, cidr := range a.Source.PrivateEndpointCIDRs {
				if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
					ks.PrivateEndpointCIDRs = append(ks.PrivateEndpointCIDRs, p)
				}
			}
			out = append(out, ks)
		}
	}
	return out
}

// reconcileSourcesOfKind visits the source blocks of one kind across all
// schedules, once per authority id.
func reconcileSourcesOfKind(c config.Reconcile, kind string, visit func(id string, src *config.ReconcileAuthoritySource)) {
	seen := map[string]bool{}
	for _, s := range c.Schedules {
		for _, a := range s.Authorities {
			id := strings.TrimSpace(a.AuthorityID)
			if a.Source == nil || id == "" || seen[id] || strings.TrimSpace(a.Source.Kind) != kind {
				continue
			}
			seen[id] = true
			visit(id, a.Source)
		}
	}
}

func reconcilePrivateCIDRs(raw []string) []netip.Prefix {
	var out []netip.Prefix
	for _, cidr := range raw {
		if p, err := netip.ParsePrefix(strings.TrimSpace(cidr)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// reconcileEJBCASourcesFromConfig collects the ejbca source blocks (A218).
func reconcileEJBCASourcesFromConfig(c config.Reconcile) []reconcile.EJBCASourceConfig {
	var out []reconcile.EJBCASourceConfig
	reconcileSourcesOfKind(c, config.ReconcileSourceKindEJBCA, func(id string, src *config.ReconcileAuthoritySource) {
		out = append(out, reconcile.EJBCASourceConfig{
			AuthorityID: id, Address: strings.TrimSpace(src.Address), ServerName: strings.TrimSpace(src.ServerName),
			CAFile: strings.TrimSpace(src.CAFile), ClientCertFile: strings.TrimSpace(src.ClientCertFile),
			ClientKeyFile: strings.TrimSpace(src.ClientKeyFile), IssuerCertificatesFile: strings.TrimSpace(src.IssuerCertificatesFile),
			CANames: append([]string(nil), src.CANames...), MaxCertificates: src.MaxObjects, PageSize: src.PageSize,
			AllowTLS12: src.AllowTLS12, AllowLoopback: src.AllowInsecureLoopback,
			PrivateEndpointCIDRs: reconcilePrivateCIDRs(src.PrivateEndpointCIDRs),
		})
	})
	return out
}

// reconcileStepCASourcesFromConfig collects the stepca source blocks (A218).
func reconcileStepCASourcesFromConfig(c config.Reconcile) []reconcile.StepCASourceConfig {
	var out []reconcile.StepCASourceConfig
	reconcileSourcesOfKind(c, config.ReconcileSourceKindStepCA, func(id string, src *config.ReconcileAuthoritySource) {
		out = append(out, reconcile.StepCASourceConfig{
			AuthorityID: id, DSNFile: strings.TrimSpace(src.DSNFile), IssuerCertificatesFile: strings.TrimSpace(src.IssuerCertificatesFile),
			MaxCertificates: src.MaxObjects, AllowLoopback: src.AllowInsecureLoopback,
			PrivateEndpointCIDRs: reconcilePrivateCIDRs(src.PrivateEndpointCIDRs),
		})
	})
	return out
}

// reconcileInventoryAuthoritiesFromConfig collects the inventory source
// blocks (A218): the inventory scoped to an external CA's certificates.
func reconcileInventoryAuthoritiesFromConfig(c config.Reconcile) []reconcile.InventoryAuthorityConfig {
	var out []reconcile.InventoryAuthorityConfig
	reconcileSourcesOfKind(c, config.ReconcileSourceKindInventory, func(id string, src *config.ReconcileAuthoritySource) {
		out = append(out, reconcile.InventoryAuthorityConfig{AuthorityID: id, IssuerCertificatesFile: strings.TrimSpace(src.IssuerCertificatesFile)})
	})
	return out
}

// reconcileAWSKMSSourcesFromConfig collects the awskms source blocks (A168).
func reconcileAWSKMSSourcesFromConfig(c config.Reconcile) []reconcile.AWSKMSSourceConfig {
	var out []reconcile.AWSKMSSourceConfig
	reconcileSourcesOfKind(c, config.ReconcileSourceKindAWSKMS, func(id string, src *config.ReconcileAuthoritySource) {
		out = append(out, reconcile.AWSKMSSourceConfig{
			AuthorityID: id, Region: strings.TrimSpace(src.Region), Address: strings.TrimSpace(src.Address),
			AccessKeyIDFile: strings.TrimSpace(src.AccessKeyIDFile), SecretAccessKeyFile: strings.TrimSpace(src.SecretAccessKeyFile),
			SessionTokenFile: strings.TrimSpace(src.SessionTokenFile), AllCustomerKeys: src.AllCustomerKeys,
			MaxObjects: src.MaxObjects, AllowInsecureLoopback: src.AllowInsecureLoopback,
			PrivateEndpointCIDRs: reconcilePrivateCIDRs(src.PrivateEndpointCIDRs), KeyDatesSince: reconcileKeyDatesSince(src),
		})
	})
	return out
}

// reconcileKeyDatesSince is a source's key_dates_since (A168-L3), checked when
// the config loaded.
func reconcileKeyDatesSince(src *config.ReconcileAuthoritySource) time.Time {
	since, _ := src.KeyDatesSinceTime()
	return since
}

// reconcileGCPKMSSourcesFromConfig collects the gcpkms source blocks
// (A168-L1).
func reconcileGCPKMSSourcesFromConfig(c config.Reconcile) []reconcile.GCPKMSSourceConfig {
	var out []reconcile.GCPKMSSourceConfig
	reconcileSourcesOfKind(c, config.ReconcileSourceKindGCPKMS, func(id string, src *config.ReconcileAuthoritySource) {
		out = append(out, reconcile.GCPKMSSourceConfig{
			AuthorityID: id, KeyRing: strings.TrimSpace(src.KeyRing), Address: strings.TrimSpace(src.Address),
			TokenFile: strings.TrimSpace(src.TokenFile), AllCustomerKeys: src.AllCustomerKeys, MaxObjects: src.MaxObjects,
			AllowInsecureLoopback: src.AllowInsecureLoopback, PrivateEndpointCIDRs: reconcilePrivateCIDRs(src.PrivateEndpointCIDRs),
			KeyDatesSince: reconcileKeyDatesSince(src),
		})
	})
	return out
}

// reconcileAzureKVKeySourcesFromConfig collects the azurekv source blocks
// (A168-L1).
func reconcileAzureKVKeySourcesFromConfig(c config.Reconcile) []reconcile.AzureKVKeySourceConfig {
	var out []reconcile.AzureKVKeySourceConfig
	reconcileSourcesOfKind(c, config.ReconcileSourceKindAzureKV, func(id string, src *config.ReconcileAuthoritySource) {
		out = append(out, reconcile.AzureKVKeySourceConfig{
			AuthorityID: id, VaultURL: strings.TrimSpace(src.Address), TokenFile: strings.TrimSpace(src.TokenFile),
			AllCustomerKeys: src.AllCustomerKeys, MaxObjects: src.MaxObjects,
			AllowInsecureLoopback: src.AllowInsecureLoopback, PrivateEndpointCIDRs: reconcilePrivateCIDRs(src.PrivateEndpointCIDRs),
			KeyDatesSince: reconcileKeyDatesSince(src),
		})
	})
	return out
}

// reconcileManagedKeyAuthoritiesFromConfig collects the managed_keys
// authority blocks (A168).
func reconcileManagedKeyAuthoritiesFromConfig(c config.Reconcile) []reconcile.ManagedKeyAuthorityConfig {
	var out []reconcile.ManagedKeyAuthorityConfig
	reconcileSourcesOfKind(c, config.ReconcileSourceKindManagedKeys, func(id string, src *config.ReconcileAuthoritySource) {
		out = append(out, reconcile.ManagedKeyAuthorityConfig{AuthorityID: id, Provider: strings.TrimSpace(src.Provider), KeyDatesSince: reconcileKeyDatesSince(src)})
	})
	return out
}

// reconcileSchedulesFromConfig maps operator config onto reconciliation rounds.
//
// A schedule with no authorities is DROPPED rather than scheduled: a round that
// compares one authority to nothing produces no witness and would inflate the
// served schedule count, making "collecting" true on a deployment that still
// compares nothing.
func reconcileSchedulesFromConfig(c config.Reconcile) []rounds.Config {
	var out []rounds.Config
	for _, s := range c.Schedules {
		if strings.TrimSpace(s.TenantID) == "" || len(s.Authorities) < 2 {
			continue
		}
		rc := rounds.Config{
			TenantID: strings.TrimSpace(s.TenantID),
			Cadence:  parseReconcileDuration(s.Cadence, time.Hour),
			Jitter:   parseReconcileDuration(s.Jitter, 5*time.Minute),
			Liveness: parseReconcileDuration(s.Liveness, 24*time.Hour),
		}
		for _, a := range s.Authorities {
			if strings.TrimSpace(a.AuthorityID) == "" {
				continue
			}
			rc.Planes = append(rc.Planes, rounds.PlaneConfig{
				AuthorityID: strings.TrimSpace(a.AuthorityID),
				Liveness:    parseReconcileDuration(a.Liveness, rc.Liveness),
			})
		}
		if len(rc.Planes) < 2 {
			// Fewer than two planes survived. Comparing an authority to itself
			// is not reconciliation.
			continue
		}
		out = append(out, rc)
	}
	return out
}

// parseReconcileDuration falls back to a sane default rather than zero: a zero
// cadence would busy-loop the scheduler, and a zero liveness would make every
// authority instantly stale.
func parseReconcileDuration(v string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

func attachVerifiableDecommission(log *slog.Logger, deps *server.Deps) error {
	// The VDEC stage of the core attach seam; later cards extend it here rather
	// than scattering wiring. Blunt-destroy / zeroize stays outside this path.
	runtime, err := decommission.NewRuntime(decommission.RuntimeConfig{
		Store: deps.Store,
		Log:   deps.Log,
	})
	if err != nil {
		return err
	}
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, runtime.ReprotectionOutboxFactory)
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, runtime.RetirementOutboxFactory)
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, runtime.ProjectionOptions...)
	// The revocation authority resolver and the CA publisher must know when a
	// managed CA key has a signed destruction record: such a CA can no longer
	// sign a CRL, so its superseded leaves are excluded from compromise
	// commands and its served leaves are refused before any irreversible step.
	deps.CAKeyRetirementState = func(ctx context.Context, tenantID, keyID string) (string, bool, error) {
		state, found, err := runtime.RetirementProjection.Fetch(ctx, tenantID, keyID)
		if err != nil || !found {
			return "", found, err
		}
		return state.Status, true, nil
	}
	// The H4 surface: the retirement checklist source (without it the core route
	// answers 501 on every deployment — AUD-3) and the
	// re-protection start route plus the signer-gated retirement producer. The
	// latter writes only an outbox intent; this process never owns the key handle.
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory, runtime.APIOptionsFactory)
	if log != nil {
		log.Info("VDEC attached")
	}
	return nil
}

func attachPQC(cfg *config.Config, log *slog.Logger, deps *server.Deps) {
	cryptoRuntime := pqcruntime.NewRuntime()
	migrationRuntime := pqcmigration.NewRuntime(deps.Store)
	// A217: a hybrid leaf's cutover to pure ML-DSA is held until its identity's
	// relying-party acknowledgment quorum is met; this leader worker queues it
	// then. An acknowledgment counts for PCAS retirement's own window.
	ackWindow, _ := time.ParseDuration(attachConfig(cfg).PCAS.Retirement.ValidityWindow)
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers,
		migrationRuntime.CutoverReleaseWorker(deps.Store, deps.Log, ackWindow))
	hostPosture := pqcmigration.HostAgentHooks{
		Store: deps.Store, Log: deps.Log, Progress: migrationRuntime.Progress,
		Key: deps.KEK, TenantCrypto: deps.TenantCrypto,
	}
	deps.PQCPostureJobOpen = hostPosture.OpenJob
	deps.PQCPostureJobResult = hostPosture.RecordResult
	deps.PQCCertificateJobResult = hostPosture.RecordCertificateResult
	deps.PQCCertificateRenewalJobResult = hostPosture.RecordCertificateRenewalResult
	deps.PQCCertificateRollbackJobResult = hostPosture.RecordCertificateRollbackResult
	deps.PQCCertificateRollbackCandidates = func() []server.PQCRollbackLifecycleCandidate {
		candidates := migrationRuntime.Progress.RollbackLifecycleCandidates()
		out := make([]server.PQCRollbackLifecycleCandidate, 0, len(candidates))
		for _, candidate := range candidates {
			out = append(out, server.PQCRollbackLifecycleCandidate{
				TenantID: candidate.TenantID, IdentityID: candidate.IdentityID, AssetID: candidate.AssetID,
				PredecessorFingerprint: candidate.PredecessorFingerprint, EventSequence: candidate.EventSequence,
			})
		}
		return out
	}
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory, migrationRuntime.APIOptionsFactory)
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, migrationRuntime.OutboxFactory)
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, migrationRuntime.ProjectionOptions...)
	deps.LicensedLeafSigner = cryptoRuntime.LeafSigner
	deps.PreparedSubjectLeafSigner = cryptoRuntime.PreparedLeafSigner
	deps.LicensedCSRInspector = cryptoRuntime.CSRInspector
	deps.LicensedCSRParser = cryptoRuntime.CSRParser
	deps.LicensedSPIFFESVIDFactory = cryptoRuntime.SPIFFESVIDFactory
	// CBOM posture: name the FIPS-203/204/205 migration targets and recognize
	// post-quantum families so migration progress can count future-ready assets (A0.1).
	cbom.InstallLicensedPosture(pqccbom.CBOMTargetFor, pqccbom.CBOMClassifyKey)
	// Algorithm classifier: post-quantum and hybrid labels become valid
	// certificate-profile `allowed_key_algorithms` entries and inventory
	// classifications (A0.3b).
	crypto.InstallLicensedAlgorithmClassifier(pqc.ClassifyAlgorithm)
	if log != nil {
		log.Info("PQC attached")
	}
}

func attachConfig(cfg *config.Config) config.Config {
	if cfg == nil {
		return config.Config{}
	}
	return *cfg
}

// extraMigrationSources returns the core families' migration bundles. They
// apply through the feature-neutral core store seam in every build.
func extraMigrationSources() []fs.FS {
	return append([]fs.FS{
		successionstore.MigrationsFS(),
		agentstore.MigrationsFS(),
		reconcileplanremediation.MigrationsFS(),
		decommissionstore.MigrationsFS(),
		estate.MigrationsFS(),
		adcsforests.MigrationsFS(),
		cmdbsync.MigrationsFS(),
	}, eeMigrationSources()...)
}

// appendAPIFactory composes API-option factories so core and commercial
// features can each contribute routes to the single deps.LicensedAPIOptionsFactory
// field, order-independently. A nil existing factory yields add alone.
func appendAPIFactory(existing, add editionseam.LicensedAPIOptionsFactory) editionseam.LicensedAPIOptionsFactory {
	if existing == nil {
		return add
	}
	return func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
		a, err := existing(d)
		if err != nil {
			return nil, err
		}
		b, err := add(d)
		if err != nil {
			return nil, err
		}
		return append(a, b...), nil
	}
}

// appendOutboxFactory composes outbox factories so core and commercial
// features can each contribute a handler to the single deps.LicensedOutboxFactory
// field, order-independently. The composed handler tries each in turn: the first that
// reports the message handled (or errors) wins. A nil existing factory yields add
// alone.
func appendOutboxFactory(existing, add editionseam.LicensedOutboxFactory) editionseam.LicensedOutboxFactory {
	if existing == nil {
		return add
	}
	return func(d editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) {
		a, err := existing(d)
		if err != nil {
			return nil, err
		}
		b, err := add(d)
		if err != nil {
			return nil, err
		}
		return chainedOutboxHandler{a, b}, nil
	}
}

type chainedOutboxHandler []editionseam.LicensedOutboxHandler

func (c chainedOutboxHandler) DeliverLicensed(ctx context.Context, m orchestrator.Message) (bool, error) {
	for _, h := range c {
		if h == nil {
			continue
		}
		if handled, err := h.DeliverLicensed(ctx, m); handled || err != nil {
			return handled, err
		}
	}
	return false, nil
}

func (c chainedOutboxHandler) DeliverLicensedTerminalFailure(ctx context.Context, m orchestrator.Message, cause error) (bool, error) {
	for _, h := range c {
		terminal, ok := h.(editionseam.LicensedOutboxTerminalFailureHandler)
		if !ok || terminal == nil {
			continue
		}
		if handled, err := terminal.DeliverLicensedTerminalFailure(ctx, m, cause); handled || err != nil {
			return handled, err
		}
	}
	return false, nil
}

// attachKMIP wires the KMIP server in every build. KMIP is part of the free
// core: no license feature and no build tag gates it, and an expired license
// never makes it read-only (a nil writable check means always writable). The
// server only starts when protocols.kmip is enabled in the configuration.
func attachKMIP(deps *server.Deps) {
	deps.KMIPFactory = kmip.NewFactory()
}
