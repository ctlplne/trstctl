// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	_ "trstctl.com/trstctl/ee"
	eeaccessreviews "trstctl.com/trstctl/ee/accessreviews"
	eeadcsforests "trstctl.com/trstctl/ee/adcsforests"
	eeappliancehsm "trstctl.com/trstctl/ee/appliancehsm"
	eeauditcompliance "trstctl.com/trstctl/ee/auditcompliance"
	eebilling "trstctl.com/trstctl/ee/billing"
	eecmdbsync "trstctl.com/trstctl/ee/cmdbsync"
	eeenterpriseauth "trstctl.com/trstctl/ee/enterpriseauth"
	eeestate "trstctl.com/trstctl/ee/estate"
	eefederation "trstctl.com/trstctl/ee/federation"
	eegovernance "trstctl.com/trstctl/ee/governance"
	eemisuse "trstctl.com/trstctl/ee/governance/misuse"
	eemanagedkeys "trstctl.com/trstctl/ee/managedkeys"
	eepamcases "trstctl.com/trstctl/ee/pamcases"
	eepamsearch "trstctl.com/trstctl/ee/pamsearch"
	eepolicyfleet "trstctl.com/trstctl/ee/policyfleet"
	eeprovider "trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/ee/providerservices"
	"trstctl.com/trstctl/ee/providersettings"
	eesilo "trstctl.com/trstctl/ee/silo"
	eesupport "trstctl.com/trstctl/ee/support"
	eewhitelabel "trstctl.com/trstctl/ee/whitelabel"
	agidstore "trstctl.com/trstctl/internal/agentid/delegation/store"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	cryptosamlsp "trstctl.com/trstctl/internal/crypto/samlsp"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/uncertain"
)

// attachEE is the single sanctioned ee/ seam: one lic.Has(feature) block per
// licensed capability. The core families (PCAS, AGID, XREC, VDEC, PQC) are not
// here any more; attach_families.go wires them in every build.
// eeLocalCommand dispatches EE-only local subcommands.
//
// `provider-grant` is the bootstrap path for delegation (L1). Without it the
// gate is unreachable in the other direction: the plane refuses every
// customer-scoped action until operators hold grants, and nothing could create
// one — a refusal nobody can lift is an outage, not a control.
//
// It is a LOCAL subcommand against the database, not a served route, because of
// the bootstrap problem: a route handing out provider authority must itself be
// authorized by somebody holding provider authority, and at install time no
// such operator exists. Requiring direct database access states the real trust
// level instead of inventing a self-referential API gate.
func eeLocalCommand(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) (bool, error) {
	if len(args) == 0 || args[0] != "provider-grant" {
		return false, nil
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return true, fmt.Errorf("configuration: %w", err)
	}
	// Provider-tier command: fail closed unless an active license carries
	// provider_plane. Mode (not Has) so an expired license, which is read-only,
	// cannot mutate provider authority either.
	lic, err := localCommandLicense(ctx, cfg)
	if err != nil {
		return true, fmt.Errorf("provider-grant requires the %s feature and its license could not be verified: %w",
			license.FeatureProviderPlane, err)
	}
	if lic == nil || lic.Mode(license.FeatureProviderPlane) != license.ModeEnabled {
		mode := license.ModeOff
		if lic != nil {
			mode = lic.Mode(license.FeatureProviderPlane)
		}
		return true, fmt.Errorf("provider-grant requires an active license with the %s feature (Provider tier); it is %s here",
			license.FeatureProviderPlane, mode)
	}
	return true, eeprovider.RunGrantCommand(ctx, cfg.Postgres.DSN, cfg.NATS, args[1:], stdout, stderr,
		eeprovider.GrantCommandOptions{RequireDirectory: cfg.Provider.SCIM.Enabled})
}

// eeMigrationSources are the paid planes' own tables.
func eeMigrationSources() []fs.FS {
	return []fs.FS{eeprovider.MigrationsFS(), eeestate.MigrationsFS(), eecmdbsync.MigrationsFS(), eepamcases.MigrationsFS(),
		eeaccessreviews.MigrationsFS(), eepolicyfleet.MigrationsFS(), eeadcsforests.MigrationsFS(),
		eeappliancehsm.MigrationsFS()}
}

// attachEEProjectionOptions is the one-shot recovery twin of attachEE's
// projection wiring. It is passed only from the tagged composition root; core
// remains feature-neutral and the trstctl_core twin returns no options.
func attachEEProjectionOptions(
	ctx context.Context,
	_ *config.Config,
	lic *license.Manager,
	st *corestore.Store,
	log *events.Log,
) ([]projections.Option, error) {
	if err := agidstore.BackfillLegacyRootAnchorEvents(ctx, st, log, nil); err != nil {
		return nil, err
	}
	coreOptions := agentRootRecoveryProjectionOptions(st)
	if lic != nil && lic.Has(license.FeatureEstateCBOM) && st != nil {
		coreOptions = append(coreOptions, projections.WithEventProjection(eeestate.NewProjection(st)))
	}
	if lic != nil && lic.Has(license.FeatureCMDBSync) && st != nil {
		coreOptions = append(coreOptions, projections.WithEventProjection(eecmdbsync.NewProjection(st)))
	}
	if lic != nil && lic.Has(license.FeaturePAMCases) && st != nil {
		coreOptions = append(coreOptions, projections.WithEventProjection(eepamcases.NewProjection(st)))
	}
	if lic != nil && lic.Has(license.FeatureAccessCampaigns) && st != nil {
		coreOptions = append(coreOptions, projections.WithEventProjection(eeaccessreviews.NewProjection(st)))
	}
	if lic != nil && lic.Has(license.FeaturePolicyFleet) && st != nil {
		coreOptions = append(coreOptions, projections.WithEventProjection(eepolicyfleet.NewProjection(st)))
	}
	if lic != nil && lic.Has(license.FeatureADCSForests) && st != nil {
		coreOptions = append(coreOptions, projections.WithEventProjection(eeadcsforests.NewProjection(st)))
	}
	if lic != nil && lic.Has(license.FeatureApplianceHSM) && st != nil {
		coreOptions = append(coreOptions, projections.WithEventProjection(eeappliancehsm.NewProjection(st)))
	}
	if lic == nil || !lic.Has(license.FeatureProviderPlane) {
		return coreOptions, nil
	}
	if st == nil || log == nil {
		return nil, errors.New("provider recovery projection requires PostgreSQL and the event log")
	}
	runtime := eeprovider.NewAuthorityRuntime(st, log)
	if err := runtime.Bootstrap(ctx); err != nil {
		return nil, fmt.Errorf("bootstrap provider authority before recovery rebuild: %w", err)
	}
	return append(coreOptions, runtime.ProjectionOptions...), nil
}

// eeCheckSettings checks the settings that paid services read.
func eeCheckSettings(cfg *config.Config) error {
	if cfg == nil {
		return nil
	}
	if errs := providersettings.Validate(cfg.Provider.BillingSync); len(errs) > 0 {
		return fmt.Errorf("configuration: %w", errors.Join(errs...))
	}
	return nil
}

func attachEE(ctx context.Context, cfg *config.Config, log *slog.Logger, lic *license.Manager, deps *server.Deps) error {
	if cfg != nil && len(cfg.Provider.BillingSync.Targets) > 0 && (lic == nil || !lic.Has(license.FeatureProviderPlane)) && log != nil {
		log.Warn("provider.billing_sync needs a Provider license, and this installation has none: nothing is sent to these systems")
	}
	if lic != nil && lic.Has(license.FeatureAuditCompliance) {
		deps.AuditComplianceFactory = eeauditcompliance.Build
		deps.GovernanceFactory = eegovernance.NewFactory()
		deps.CommercialWriteGates = append(deps.CommercialWriteGates, auditComplianceWriteGates(lic)...)
	}
	if lic != nil && lic.Has(license.FeatureEnterpriseSSO) {
		deps.TenantAuthFactory = eeenterpriseauth.Build
		deps.TenantAuthFactory = licensedProvisioning(lic, deps.TenantAuthFactory)
	}
	// Search only reads, so it stays attached after the license expires.
	if lic != nil && lic.Has(license.FeaturePAMRecordingSearch) {
		deps.PAMRecordingSearchFactory = eepamsearch.Build
	}
	attachEEEstate(log, lic, deps)
	attachEECMDBSync(log, lic, deps)
	attachEEPAMCases(log, lic, deps)
	attachEEAccessReviews(log, lic, deps)
	attachEEPolicyFleet(log, lic, deps)
	attachEEADCSForests(cfg, log, lic, deps)
	attachEEApplianceHSM(log, lic, deps)
	if err := requireTenantAuthAttachment(cfg, deps); err != nil {
		return err
	}

	if lic != nil && lic.Has(license.FeatureHASupport) {
		if err := attachFederation(ctx, cfg, log, deps); err != nil {
			return err
		}
		deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
			func(editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
				return []api.Option{api.WithEnterpriseSupportCatalog(eesupport.Catalog)}, nil
			})
	} else if cfg != nil && cfg.Federation.Enabled {
		// Starting without the worker would look like a healthy passive region.
		return errors.New("federation.enabled needs a license with the ha_support feature, and this installation has none: install the license or set federation.enabled=false")
	}
	return attachEEProviderPlane(ctx, cfg, log, lic, deps)
}

// attachEEProviderPlane is the second stage of the attach seam: the BYOK,
// governance, and multi-tenant provider features. Same one-block-per-feature
// shape as attachEE; split only to keep either function readable.
func attachEEProviderPlane(ctx context.Context, cfg *config.Config, log *slog.Logger, lic *license.Manager, deps *server.Deps) error {
	attachEEProviderBYOK(cfg, log, lic, deps)
	attachEEProviderGovernance(log, lic, deps)
	siloInstall := attachEEProviderSilo(log, lic, deps)
	brandInstall := attachEEProviderBrand(log, lic, deps)
	billingEvidence, err := attachEEProviderMetering(ctx, log, lic, deps)
	if err != nil {
		return err
	}
	if err := attachEEProviderAPI(ctx, cfg, log, lic, deps, siloInstall, brandInstall, billingEvidence); err != nil {
		return err
	}
	return nil
}

// Each helper below owns one license block. Keeping the blocks separate makes
// the edition boundary easy to audit while preserving attachEEProviderPlane's
// order: foundations first, metering authority second, Provider API consumer
// last. That lets both the tenant and Provider routes share one exact evidence
// dependency set instead of constructing signing truth twice.
func attachEEProviderBYOK(cfg *config.Config, log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeatureBYOK) {
		return
	}
	deps.CommercialWriteGates = append(deps.CommercialWriteGates, byokWriteGates(lic)...)
	deps.OfflineHSMCustody = featureWritable(lic, license.FeatureBYOK)
	managedKeysConfig := attachConfig(cfg).ManagedKeys
	if managedKeysConfig.Enabled {
		// Provider constructors and credentials live in trstctl-signer; the
		// licensed outbox handler is the sole ManageKey RPC caller (AN-4/AN-6).
		deps.ManagedKeyFactory = eemanagedkeys.NewDurableFactory(eemanagedkeys.SelectionFromConfig(managedKeysConfig))
		deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, eemanagedkeys.NewDurableOutboxFactoryWithWritable(featureWritable(lic, license.FeatureBYOK)))
	}
	if log != nil {
		log.Info("Enterprise BYOK support attached", slog.String("feature", string(license.FeatureBYOK)))
	}
}

func attachEEProviderGovernance(log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeatureGovernance) {
		return
	}
	deps.GovernancePolicySource = eegovernance.NewPolicySource(nil)
	// M2: misuse detection over trstctl's own usage record; the leader detects,
	// the findings read model rebuilds from the event log.
	detector, findings := eemisuse.NewDetector(eemisuse.Options{Store: deps.Store, Log: deps.Log, Logger: log})
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(findings))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, detector)
	// M2-L1: the findings are listed, not only alerted within a budget.
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		eemisuse.NewAPIOptionsFactory(eemisuse.StoreFindings{Store: deps.Store}))
	if log != nil {
		log.Info("Enterprise governance support attached", slog.String("feature", string(license.FeatureGovernance)))
	}
}

func attachEEProviderSilo(log *slog.Logger, lic *license.Manager, deps *server.Deps) *eesilo.Installation {
	// siloInstall is captured so the provider isolation drill can drive the
	// LIVE event-lane checks over the same registry and router the deployment
	// routes with. Nil when siloed isolation is not licensed — the drill then
	// runs the store dimensions only, claiming nothing about lanes that do not
	// exist.
	if lic == nil || !lic.Has(license.FeatureSiloedIsolation) {
		return nil
	}
	// InstallInMemory reverted every tenant to the shared isolation default on
	// restart. The durable installation keeps the operator's L4 placement.
	siloInstall := eesilo.InstallDurable(deps.Store)
	if log != nil {
		log.Info("Provider siloed isolation attached", slog.String("feature", string(license.FeatureSiloedIsolation)))
	}
	return siloInstall
}

func attachEEProviderBrand(log *slog.Logger, lic *license.Manager, deps *server.Deps) *eewhitelabel.Installation {
	// L3/AUD-14: durable branding, installed BEFORE the provider block so the
	// provider console's brand-set route can write through the same store and
	// invalidate the same resolver. InstallDurable lost a provider's brand on
	// every deploy SILENTLY — their customers went back to seeing our product
	// name with nothing saying why.
	if lic == nil || !lic.Has(license.FeatureWhiteLabel) {
		return nil
	}
	brandInstall := eewhitelabel.InstallDurable(deps.Store)
	if log != nil {
		log.Info("Provider white-label branding attached", slog.String("feature", string(license.FeatureWhiteLabel)))
	}
	return brandInstall
}

func attachEEProviderAPI(
	ctx context.Context,
	cfg *config.Config,
	log *slog.Logger,
	lic *license.Manager,
	deps *server.Deps,
	siloInstall *eesilo.Installation,
	brandInstall *eewhitelabel.Installation,
	billingEvidence providerBillingEvidence,
) error {
	if lic == nil || !lic.Has(license.FeatureProviderPlane) {
		return nil
	}
	// One event-projected directory is the request-time leaver gate for BOTH
	// cryptographic identity methods. Without SCIM, legacy OIDC remains usable;
	// when SCIM is enabled an absent/inactive row refuses even a valid token.
	deps.TenantServiceCheck = eeprovider.NewPGStore(deps.Store).RequireCustomerService
	access := eeprovider.NewPGAccessStore(deps.Store)
	operatorAuthenticators := eeprovider.AnyAuthenticator{}
	oidc, err := providerOIDCAuthenticator(cfg, access)
	if err != nil {
		return err
	}
	if oidc != nil {
		operatorAuthenticators = append(operatorAuthenticators, oidc)
	}
	// Delegations and durable stores fail closed when PostgreSQL is unavailable.
	delegations := eeprovider.NewPGDelegationSource(deps.Store)
	var directory eeprovider.OperatorDirectory
	if cfg.Provider.SCIM.Enabled {
		directory = access
	}
	deps.ProviderWorkGate = eeprovider.WorkGate(delegations, directory)
	var authorityRuntime *eeprovider.AuthorityRuntime
	if deps.Store != nil && deps.Log != nil {
		authorityRuntime = eeprovider.NewAuthorityRuntime(deps.Store, deps.Log)
		if err := authorityRuntime.Bootstrap(ctx); err != nil {
			return fmt.Errorf("bootstrap provider authority event history: %w", err)
		}
		deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, authorityRuntime.ProjectionOptions...)
	}
	var authorityMutations eeprovider.MutationSink
	var providerIdempotency *orchestrator.Idempotency
	if authorityRuntime != nil {
		authorityMutations = authorityRuntime.Mutations
		providerIdempotency = orchestrator.NewIdempotency(deps.Store,
			orchestrator.WithResultProtector(deps.IdempotencyResultProtector))
	}
	oidcLogin, err := providerOIDCLogin(cfg, access)
	if err != nil {
		return err
	}
	if oidcLogin != nil {
		operatorAuthenticators = append(operatorAuthenticators, oidcLogin)
	}
	samlAuth, err := providerSAMLAuthenticator(cfg, access, deps.KEK)
	if err != nil {
		return err
	}
	if samlAuth != nil {
		operatorAuthenticators = append(operatorAuthenticators, samlAuth)
	}
	var operatorAuth eeprovider.OperatorAuthenticator
	if len(operatorAuthenticators) > 0 {
		operatorAuth = operatorAuthenticators
	}
	providerSCIM, err := providerSCIMConfig(cfg)
	if err != nil {
		return err
	}
	if deps.RestoreDrill != nil {
		deps.RestoreDrill = server.RestoreDrillRunnerWithMigrations(cfg, extraMigrationSources(), attachEEProjectionOptions)
	}
	// Names recorded for customers are read with a current and with a lapsed license alike,
	// so that a renewal never stops because of the license.
	names := eeprovider.NewDNSNames(deps.Store, authorityMutations, lic, cfg.CA.TenantDNSNamespaces, server.IssuingCAID())
	// A customer's recorded sign-in is read the same way, so that a lapsed license never
	// locks its people out.
	signIns := eeprovider.NewSignIns(deps.Store, authorityMutations, lic, cfg.Auth.OIDC, cfg.Provider.OIDC.Issuer)
	if deps.Store != nil {
		deps.RecordedNames = names
		deps.SignInSource = signIns
	}
	providerConfig := eeprovider.Config{
		Names:                    names,
		SignIns:                  signIns,
		License:                  lic,
		Store:                    eeprovider.NewPGStore(deps.Store).WithAgentHeartbeat(deps.AgentHeartbeatInterval),
		Audit:                    eeprovider.NewEventLogAuditSink(deps.Log),
		Mutations:                authorityMutations,
		Activity:                 eeprovider.NewEventLogActivitySource(deps.Log),
		Idempotency:              providerIdempotency,
		Offboarding:              eeprovider.NewTenantOffboarder(deps.Store, deps.Log, nil, nil),
		ReceiptKey:               deps.AuditSigningKey,
		Authenticator:            operatorAuth,
		Delegations:              delegations,
		Access:                   access,
		SAML:                     samlAuth,
		OIDCLogin:                oidcLogin,
		SCIM:                     providerSCIM,
		Telemetry:                eeprovider.NewPGStore(deps.Store).WithAgentHeartbeat(deps.AgentHeartbeatInterval),
		TenantConsent:            eeprovider.NewPGStore(deps.Store),
		TenantPermissions:        eeprovider.NewPGStore(deps.Store),
		AuditStreams:             deps.Log,
		Quotas:                   eebilling.NewPGStore(deps.Store),
		Evidence:                 billingEvidence.deps,
		EvidenceVerificationJWKS: billingEvidence.verificationJWKS,
		Brands:                   providerBrandStore(brandInstall),
		ReservedBrandHosts:       []string{cfg.Provider.SAML.MetadataURL, cfg.Provider.SAML.ACSURL, cfg.Provider.OIDC.Login.RedirectURL},
		Drills:                   isolationDrillerAdapter{store: deps.Store, lanes: laneDrillFor(siloInstall, deps.Log)},
		Templates:                eeprovider.TemplateDeps{Store: eeprovider.NewPGStore(deps.Store), ProviderTenantID: cfg.Server.ManagedOfferingProviderTenantID},
		BillingTargets:           providerBillingTargets(cfg.Provider.BillingSync),
		BillingCompanies:         eeprovider.NewPGBillingCompanyStore(deps.Store),
		BillingSyncPushes:        deps.Store,
		PSATickets:               deps.Store,
		RMMDevices:               deps.Store,
		DocRecords:               deps.Store,
	}
	// A lapsed license queues no new work, and work already accepted waits.
	servicesWritable := featureWritable(lic, license.FeatureProviderPlane)
	metering := featureWritable(lic, license.FeatureMetering)
	billingWritable := func() bool { return servicesWritable() && metering() }
	// Registering a managed customer is Provider code; Core's route refuses without it.
	deps.APIOptions = append(deps.APIOptions, api.WithManagedTenantProvisioner(providerservices.ProvisionManagedTenant))
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory, providerservices.OutboxFactory(providerservices.Options{
		Sync: cfg.Provider.BillingSync, BillingWritable: billingWritable, ServicesWritable: servicesWritable}))
	// MSP-2: the billing-sync sweep runs on the leader once metering and at
	// least one billing target are attached; it queues through the
	// orchestrator, bound below when the spine is assembled.
	var billingSweeper *eebilling.SyncSweeper
	if len(cfg.Provider.BillingSync.Targets) > 0 && billingEvidence.deps.Reader != nil {
		billingSweeper = &eebilling.SyncSweeper{Store: deps.Store, Evidence: billingEvidence.deps,
			Targets: cfg.Provider.BillingSync.Targets, Writable: billingWritable, Log: log}
		deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, billingSweeper)
	}
	// MSP-3: a target that opens tickets turns a mapped customer's alerts
	// into ticket work (an alert observer ahead of the alert's channels) and
	// closes the tickets whose condition cleared (a leader worker); both are
	// bound to the orchestrator with the sweep.
	var ticketObserver *eebilling.TicketObserver
	var ticketCloser *eebilling.TicketCloser
	if ticketTargets := eebilling.TicketTargets(cfg.Provider.BillingSync); len(ticketTargets) > 0 {
		ticketObserver = &eebilling.TicketObserver{Store: deps.Store, Targets: ticketTargets, Writable: servicesWritable}
		ticketCloser = &eebilling.TicketCloser{Store: deps.Store, Targets: ticketTargets, Writable: servicesWritable, Log: log}
		deps.AlertObservers = append(deps.AlertObservers, ticketObserver)
		deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, ticketCloser)
	}
	// MSP-9: RMM targets get one inventory per interval for each mapped
	// customer (devices, agent mapping, health), queued by a leader worker
	// bound to the orchestrator with the sweep.
	var rmmSweeper *eebilling.RMMSweeper
	if rmmTargets := eebilling.RMMTargets(cfg.Provider.BillingSync); len(rmmTargets) > 0 {
		rmmSweeper = &eebilling.RMMSweeper{Store: deps.Store, Targets: rmmTargets, Writable: servicesWritable, Log: log}
		deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, rmmSweeper)
	}
	// MSP-14: documentation targets get one record sync per interval for
	// each mapped customer, queued by a leader worker bound to the
	// orchestrator with the sweeps.
	var docSweeper *eebilling.DocSweeper
	if docTargets := eebilling.DocTargets(cfg.Provider.BillingSync); len(docTargets) > 0 {
		docSweeper = &eebilling.DocSweeper{Store: deps.Store, Targets: docTargets, Writable: servicesWritable, Log: log}
		deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, docSweeper)
	}
	// Preserve the authenticated surface during assembly, but keep destructive
	// commands unavailable until core supplies its fully assembled projector.
	deps.ProviderHandler = eeprovider.NewHandler(providerConfig)
	if authorityRuntime != nil {
		deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers,
			&eeprovider.AccessEndRecorder{Store: providerConfig.Store, Mutations: authorityRuntime.Mutations, Log: log},
			&eeprovider.DNSProofChecker{Names: names, Store: providerConfig.Store, Log: log})
	}
	deps.ProviderHandlerFactory = func(orch *orchestrator.Orchestrator, services api.ProviderTenantServices) (http.Handler, error) {
		if authorityRuntime == nil || orch == nil {
			return nil, errors.New("provider command surface requires the assembled mutation spine")
		}
		commands := providerservices.Commands{Orchestrator: orch}
		if billingSweeper != nil {
			billingSweeper.Bind(commands)
		}
		if ticketObserver != nil {
			ticketObserver.Bind(commands)
			ticketCloser.Bind(commands)
		}
		if rmmSweeper != nil {
			rmmSweeper.Bind(commands)
		}
		if docSweeper != nil {
			docSweeper.Bind(commands)
		}
		configured := providerConfig
		configured.Offboarding = eeprovider.NewTenantOffboarder(deps.Store, deps.Log, orch, authorityRuntime.Mutations)
		configured.Templates.Baselines, configured.Templates.RegisterTenant = services, orch.RegisterTenant
		configured.Reports = services
		configured.Work = services
		configured.Invitations = services
		configured.Notices = orch
		// MSP-9: agent actions on customers' RMM devices queue through the outbox.
		configured.RMMActions = commands
		// Uncertain deliveries: the provider asks, the customer's approval rule decides.
		configured.UncertainDeliveries = uncertain.New(orch)
		return eeprovider.NewHandler(configured), nil
	}
	if log == nil {
		return nil
	}
	if operatorAuth == nil {
		log.Warn("Provider plane attached but NO operator authenticator is configured; "+
			"/provider/ will refuse every operator request until provider.oidc or provider.saml is wired",
			slog.String("feature", string(license.FeatureProviderPlane)))
	} else {
		log.Info("Provider plane attached with verified operator federation",
			slog.Bool("oidc", cfg.Provider.OIDC.Configured()), slog.Bool("saml", cfg.Provider.SAML.Enabled),
			slog.Bool("scim_lifecycle", cfg.Provider.SCIM.Enabled),
			slog.String("feature", string(license.FeatureProviderPlane)))
	}
	if delegations == nil {
		log.Warn("Provider plane has NO delegation source; every customer-scoped action "+
			"will be refused until operators are granted customers",
			slog.String("feature", string(license.FeatureProviderPlane)))
	}
	return nil
}

func providerOIDCAuthenticator(
	cfg *config.Config,
	directory eeprovider.OperatorDirectory,
) (*eeprovider.OIDCAuthenticator, error) {
	if !cfg.Provider.OIDC.Configured() {
		return nil, nil
	}
	jwksJSON := cfg.Provider.OIDC.JWKSJSON
	if path := strings.TrimSpace(cfg.Provider.OIDC.JWKSFile); path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path to their own IdP's JWKS (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("provider.oidc.jwks_file: %w", err)
		}
		jwksJSON = string(raw)
	}
	jwks, err := crypto.ParseJWKS([]byte(jwksJSON))
	if err != nil {
		return nil, fmt.Errorf("provider.oidc jwks: %w", err)
	}
	return eeprovider.NewOIDCAuthenticator(eeprovider.OIDCAuthenticatorConfig{
		Issuer: cfg.Provider.OIDC.Issuer, Audience: cfg.Provider.OIDC.Audience, JWKS: jwks,
		RoleClaim: cfg.Provider.OIDC.RoleClaim, AdminValues: cfg.Provider.OIDC.AdminValues,
		OperatorValues: cfg.Provider.OIDC.OperatorValues, MFAClaim: cfg.Provider.OIDC.MFAClaim,
		MFAValues: cfg.Provider.OIDC.MFAValues, Directory: directory,
		RequireDirectory: cfg.Provider.SCIM.Enabled,
	}), nil
}

// providerOIDCLogin builds the Provider console's OIDC code flow (A222). The
// client secret and the session secret are file-backed bytes owned by the
// login for its lifetime (AN-8); the token endpoint client follows the
// outbound SSRF policy for that endpoint.
func providerOIDCLogin(cfg *config.Config, directory eeprovider.OperatorDirectory) (*eeprovider.OIDCLogin, error) {
	login := cfg.Provider.OIDC.Login
	if !login.Enabled() {
		return nil, nil
	}
	jwksJSON := cfg.Provider.OIDC.JWKSJSON
	if path := strings.TrimSpace(cfg.Provider.OIDC.JWKSFile); path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path to their own IdP's JWKS (CWE-22)
		if err != nil {
			return nil, fmt.Errorf("provider.oidc.jwks_file: %w", err)
		}
		jwksJSON = string(raw)
	}
	jwks, err := crypto.ParseJWKS([]byte(jwksJSON))
	if err != nil {
		return nil, fmt.Errorf("provider.oidc jwks: %w", err)
	}
	clientSecret, err := os.ReadFile(login.ClientSecretFile) // #nosec G304 -- operator-configured client secret file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("provider.oidc.login.client_secret_file: %w", err)
	}
	clientSecret = bytes.TrimSpace(clientSecret)
	sessionSecret, err := secretfile.LoadOrCreate(login.SessionSecretFile, func() ([]byte, error) {
		return crypto.RandomBytes(32)
	})
	if err != nil {
		secret.Wipe(clientSecret)
		return nil, fmt.Errorf("provider.oidc.login.session_secret_file: %w", err)
	}
	ttl, err := login.SessionTTLDuration()
	if err != nil {
		secret.Wipe(clientSecret)
		secret.Wipe(sessionSecret)
		return nil, fmt.Errorf("provider.oidc.login.session_ttl: %w", err)
	}
	client, err := netsec.OutboundClientForEndpoint(login.TokenEndpoint, 10*time.Second)
	if err != nil {
		secret.Wipe(clientSecret)
		secret.Wipe(sessionSecret)
		return nil, fmt.Errorf("provider.oidc.login.token_endpoint: %w", err)
	}
	oidcLogin := eeprovider.NewOIDCLogin(eeprovider.OIDCLoginConfig{
		Verifier: eeprovider.OIDCAuthenticatorConfig{
			Issuer: cfg.Provider.OIDC.Issuer, JWKS: jwks,
			RoleClaim: cfg.Provider.OIDC.RoleClaim, AdminValues: cfg.Provider.OIDC.AdminValues,
			OperatorValues: cfg.Provider.OIDC.OperatorValues, MFAClaim: cfg.Provider.OIDC.MFAClaim,
			MFAValues: cfg.Provider.OIDC.MFAValues, Directory: directory,
			RequireDirectory: cfg.Provider.SCIM.Enabled,
		},
		AuthorizationEndpoint: login.AuthorizationEndpoint, TokenEndpoint: login.TokenEndpoint,
		ClientID: login.ClientID, ClientSecret: clientSecret, RedirectURL: login.RedirectURL,
		HTTPClient: client, SessionSecret: sessionSecret, SessionTTL: ttl, LoginRedirect: login.LoginRedirect,
		Secure: cfg.Server.TLS.Mode != config.TLSDisabled || strings.HasPrefix(strings.ToLower(login.RedirectURL), "https://"),
	})
	if oidcLogin == nil {
		secret.Wipe(clientSecret)
		secret.Wipe(sessionSecret)
		return nil, errors.New("provider.oidc.login configuration did not produce a sign-in")
	}
	return oidcLogin, nil
}

func providerSAMLAuthenticator(
	cfg *config.Config,
	directory eeprovider.OperatorDirectory,
	kek seal.KeyWrapper,
) (*eeprovider.SAMLAuthenticator, error) {
	if !cfg.Provider.SAML.Enabled {
		return nil, nil
	}
	var encryptionCertDER, encryptionKeyPKCS8 []byte
	if strings.TrimSpace(cfg.Provider.SAML.SPKeyFile) != "" {
		// A77: the provider SP's assertion-encryption identity, sealed under
		// the deployment KEK like the tenant plane's.
		var err error
		encryptionCertDER, encryptionKeyPKCS8, err = server.SAMLEncryptionIdentity(cfg.Provider.SAML.SPKeyFile, kek)
		if err != nil {
			return nil, fmt.Errorf("provider.saml.sp_key_file: %w", err)
		}
		defer secret.Wipe(encryptionKeyPKCS8)
	}
	metadata := cfg.Provider.SAML.IDPMetadataXML
	if path := strings.TrimSpace(cfg.Provider.SAML.IDPMetadataFile); path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- operator-pinned local IdP metadata, validated as configuration.
		if err != nil {
			return nil, fmt.Errorf("provider.saml.idp_metadata_file: %w", err)
		}
		metadata = string(raw)
	}
	sp, err := cryptosamlsp.NewServiceProvider(cryptosamlsp.Config{
		EntityID: cfg.Provider.SAML.EntityID, MetadataURL: cfg.Provider.SAML.MetadataURL,
		ACSURL: cfg.Provider.SAML.ACSURL, IDPMetadataXML: metadata, RequireRequestCorrelation: true,
		ResponseBinding: cfg.Provider.SAML.ResponseBinding,
		NewArtifactResolver: func(endpoint string) (*http.Client, error) {
			return netsec.OutboundClientForEndpoint(endpoint, 10*time.Second)
		},
		EncryptionCertDER: encryptionCertDER, EncryptionKeyPKCS8: encryptionKeyPKCS8,
	})
	if err != nil {
		return nil, fmt.Errorf("provider.saml: %w", err)
	}
	sessionSecret, err := secretfile.LoadOrCreate(cfg.Provider.SAML.SessionSecretFile, func() ([]byte, error) {
		return crypto.RandomBytes(32)
	})
	if err != nil {
		return nil, fmt.Errorf("provider.saml.session_secret_file: %w", err)
	}
	if len(sessionSecret) < 32 {
		secret.Wipe(sessionSecret)
		return nil, errors.New("provider.saml.session_secret_file must contain at least 32 bytes")
	}
	ttl, err := cfg.Provider.SAML.SessionTTLDuration()
	if err != nil {
		secret.Wipe(sessionSecret)
		return nil, fmt.Errorf("provider.saml.session_ttl: %w", err)
	}
	auth := eeprovider.NewSAMLAuthenticator(eeprovider.SAMLAuthenticatorConfig{
		Provider: sp, SubjectAttribute: cfg.Provider.SAML.SubjectAttribute,
		EmailAttribute: cfg.Provider.SAML.EmailAttribute, RoleAttribute: cfg.Provider.SAML.RoleAttribute,
		AdminValues: cfg.Provider.SAML.AdminValues, OperatorValues: cfg.Provider.SAML.OperatorValues,
		MFAAttribute: cfg.Provider.SAML.MFAAttribute, MFAValues: cfg.Provider.SAML.MFAValues,
		Directory: directory, RequireDirectory: cfg.Provider.SCIM.Enabled,
		SessionSecret: sessionSecret, SessionTTL: ttl, LoginRedirect: cfg.Provider.SAML.LoginRedirect,
		Secure: cfg.Server.TLS.Mode != config.TLSDisabled || strings.HasPrefix(strings.ToLower(cfg.Provider.SAML.ACSURL), "https://"),
	})
	if auth == nil {
		secret.Wipe(sessionSecret)
		return nil, errors.New("provider.saml configuration did not produce an authenticator")
	}
	// The authenticator owns sessionSecret for its lifetime; it is []byte and
	// never converted to or logged as an immutable string (AN-8).
	return auth, nil
}

func providerSCIMConfig(cfg *config.Config) (*eeprovider.SCIMConfig, error) {
	if !cfg.Provider.SCIM.Enabled {
		return nil, nil
	}
	result := &eeprovider.SCIMConfig{}
	seen := map[string]bool{}
	for index, token := range cfg.Provider.SCIM.Tokens {
		raw, err := secretfile.Load(token.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("provider.scim.tokens[%d].token_file: %w", index, err)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			secret.Wipe(raw)
			return nil, fmt.Errorf("provider.scim.tokens[%d].token_file is empty", index)
		}
		hash := crypto.SHA256Hex(trimmed)
		secret.Wipe(raw)
		if seen[hash] {
			return nil, fmt.Errorf("provider.scim.tokens[%d] duplicates another token", index)
		}
		seen[hash] = true
		result.Tokens = append(result.Tokens, eeprovider.SCIMToken{Name: token.Name, TokenHash: hash})
	}
	return result, nil
}

type providerBillingEvidence struct {
	deps             eebilling.EvidenceDeps
	verificationJWKS []byte
}

func attachEEProviderMetering(ctx context.Context, log *slog.Logger, lic *license.Manager, deps *server.Deps) (providerBillingEvidence, error) {
	if lic == nil || !lic.Has(license.FeatureMetering) {
		return providerBillingEvidence{}, nil
	}
	// The durable meter compares quotas against current tenant resources and
	// keeps invoice coverage through restarts.
	billingInst := eebilling.InstallDurable(ctx, log, eebilling.StoreTenantAdmissionCounter(deps.Store), deps.Store)
	var evidenceReader eebilling.EvidenceReader = billingInst.Store
	var reconciler eebilling.EvidenceReconciler
	if billingInst.PG != nil {
		evidenceReader = billingInst.PG
		// Reconciliation recounts the period from the event-log projection, so
		// signed evidence can state that the meter and the log agree.
		reconciler = billingInst.PG
	}
	var evidenceSigner eebilling.EvidenceSigner
	var verificationJWKS []byte
	if deps.AuditSigningKey == nil {
		if log != nil {
			log.Warn("invoice evidence will be served UNSIGNABLE: the signer-bound audit evidence key is unavailable")
		}
	} else {
		evidenceSigner = &eebilling.AuditKeySigner{Key: deps.AuditSigningKey}
		var err error
		verificationJWKS, err = deps.AuditSigningKey.PublicJWKS()
		if err != nil {
			return providerBillingEvidence{}, fmt.Errorf("publish invoice evidence verification keys: %w", err)
		}
	}
	// All auditor-facing exports share the signer-bound audit-evidence key.
	evidenceDeps := eebilling.EvidenceDeps{
		Reader: evidenceReader, Reconciler: reconciler, Signer: evidenceSigner,
	}
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		eebilling.NewAPIOptionsFactory(evidenceDeps))
	if log != nil {
		log.Info("Provider metering attached", slog.String("feature", string(license.FeatureMetering)))
	}
	return providerBillingEvidence{deps: evidenceDeps, verificationJWKS: verificationJWKS}, nil
}

func attachFederation(ctx context.Context, cfg *config.Config, log *slog.Logger, deps *server.Deps) error {
	fedCfg := config.Federation{}
	if cfg != nil {
		fedCfg = cfg.Federation
	}
	resolved, err := eefederation.ConfigFromConfig(ctx, fedCfg)
	if err != nil {
		return err
	}
	var factory server.FederationFactory
	if resolved.Enabled {
		factory = eefederation.NewFactory(resolved)
	}
	deps.FederationFactory = factory
	if factory != nil && log != nil {
		log.Info("Enterprise HA support attached", slog.String("feature", string(license.FeatureHASupport)))
	}
	return nil
}

// providerBrandStore adapts the durable white-label installation's cache to
// the provider plane. The event projection owns PostgreSQL writes; this seam
// only makes a committed brand visible immediately.
func providerBrandStore(inst *eewhitelabel.Installation) eeprovider.BrandStore {
	if inst == nil || inst.PG == nil {
		return nil
	}
	return brandStoreAdapter{inst: inst}
}

type brandStoreAdapter struct{ inst *eewhitelabel.Installation }

func (a brandStoreAdapter) TenantBrand(ctx context.Context, tenantID string) (*eeprovider.TenantBrand, error) {
	record, err := a.inst.PG.TenantBrand(ctx, tenantID)
	if err != nil || record == nil {
		return nil, err
	}
	return &eeprovider.TenantBrand{
		TenantID: tenantID, ProductName: record.ProductName, LogoDataURI: record.LogoDataURI,
		LoginMessage: record.LoginMessage, EmailFromName: record.EmailFromName,
		EmailFooter: record.EmailFooter, CustomDomain: record.CustomDomain, Revision: record.Revision,
		TokenOverrides: record.TokenOverrides,
	}, nil
}

func (a brandStoreAdapter) Invalidate() {
	if a.inst.Resolver != nil {
		a.inst.Resolver.Invalidate()
	}
}

// isolationDrillerAdapter adapts the core store's isolation drill to the
// provider plane's IsolationDriller (L3), mapping the store's report type to the
// provider's so the plane holds no dependency on the store's internals. It lives
// in the attach seam for the same reason the brand adapter does: only here may
// both ee/provider and the core store be named without an edition cycle.
type isolationDrillerAdapter struct {
	store *corestore.Store
	// lanes is the L4 live event-lane dimension; nil when siloed isolation is
	// not installed or no event log is up, in which case the drill truthfully
	// reports only the dimensions the deployment has.
	lanes *eesilo.LaneDrill
}

// laneDrillFor builds the event-lane drill only when its whole substrate
// exists: a DURABLE silo installation (lanes are a siloed-isolation concept)
// and the deployment's event log. Anything less returns nil rather than a
// drill that would fail on absence and read as a broken deployment.
func laneDrillFor(install *eesilo.Installation, log *events.Log) *eesilo.LaneDrill {
	if install == nil || !install.Durable || install.PG == nil || install.Router == nil || log == nil {
		return nil
	}
	return eesilo.NewLaneDrill(install.PG, install.Router, log)
}

func (a isolationDrillerAdapter) RunIsolationDrill(ctx context.Context) (eeprovider.IsolationDrillReport, error) {
	r, err := a.store.RunIsolationDrill(ctx)
	if err != nil {
		return eeprovider.IsolationDrillReport{}, err
	}
	if a.lanes != nil {
		// The lane checks join the same report: one drill, one attestation,
		// every dimension the deployment actually has (L4).
		laneChecks := a.lanes.Run(ctx)
		r.Checks = append(r.Checks, laneChecks...)
		for _, c := range laneChecks {
			if !c.Passed {
				r.Passed = false
			}
		}
	}
	out := eeprovider.IsolationDrillReport{Passed: r.Passed}
	for _, c := range r.Checks {
		out.Checks = append(out.Checks, eeprovider.IsolationDrillCheck{Name: c.Name, Passed: c.Passed, Detail: c.Detail})
	}
	return out, nil
}

// providerBillingTargets describes the configured billing systems to the
// Provider plane (MSP-2): their identity, type and cadence, never their
// endpoints or credentials.
func providerBillingTargets(sync config.ProviderBillingSync) []eeprovider.BillingTarget {
	out := make([]eeprovider.BillingTarget, 0, len(sync.Targets))
	for _, t := range sync.Targets {
		out = append(out, eeprovider.BillingTarget{ID: t.ID, Name: t.Name, Type: t.Type, Cadence: t.EffectiveCadence(),
			Tickets: len(t.TicketKinds()) > 0, RMM: t.IsRMM(), Documentation: t.IsDocumentation()})
	}
	return out
}

// The write gates below make the expired-license posture real at request time
// (C0431). Has() keeps read paths attached after expiry; each gate refuses
// mutating requests for its feature once Mode is no longer enabled. They are
// appended inside each feature's one license block. Login, anchoring and
// revoking or zeroizing keys stay open, so an expired license never locks out
// sign-in or strands key custody.
func featureWritable(lic *license.Manager, f license.Feature) func() bool {
	return func() bool { return lic.Mode(f) == license.ModeEnabled }
}

func byokWriteGates(lic *license.Manager) []server.CommercialWriteGate {
	return []server.CommercialWriteGate{
		{
			Prefixes: []string{"/api/v1/managed-keys"},
			Allow: []string{
				"/api/v1/managed-keys/preview", "/api/v1/managed-keys/approvals",
				"/api/v1/managed-keys/revoke", "/api/v1/managed-keys/zeroize",
				"/api/v1/managed-keys/verify-custody",
			},
			Writable: featureWritable(lic, license.FeatureBYOK),
		},
	}
}

// auditComplianceWriteGates stop new scheduled reporting once the license is
// read-only: creating or resuming a schedule and requeueing a run are refused.
// Pausing a schedule, previewing one and placing or releasing a legal hold stay
// open, and schedules already running, anchoring and retention continue, so an
// expired license never drops evidence a customer already relies on.
func auditComplianceWriteGates(lic *license.Manager) []server.CommercialWriteGate {
	return []server.CommercialWriteGate{
		{
			Prefixes:      []string{"/api/v1/compliance/report-schedules"},
			Allow:         []string{"/api/v1/compliance/report-schedules/preview"},
			AllowSuffixes: []string{"/pause"},
			Writable:      featureWritable(lic, license.FeatureAuditCompliance),
		},
		{
			Prefixes:      []string{"/api/v1/compliance/report-runs"},
			AllowSuffixes: []string{"/legal-hold"},
			Writable:      featureWritable(lic, license.FeatureAuditCompliance),
		},
	}
}

// licensedProvisioning tells SCIM whether the license is current. It gets no write gate: after it ran out the directory
// still has to be able to take people away, which the method does not tell.
func licensedProvisioning(lic *license.Manager, build func(editionseam.TenantAuthDeps) (editionseam.TenantAuthConfig, error)) func(editionseam.TenantAuthDeps) (editionseam.TenantAuthConfig, error) {
	return func(d editionseam.TenantAuthDeps) (editionseam.TenantAuthConfig, error) {
		out, err := build(d)
		if out.SCIM != nil {
			out.SCIM.Writable = featureWritable(lic, license.FeatureEnterpriseSSO)
		}
		return out, err
	}
}

// attachEEAccessReviews wires access reviews that come back on a schedule.
// After the license expires it stays attached, so that open rounds are finished,
// read and exported; nothing new starts.
func attachEEAccessReviews(log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeatureAccessCampaigns) {
		return
	}
	worker := &eeaccessreviews.Worker{}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(eeaccessreviews.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, worker)
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &eeaccessreviews.Service{Store: d.Store, Log: d.Log, Outbox: d.Outbox, Signer: d.ArtifactSigner,
				Logger: log, Mode: func() license.Mode { return lic.Mode(license.FeatureAccessCampaigns) }}
			worker.Use(service)
			return []api.Option{api.WithAccessCampaigns(service)}, nil
		})
	if log != nil {
		log.Info("Enterprise recurring access reviews attached", slog.String("feature", string(license.FeatureAccessCampaigns)))
	}
}

// attachEEEstate wires one CBOM across several installations. After the license
// expires it stays attached, so that what exists is read, exported and ended.
func attachEEEstate(log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeatureEstateCBOM) {
		return
	}
	collector := &eeestate.Collector{}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(eeestate.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, collector)
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &eeestate.Service{Store: d.Store, Log: d.Log, Crypto: d.TenantCrypto, Signer: d.ArtifactSigner,
				Ceiling: d.PrivateEgressCeiling, Logger: log, Mode: func() license.Mode { return lic.Mode(license.FeatureEstateCBOM) }}
			collector.Use(service)
			return []api.Option{api.WithEstate(service)}, nil
		})
	if log != nil {
		log.Info("Enterprise estate CBOM attached", slog.String("feature", string(license.FeatureEstateCBOM)))
	}
}

// attachEECMDBSync wires the continuous update of ServiceNow. After the license
// expires it stays attached, so that the records are read and instances are
// switched off; the service writes nothing then.
func attachEECMDBSync(log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeatureCMDBSync) {
		return
	}
	runner := &eecmdbsync.Runner{}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(eecmdbsync.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, runner)
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory,
		func(editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) { return runner, nil })
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &eecmdbsync.Service{Store: d.Store, Log: d.Log, Outbox: d.Outbox, Crypto: d.TenantCrypto,
				Ceiling: d.PrivateEgressCeiling, Egress: deps.EgressGuard, Logger: log,
				Mode: func() license.Mode { return lic.Mode(license.FeatureCMDBSync) }}
			runner.Use(service)
			return []api.Option{api.WithCMDBSync(service)}, nil
		})
	if log != nil {
		log.Info("Enterprise ServiceNow sync attached", slog.String("feature", string(license.FeatureCMDBSync)))
	}
}

// attachEEPAMCases wires cases for privileged access. After the license expires
// it stays attached, so that what exists is read, finished and exported.
func attachEEPAMCases(log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeaturePAMCases) {
		return
	}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(eepamcases.NewProjection(deps.Store)))
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &eepamcases.Service{Store: d.Store, Log: d.Log, Outbox: d.Outbox, Signer: d.ArtifactSigner, Recordings: d.PAMRecordings,
				Regulated: d.RegulatedGovernance, Mode: func() license.Mode { return lic.Mode(license.FeaturePAMCases) },
				Audit: audit.NewService(d.Log, nil, audit.WithCheckpoints(d.Store), audit.WithPrivacyErasures(d.Store))}
			return []api.Option{api.WithPAMCases(service)}, nil
		})
	if log != nil {
		log.Info("Enterprise privileged-access cases attached", slog.String("feature", string(license.FeaturePAMCases)))
	}
}

// attachEEPolicyFleet wires one set of rules for several installations. After the
// license expires it stays attached, so that what was started is read, finished,
// taken back and ended; nothing new starts.
func attachEEPolicyFleet(log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeaturePolicyFleet) {
		return
	}
	runner := &eepolicyfleet.Runner{}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(eepolicyfleet.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, runner)
	deps.LicensedOutboxFactory = appendOutboxFactory(deps.LicensedOutboxFactory,
		func(editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) { return runner, nil })
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &eepolicyfleet.Service{Store: d.Store, Log: d.Log, Outbox: d.Outbox, Crypto: d.TenantCrypto, Signer: d.ArtifactSigner,
				Ceiling: d.PrivateEgressCeiling, Logger: log,
				Mode: func() license.Mode { return lic.Mode(license.FeaturePolicyFleet) }}
			runner.Use(service)
			return []api.Option{api.WithPolicyFleet(service)}, nil
		})
	if log != nil {
		log.Info("Enterprise central policy attached", slog.String("feature", string(license.FeaturePolicyFleet)))
	}
}

// attachEEADCSForests wires the migration across Active Directory forests.
// After the license expires it stays attached, so that what exists is read,
// finished, taken back and exported; the service starts nothing new then.
func attachEEADCSForests(cfg *config.Config, log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeatureADCSForests) {
		return
	}
	reader := &eeadcsforests.Reader{}
	var claimable []string
	if cfg != nil {
		claimable = cfg.AgentChannel.ClaimableJobKinds
	}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(eeadcsforests.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, reader)
	deps.ADCSForestPages = reader.RecordPage
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service := &eeadcsforests.Service{Store: d.Store, Log: d.Log, Outbox: d.Outbox, Signer: d.ArtifactSigner,
				Claimable: claimable, Logger: log, Mode: func() license.Mode { return lic.Mode(license.FeatureADCSForests) }}
			reader.Use(service)
			return []api.Option{api.WithADCSForests(service)}, nil
		})
	if log != nil {
		log.Info("Enterprise forest migration attached", slog.String("feature", string(license.FeatureADCSForests)))
	}
}

// attachEEApplianceHSM wires renewal with keys made in an appliance's HSM.
// After the license expires it stays attached, so that what is installed can be
// rolled back and old keys are removed; no new renewal of this kind starts.
func attachEEApplianceHSM(log *slog.Logger, lic *license.Manager, deps *server.Deps) {
	if lic == nil || !lic.Has(license.FeatureApplianceHSM) {
		return
	}
	worker := &eeappliancehsm.Worker{Logger: log}
	service := &eeappliancehsm.Service{Store: deps.Store, Log: deps.Log, Logger: log,
		Mode: func() license.Mode { return lic.Mode(license.FeatureApplianceHSM) },
		Ends: func() (time.Time, bool) {
			at := lic.Info().ReadOnlyAt
			if at == nil {
				return time.Time{}, false
			}
			return *at, true
		}}
	deps.LicensedProjectionOptions = append(deps.LicensedProjectionOptions, projections.WithEventProjection(eeappliancehsm.NewProjection(deps.Store)))
	deps.LicensedBackgroundWorkers = append(deps.LicensedBackgroundWorkers, worker)
	deps.ApplianceHSM = service
	if deps.Store != nil {
		deps.Store.SetApplianceHSMGate(service.Gate)
	}
	deps.LicensedAPIOptionsFactory = appendAPIFactory(deps.LicensedAPIOptionsFactory,
		func(d editionseam.LicensedAPIOptionsDeps) ([]api.Option, error) {
			service.Outbox = d.Outbox
			worker.Use(service)
			return []api.Option{api.WithApplianceHSM(service)}, nil
		})
	if log != nil {
		log.Info("Enterprise keys in appliance HSMs attached", slog.String("feature", string(license.FeatureApplianceHSM)))
	}
}
