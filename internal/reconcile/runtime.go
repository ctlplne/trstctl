// SPDX-License-Identifier: BUSL-1.1

package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/idem"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/reconcile/canon/reducers"
	"trstctl.com/trstctl/internal/reconcile/canon/reducers/kmip"
	"trstctl.com/trstctl/internal/reconcile/digest"
	"trstctl.com/trstctl/internal/reconcile/plan/remediation"
	"trstctl.com/trstctl/internal/reconcile/quarantine"
	"trstctl.com/trstctl/internal/reconcile/rounds"
	"trstctl.com/trstctl/internal/reconcile/witness"
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
)

const (
	defaultVaultAuthority    = "vault"
	defaultCloudKMSAuthority = "cloud-kms"
	defaultSelfAuthority     = "trstctl-self"
	defaultCAAuthority       = "trstctl-ca"
	defaultKMIPAuthority     = "kmip"
)

// RuntimeConfig supplies core-owned substrate to the XREC assembly. The
// fields are generic core seams; no XREC type is added to core.
type RuntimeConfig struct {
	Store       *corestore.Store
	Log         *events.Log
	Idempotency idem.Idempotencer
	Signer      server.SignerProvider
	Logger      *slog.Logger
	// Schedules are the reconciliation rounds to run. Empty means nothing
	// compares anything — which the served agreement report states as
	// collecting=false rather than letting zero witnesses read as agreement.
	Schedules []rounds.Config
	// RoundInterval is how often the rounds worker checks for due schedules.
	// Zero means the worker default (one minute); tests shorten it.
	RoundInterval time.Duration
	// VaultSources are the external Vault/OpenBao authorities operator config
	// names (A10). Each registers a vault reducer with a real HTTP source under
	// its authority id; an id with no entry keeps a nil source and fails closed.
	VaultSources []VaultSourceConfig
	// KMIPSources are the external KMIP servers operator config names (A124),
	// registered the same way: a kmip reducer with a real wire source under
	// each authority id.
	KMIPSources []KMIPSourceConfig
	// EJBCASources and StepCASources are external CA issuance ledgers (A218),
	// each an authority asserting what the named CAs issued and revoked;
	// InventoryAuthorities are the certificate inventory scoped to those same
	// CAs, the authority a ledger is compared with.
	EJBCASources         []EJBCASourceConfig
	StepCASources        []StepCASourceConfig
	InventoryAuthorities []InventoryAuthorityConfig
	// CloudKMSSources are the AWS KMS accounts operator config names (A168),
	// each registered as a cloud-kms reducer with a real source under its
	// authority id; a configured "cloud-kms" replaces the fail-closed
	// placeholder. ManagedKeyAuthorities assert the tenant's managed keys at a
	// provider, the authority a KMS account is compared with.
	CloudKMSSources       []AWSKMSSourceConfig
	ManagedKeyAuthorities []ManagedKeyAuthorityConfig
	// GCPKMSSources and AzureKVKeySources are the Cloud KMS key rings and
	// Key Vault vaults operator config names (A168-L1), registered like the
	// AWS accounts as cloud-kms reducers under their authority ids.
	GCPKMSSources     []GCPKMSSourceConfig
	AzureKVKeySources []AzureKVKeySourceConfig
	// QuarantineOverrideKeys are the operator keys, by key id, whose signed
	// override may release a quarantine (N0054). Empty means none is accepted.
	QuarantineOverrideKeys map[string]crypto.PublicKey
}

// Runtime is the XREC object graph mounted by cmd/trstctl/attach_families.go. The
// "trstctl-self" and "trstctl-ca" authorities are store-backed (epic C4); the
// vault, kmip and cloud-kms reducers keep nil sources — fail-closed — until
// operator config supplies external credentials and endpoints.
type Runtime struct {
	Reducers                 *reducers.Registry
	ObservationSandbox       *reducers.ObservationSandbox
	WitnessRecorder          *witness.Recorder
	RemediationManager       *remediation.Manager
	RemediationOperationGate remediation.OperationGrant
	QuarantineState          quarantine.AdmissionState
	QuarantineProjection     *quarantine.StateProjection
	// QuarantineManager lists open quarantines and applies a signed operator
	// override to the served quarantine surface (N0054).
	QuarantineManager *quarantine.Manager
	// QuarantineOverrideConfigured says whether any operator override key is
	// configured, so the surface can say an override cannot be accepted.
	QuarantineOverrideConfigured bool
	// DriftProjection is the agreement state the round scheduler accumulates:
	// witness counts per authority and class, how long resolved witnesses took,
	// and how many are still open (epic C4).
	//
	// Exposed because until C4 it was NOT. The projection was constructed here,
	// wired into ProjectionOptions, and dropped on the floor — it accumulated
	// every authority's divergence history into a struct no caller could reach.
	// XREC had reducers, digests, witnesses, quarantine and remediation, and no
	// way for an operator to be told any authority disagreed with another.
	DriftProjection *rounds.DriftProjection
	// RoundsScheduled is how many reconciliation schedules the rounds worker
	// was given, served so the agreement surface can distinguish "no divergence
	// found" from "nothing is looking". Zero schedules means the worker parks
	// and the drift projection counts nothing — not because the authorities
	// agree, but because no round compares them; the surface reports that as
	// collecting=false rather than letting silence read as agreement.
	//
	// With C4, a deployment that DOES schedule rounds gets the whole chain:
	// store-backed authorities observed, digests signed in the isolated signer,
	// disagreements witnessed into the ledger, quarantine admission updated,
	// and the drift projection rebuilt from those events.
	RoundsScheduled int
	// RoundsScheduledByTenant scopes the served collection status to its owner.
	RoundsScheduledByTenant  map[string]int
	IssuanceAdmission        server.AdmissionHook
	ProjectionOptions        []projections.Option
	BackgroundWorkers        []server.BackgroundWorker
	RemediationOutboxFactory editionseam.LicensedOutboxFactory
	QuarantineOutboxFactory  editionseam.LicensedOutboxFactory
}

// NewRuntime builds the shipped XREC runtime object graph. The two
// control-plane authorities are registered with store-backed sources; external
// reducers keep nil sources so observation of an unconfigured authority fails
// closed rather than pretending it is healthy.
// NewRuntime assembles the whole XREC system — reducers, digester, round
// scheduler, witness recorder, quarantine manager and remediation manager — into
// the single runtime the attach seam mounts (XREC-claim-16), and drives the
// end-to-end method it implements (XREC-claim-1).
func NewRuntime(cfg RuntimeConfig) (*Runtime, error) {
	var (
		quarantineLog quarantine.EventAppender
		roundsLog     rounds.EventAppender
		witnessLog    witness.EventAppender
	)
	if cfg.Log != nil {
		quarantineLog = cfg.Log
		roundsLog = cfg.Log
		witnessLog = cfg.Log
	}

	reducerRegistry := reducers.NewRegistry()
	if err := reducerRegistry.Register(defaultVaultAuthority, reducers.NewVaultReducer(reducerConfig(defaultVaultAuthority, reducers.ModePoll), nil)); err != nil {
		return nil, err
	}
	if err := reducerRegistry.Register(defaultCloudKMSAuthority, reducers.NewCloudKMSReducer(reducerConfig(defaultCloudKMSAuthority, reducers.ModePoll), nil)); err != nil {
		return nil, err
	}
	// C4: the first two DURABLE authority adapters. "trstctl-self" is the
	// certificate inventory's view and "trstctl-ca" is the internal CA issuance
	// ledger's view — independently written state the platform already keeps
	// under RLS, projected onto the shared assertion vocabulary in
	// storesource.go. Before this every reducer had a nil source, so a
	// scheduled round observed nothing and errored: "collecting" reported the
	// schedule count while no authority was ever read. Without a store the
	// sources stay nil and observation still fails closed.
	var selfSource reducers.SelfInventorySource
	var caLedgerSource reducers.SelfInventorySource
	if cfg.Store != nil {
		selfSource = newStoreInventorySource(cfg.Store)
		caLedgerSource = newStoreCALedgerSource(cfg.Store)
	}
	if err := reducerRegistry.Register(defaultSelfAuthority, reducers.NewSelfReducer(defaultSelfAuthority, selfSource)); err != nil {
		return nil, err
	}
	if err := reducerRegistry.Register(defaultCAAuthority, reducers.NewSelfReducer(defaultCAAuthority, caLedgerSource)); err != nil {
		return nil, err
	}
	if err := reducerRegistry.Register(defaultKMIPAuthority, kmip.NewReducer(reducerConfig(defaultKMIPAuthority, reducers.ModePoll), nil)); err != nil {
		return nil, err
	}
	// A10: operator-configured Vault authorities. Registered last so a
	// configured "vault" replaces the fail-closed placeholder above, and any
	// other id (vault-prod, vault-dr) becomes its own authority.
	for _, vs := range cfg.VaultSources {
		src, err := newVaultSource(vs)
		if err != nil {
			return nil, err
		}
		if err := reducerRegistry.Register(src.cfg.AuthorityID, reducers.NewVaultReducer(reducerConfig(src.cfg.AuthorityID, reducers.ModePoll), src)); err != nil {
			return nil, err
		}
	}
	// A124: operator-configured KMIP authorities, registered like the Vault
	// ones: a configured "kmip" replaces the fail-closed placeholder.
	for _, ks := range cfg.KMIPSources {
		src, err := newKMIPSource(ks)
		if err != nil {
			return nil, err
		}
		if err := reducerRegistry.Register(src.cfg.AuthorityID, kmip.NewReducer(reducerConfig(src.cfg.AuthorityID, reducers.ModePoll), src)); err != nil {
			return nil, err
		}
	}

	// A218: external CA ledgers and the inventory scoped to their CAs. Their
	// ids never replace the store-backed authorities.
	registerSelf := func(id string, source reducers.SelfInventorySource) error {
		if id == defaultSelfAuthority || id == defaultCAAuthority {
			return fmt.Errorf("xrec runtime: authority id %q is reserved for the store-backed authority", id)
		}
		return reducerRegistry.Register(id, reducers.NewSelfReducer(id, source))
	}
	for _, es := range cfg.EJBCASources {
		src, err := newEJBCASource(es)
		if err != nil {
			return nil, err
		}
		if err := registerSelf(src.cfg.AuthorityID, src); err != nil {
			return nil, err
		}
	}
	for _, ss := range cfg.StepCASources {
		src, err := newStepCASource(ss)
		if err != nil {
			return nil, err
		}
		if err := registerSelf(src.cfg.AuthorityID, src); err != nil {
			return nil, err
		}
	}
	// A168: AWS KMS accounts, and the managed-key inventory they are
	// compared with.
	for _, cs := range cfg.CloudKMSSources {
		src, err := newAWSKMSSource(cs)
		if err != nil {
			return nil, err
		}
		if err := reducerRegistry.Register(src.cfg.AuthorityID, reducers.NewCloudKMSReducer(reducerConfig(src.cfg.AuthorityID, reducers.ModePoll), src)); err != nil {
			return nil, err
		}
	}
	// A168-L1: Cloud KMS key rings and Key Vault vaults.
	for _, gs := range cfg.GCPKMSSources {
		src, err := newGCPKMSSource(gs)
		if err != nil {
			return nil, err
		}
		if err := reducerRegistry.Register(src.cfg.AuthorityID, reducers.NewCloudKMSReducer(reducerConfig(src.cfg.AuthorityID, reducers.ModePoll), src)); err != nil {
			return nil, err
		}
	}
	for _, as := range cfg.AzureKVKeySources {
		src, err := newAzureKVKeySource(as)
		if err != nil {
			return nil, err
		}
		if err := reducerRegistry.Register(src.cfg.AuthorityID, reducers.NewCloudKMSReducer(reducerConfig(src.cfg.AuthorityID, reducers.ModePoll), src)); err != nil {
			return nil, err
		}
	}
	for _, ma := range cfg.ManagedKeyAuthorities {
		id := strings.TrimSpace(ma.AuthorityID)
		if id == "" || id == defaultSelfAuthority || id == defaultCAAuthority {
			return nil, fmt.Errorf("xrec runtime: managed-key authority id %q is empty or reserved", id)
		}
		var src reducers.CloudKMSInventorySource
		if cfg.Store != nil {
			managed, err := newStoreManagedKeySource(cfg.Store, ma)
			if err != nil {
				return nil, err
			}
			src = managed
		}
		if err := reducerRegistry.Register(id, reducers.NewCloudKMSReducer(reducerConfig(id, reducers.ModePoll), src)); err != nil {
			return nil, err
		}
	}
	for _, ia := range cfg.InventoryAuthorities {
		var src reducers.SelfInventorySource
		if cfg.Store != nil {
			inventory, err := newStoreInventoryJurisdictionSource(cfg.Store, ia)
			if err != nil {
				return nil, err
			}
			src = inventory
		}
		if err := registerSelf(strings.TrimSpace(ia.AuthorityID), src); err != nil {
			return nil, err
		}
	}

	quarantineState := quarantine.NewMemoryState()
	// XREC containment must survive a restart. NewRuntime IS the restart path
	// (cmd/trstctl/attach_families.go calls it on every boot) and it previously
	// allocated an empty map and loaded nothing, so every quarantined tenant was
	// admitted again. The quarantine read model is a projection of
	// xrec.quarantine.entered / xrec.quarantine.released (AN-2), registered below
	// so the core projector resets it and replays the log from sequence 0 on boot.
	quarantineProjection := quarantine.NewStateProjection(quarantineState)
	quarantineManager := quarantine.NewManager(quarantine.Options{
		Log:          quarantineLog,
		Idempotency:  cfg.Idempotency,
		State:        quarantineState,
		Policy:       quarantine.ReferencePolicy(),
		OverrideKeys: cfg.QuarantineOverrideKeys,
	})
	driftProjection := rounds.NewDriftProjection(time.Hour)
	// AUD-1: schedules now come from operator config. Before this the variable
	// was always empty, so the rounds worker hit its len(Schedules)==0 guard on
	// the first tick and blocked forever — a registered, healthy-looking worker
	// that compared nothing for the life of the process.
	roundSchedules := cfg.Schedules
	schedulesByTenant := make(map[string]int)
	for _, schedule := range roundSchedules {
		if tenantID := strings.TrimSpace(schedule.TenantID); tenantID != "" {
			schedulesByTenant[tenantID]++
		}
	}

	var remediationManager *remediation.Manager
	if cfg.Store != nil {
		var err error
		remediationManager, err = remediation.NewManager(cfg.Store, orchestrator.NewOutbox(cfg.Store))
		if err != nil {
			return nil, err
		}
	}

	witnessRecorder := witness.NewRecorder(witnessLog, cfg.Idempotency)
	return &Runtime{
		Reducers:                     reducerRegistry,
		ObservationSandbox:           reducers.NewObservationSandbox(reducers.ReadOnlyObservationGrant("xrec"), nil),
		WitnessRecorder:              witnessRecorder,
		RemediationManager:           remediationManager,
		RemediationOperationGate:     remediation.NewOperationGrant("rotate-key", "disable-key", "delete-secret"),
		QuarantineState:              quarantineState,
		QuarantineProjection:         quarantineProjection,
		QuarantineManager:            quarantineManager,
		QuarantineOverrideConfigured: len(cfg.QuarantineOverrideKeys) > 0,
		DriftProjection:              driftProjection,
		RoundsScheduled:              len(roundSchedules),
		RoundsScheduledByTenant:      schedulesByTenant,
		IssuanceAdmission:            quarantineManager,
		ProjectionOptions:            []projections.Option{projections.WithEventProjection(quarantineProjection), rounds.WithDriftProjection(driftProjection)},
		BackgroundWorkers: rounds.NewWorkers(rounds.WorkerOptions{
			Log:       roundsLog,
			Source:    &runtimeDigestSource{reducers: reducerRegistry, signer: cfg.Signer},
			Schedules: roundSchedules,
			Interval:  cfg.RoundInterval,
			// C4: the disagreement sink closes the loop the scheduler could not.
			// A round that detects two authorities committing to different
			// state now produces a signed witness in the ledger and a
			// quarantine admission decision, instead of appending nothing.
			Sink: &witnessEmitter{
				signer:     cfg.Signer,
				recorder:   witnessRecorder,
				quarantine: quarantineManager,
				now:        func() time.Time { return time.Now().UTC() },
				operations: storeUnfinishedOperations(cfg.Store),
			},
			Logger: cfg.Logger,
		}),
		RemediationOutboxFactory: remediation.NewLicensedOutboxFactory(),
		QuarantineOutboxFactory:  quarantine.NewLicensedOutboxFactory(quarantineState),
	}, nil
}

func reducerConfig(authorityID string, mode reducers.ObservationMode) reducers.ReducerConfig {
	return reducers.ReducerConfig{
		AuthorityID: authorityID,
		Scope:       authorityID,
		Mode:        mode,
		Grant:       reducers.ReadOnlyObservationGrant(authorityID),
	}
}

// runtimeObservationBudget is the most one authority observation may take.
const runtimeObservationBudget = 10 * time.Minute

type runtimeDigestSource struct {
	reducers *reducers.Registry
	signer   server.SignerProvider
}

func (s *runtimeDigestSource) DigestForRound(ctx context.Context, req rounds.DigestRequest) (rounds.PlaneObservation, error) {
	if s == nil || s.reducers == nil {
		return rounds.PlaneObservation{}, fmt.Errorf("xrec runtime: reducer registry is not configured")
	}
	// N0229: one plane observation gets a bounded budget, so a hung or hostile
	// authority cannot hold the serial rounds worker for every other schedule.
	obsCtx, cancel := context.WithTimeout(ctx, runtimeObservationBudget)
	defer cancel()
	observation, err := s.reducers.Observe(obsCtx, req.AuthorityID, req.TenantID)
	if err != nil {
		return rounds.PlaneObservation{}, err
	}
	built, err := digest.Build(digest.BuildRequest{
		Set:         observation.Set,
		AuthorityID: req.AuthorityID,
		Watermark: digest.Watermark{
			Position:   observation.Watermark.Position,
			ObservedAt: observation.Watermark.ObservedAt.UTC().Unix(),
		},
		GeneratedAt: time.Now().UTC().Unix(),
	})
	if err != nil {
		return rounds.PlaneObservation{}, err
	}
	if s.signer == nil || s.signer.Client() == nil {
		return rounds.PlaneObservation{}, fmt.Errorf("xrec runtime: signer is not configured")
	}
	signed, err := digest.Sign(ctx, s.signer.Client(), built.Body, "")
	if err != nil {
		return rounds.PlaneObservation{}, err
	}
	// The set and tree travel WITH the signed digest so a disagreement can be
	// witnessed against exactly the state the digest committed to, not a
	// re-observation racing the authority (epic C4).
	return rounds.PlaneObservation{Digest: signed, Set: observation.Set, Tree: built.Tree}, nil
}
