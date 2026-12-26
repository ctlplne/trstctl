// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/journalkey"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

var errProductionIngressCustodyUnavailable = errors.New("server: production event ingress requires tenant custody")
var errProjectionAdmissionNotReady = errors.New("server: projection admission requires a caught-up read model")
var errProjectionTenantQuarantined = errors.New("server: tenant projection requires recovery")

// errQuarantineResolutionMismatch refuses a resolution that does not name the
// tenant's current quarantine coordinate.
var errQuarantineResolutionMismatch = errors.New("server: quarantine resolution does not match the tenant's current quarantine")

// requireCurrentQuarantineResolution admits a resolution only for the exact
// failed event and reason the tenant's durable marker records, and only from
// the host recovery command. A resolution is the one ordinary event a quarantined tenant
// accepts, so it cannot name an event replay never rejected.
func requireCurrentQuarantineResolution(ctx context.Context, st *store.Store, event events.Event) error {
	payload, err := projections.DecodeProjectionTenantQuarantineResolved(event)
	if err != nil {
		return err
	}
	if event.Actor == nil || event.Actor.Subject != eventspec.LocalQuarantineResolveActor {
		return fmt.Errorf("%w: only the host recovery command may resolve a quarantine", errQuarantineResolutionMismatch)
	}
	seq, reason, found, err := st.ProjectionTenantQuarantineMarker(ctx, event.TenantID)
	if err != nil {
		return err
	}
	if !found || seq != payload.FailedSequence || reason != payload.ReasonCode {
		return errQuarantineResolutionMismatch
	}
	return nil
}

// protectedStageDigestFromKey binds producer admission and direct projection
// to the same purpose-bound deployment receipt key.
func protectedStageDigestFromKey(key seal.KeyWrapper) func([]byte) ([]byte, error) {
	digest, ok := key.(interface {
		DerivedDigest([]byte, []byte) ([]byte, error)
	})
	if !ok {
		return nil
	}
	return func(material []byte) ([]byte, error) {
		return digest.DerivedDigest([]byte("trstctl.projection.protected-stage.v1"), material)
	}
}

type verifiedRootRecoveryAdmissionContextKey struct{}

func verifiedRootRecoveryAdmission(ctx context.Context, event events.Event) bool {
	if ctx.Value(verifiedRootRecoveryAdmissionContextKey{}) != true || event.SchemaVersion != 1 ||
		(event.Type != delegation.TypeRootAnchorRegistered && event.Type != delegation.TypeRootAnchorUnprovisioned) {
		return false
	}
	payload, err := delegation.Decode(event)
	if err != nil {
		return false
	}
	switch root := payload.(type) {
	case delegation.RootAnchorRegisteredV1:
		return event.Type == delegation.TypeRootAnchorRegistered && root.TenantID == event.TenantID &&
			root.KeyID != "" && len(root.PublicDER) != 0 && root.AuthRef != "" &&
			event.ID == delegation.RootAnchorEventID(event.TenantID, root.KeyID)
	case delegation.RootAnchorUnprovisionedV1:
		return event.Type == delegation.TypeRootAnchorUnprovisioned && root.TenantID == event.TenantID &&
			root.KeyID != "" && len(root.PublicDER) != 0 && root.AuthRef != "" &&
			root.Reason == delegation.RootAnchorUnprovisionedReasonSignerAbsent &&
			event.ID == delegation.RootAnchorUnprovisionedEventID(event.TenantID, root.KeyID)
	default:
		return false
	}
}

func validateKnownCoreIngress(event events.Event) error {
	if err := projections.ValidateSchemaVersion(event); err != nil {
		return err
	}
	if projections.CoreEventTypeKnown(event.Type) && !json.Valid(event.Data) {
		return fmt.Errorf("server: core event %q requires a JSON payload", event.Type)
	}
	return nil
}

// openConfiguredEventSource creates exactly one custodian before any Open
// recovery can read protected history. The caller closes log, then custody,
// then signer, after all dispatch/projection workers have stopped. Even an
// empty directory setting attaches fail-closed readers for protected source.
func openConfiguredEventSource(ctx context.Context, cfg *config.Config, st *store.Store, key *jose.SigningKey, sanitized bool, backupRoots []string, extra ...events.OpenOption) (*events.Log, *eventProtectionRuntime, error) {
	return openConfiguredEventSourceWithCustody(ctx, cfg, st, key, sanitized, backupRoots, nil, extra...)
}

// OpenLocalProjectionSource attaches the normal sanitized event source to a
// local projector or Server build. They share its custodian and admission
// projector. The caller owns the database and keys across source lifetimes.
// A zero duplicate window uses the normal JetStream duration. Conformance
// tests can shorten it to exercise recovery after broker deduplication expires.
func (d *Deps) OpenLocalProjectionSource(ctx context.Context, cfg *config.Config, deployment *seal.LocalKEK, duplicateWindow time.Duration) (func() error, error) {
	if d.AuditSigningKey == nil {
		return nil, errors.New("local projection source requires configuration, store and custody keys")
	}
	_, closeSource, err := d.openLocalProjectionSource(ctx, cfg, deployment, events.WithDuplicateWindowForTesting(duplicateWindow))
	return closeSource, err
}

// OpenMeasuredProjectionSource records append latency on the installed server's
// coordinated log. The replay projector uses the same custody keys and checks
// the same event receipts as the admission projector.
func (d *Deps) OpenMeasuredProjectionSource(ctx context.Context, cfg *config.Config, deployment *seal.LocalKEK, observe func(time.Duration)) (*projections.Projector, func() error, error) {
	return d.openLocalProjectionSource(ctx, cfg, deployment, events.WithAppendObserver(observe))
}

func (d *Deps) openLocalProjectionSource(ctx context.Context, cfg *config.Config, deployment *seal.LocalKEK, option events.OpenOption) (*projections.Projector, func() error, error) {
	if cfg == nil || d.Store == nil || deployment == nil {
		return nil, nil, errors.New("local projection source requires configuration, store and deployment key")
	}
	if d.Log != nil || d.eventProtection != nil {
		return nil, nil, errors.New("local projection source already configured")
	}
	auditKey := d.AuditSigningKey
	if auditKey == nil {
		key, err := loadRunAuditSigningKey(ctx, d.Signer, nil)
		if err != nil {
			return nil, nil, err
		}
		auditKey = key
	}
	core, err := newRunTenantCustodyCore(cfg, d.Store, deployment, nil)
	if err != nil {
		return nil, nil, err
	}
	options, err := recoveryProjectionOptionsWithCustody(ctx, cfg, d.Store, nil, auditKey, core, nil, d.LicensedProjectionOptions...)
	if err != nil {
		return nil, nil, err
	}
	log, protection, err := openConfiguredEventSourceWithCustodyBeforeOpen(ctx, cfg, d.Store, auditKey,
		true, nil, core, func(runtime *eventProtectionRuntime) error {
			runtime.attachAdmissionProjector(projections.New(d.Store, append(runtime.projectionOptions(), options...)...))
			return nil
		}, option)
	if err != nil {
		return nil, nil, err
	}
	options = append(options, protection.projectionOptions()...)
	options = append(options, projections.WithCanonicalEventSource(log))
	projector := projections.New(d.Store, options...)
	protection.attachAdmissionProjector(projector)
	d.Log, d.eventProtection, d.AuditSigningKey = log, protection, auditKey
	// A consumer that has not supplied its own key domain uses the same pair
	// that validates its sealed events. Keep an explicitly supplied domain intact.
	if d.KEK == nil && d.TenantCrypto == nil {
		d.KEK, d.TenantCrypto = core.keyring, core.access
	}
	return projector, func() error { return errors.Join(log.Close(), protection.Close()) }, nil
}

// Maintenance and recovery must load the deployment KEK that already belongs
// to this target. Creating a fresh key here would make retained sealed history
// look recoverable while disconnecting it from its actual tenant custody.
func openConfiguredEventSourceWithExistingCustody(ctx context.Context, cfg *config.Config,
	st *store.Store, key *jose.SigningKey, signer SignerProvider, sanitized bool,
	backupRoots []string, extra ...events.OpenOption,
) (*events.Log, *eventProtectionRuntime, *runTenantCustodyCore, func(), error) {
	return openConfiguredEventSourceWithExistingCustodyBeforeOpen(ctx, cfg, st, key,
		signer, sanitized, backupRoots, nil, extra...)
}

func openConfiguredEventSourceWithExistingCustodyBeforeOpen(ctx context.Context, cfg *config.Config,
	st *store.Store, key *jose.SigningKey, signer SignerProvider, sanitized bool,
	backupRoots []string, beforeOpen func(*eventProtectionRuntime, *runTenantCustodyCore) error,
	extra ...events.OpenOption,
) (*events.Log, *eventProtectionRuntime, *runTenantCustodyCore, func(), error) {
	deployment, err := kek.Load(cfg.Secrets.KEKFile)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("load existing deployment KEK for event source: %w", err)
	}
	core, err := newRunTenantCustodyCore(cfg, st, deployment, signer)
	if err != nil {
		deployment.Destroy()
		return nil, nil, nil, nil, err
	}
	log, protection, err := openConfiguredEventSourceWithCustodyBeforeOpen(ctx, cfg, st, key,
		sanitized, backupRoots, core, func(runtime *eventProtectionRuntime) error {
			if beforeOpen == nil {
				return nil
			}
			return beforeOpen(runtime, core)
		}, extra...)
	if err != nil {
		deployment.Destroy()
		return nil, nil, nil, nil, err
	}
	closeSource := func() {
		_ = log.Close()
		_ = protection.Close()
		deployment.Destroy()
	}
	return log, protection, core, closeSource, nil
}

// The production caller supplies its already assembled custody core. This
// check runs before events.Open can inspect or recover a protected generation.
func openConfiguredEventSourceWithCustody(ctx context.Context, cfg *config.Config, st *store.Store, key *jose.SigningKey, sanitized bool, backupRoots []string, core *runTenantCustodyCore, extra ...events.OpenOption) (*events.Log, *eventProtectionRuntime, error) {
	return openConfiguredEventSourceWithCustodyBeforeOpen(ctx, cfg, st, key, sanitized,
		backupRoots, core, nil, extra...)
}

func openConfiguredEventSourceWithCustodyBeforeOpen(ctx context.Context, cfg *config.Config,
	st *store.Store, key *jose.SigningKey, sanitized bool, backupRoots []string,
	core *runTenantCustodyCore, beforeOpen func(*eventProtectionRuntime) error,
	extra ...events.OpenOption,
) (*events.Log, *eventProtectionRuntime, error) {
	if core != nil && st != nil && (core.access == nil || core.registry == nil || core.keyring == nil) {
		return nil, nil, errors.New("event source requires complete tenant custody")
	}
	if st != nil {
		if err := st.BootstrapRestoreAdmission(ctx); err != nil {
			return nil, nil, fmt.Errorf("bootstrap event ingress admission: %w", err)
		}
	}
	protection, err := newEventProtectionRuntime(cfg, st, key, backupRoots...)
	if err != nil {
		return nil, nil, fmt.Errorf("configure event protection: %w", err)
	}
	if core != nil {
		protection.protectedStagedDigest = protectedStageDigestFromKey(core.keyring)
	}
	if beforeOpen != nil {
		if err := beforeOpen(protection); err != nil {
			_ = protection.Close()
			return nil, nil, fmt.Errorf("preflight event source before broker open: %w", err)
		}
	}
	options := append(protection.openOptions(), extra...)
	if st != nil {
		options = append(options, events.WithRequiredAppendAdmission())
		options = append(options, events.WithRequiredBackupHistoryAdmission())
		options = append(options, events.WithBackupHistoryJournal(
			func(journalCtx context.Context, cut uint64, artifactDigest, action string,
				record events.BackupHistoryRecord, run func(context.Context) error,
			) error {
				return st.WithRawHistoryRecordJournal(journalCtx, cut, artifactDigest, action, record, run)
			}))
		// Install after caller options so no recovery constructor can replace
		// the target-local guards for direct event or raw-history library calls.
		var access func() tenantseal.Access
		if core != nil {
			access = func() tenantseal.Access { return core.access }
		}
		options = append(options, restoreEventIngressOptionWithCustody(st, access, protection.admissionProjector))
		options = append(options, events.WithBackupHistoryAdmission(
			func(admitCtx context.Context, cut uint64, artifactDigest string, run func(context.Context) (int, error)) (int, error) {
				// Refuse an absent owner before opening a maintenance activity: this
				// path has definitely performed no raw write and must leave no
				// unresolved restore token behind.
				if err := st.RequireFullRestoreHistoryOwner(admitCtx, cut, artifactDigest); err != nil {
					return 0, err
				}
				var count int
				err := st.WithRestoreRawHistoryAdmission(admitCtx, func(ownerCtx context.Context) error {
					if err := st.RequireFullRestoreHistoryOwner(ownerCtx, cut, artifactDigest); err != nil {
						return err
					}
					var runErr error
					count, runErr = run(ownerCtx)
					return runErr
				})
				return count, err
			}))
	}
	var log *events.Log
	if sanitized {
		log, err = openSanitizedHistoryAwareEventLogWithRecovery(ctx, cfg.NATS, st, key, cfg.Secrets.SecretRotationHistoryFleetReady, func(recovery context.Context, source *events.Log) error {
			return protection.recoverPendingDestruction(recovery, st, source)
		}, options...)
		if err == nil {
			if verifyErr := protection.reader.VerifyCurrentCustody(ctx); verifyErr != nil {
				_ = log.Close()
				log = nil
				err = fmt.Errorf("verify current event-key custody: %w", verifyErr)
			}
		}
	} else {
		log, err = openHistoryAwareEventLog(ctx, cfg.NATS, st, key, options...)
	}
	if err != nil {
		_ = protection.Close()
		return nil, nil, err
	}
	return log, protection, nil
}

func restoreEventIngressOptionWithCustody(st *store.Store, access func() tenantseal.Access,
	projector ...func() *projections.Projector,
) events.OpenOption {
	return events.WithStagingAppendAdmission(restoreEventIngressAdmissionWithCustody(st, access, projector...))
}

// CustodyValidatedEventIngressOption lets an isolated local harness use the
// production store-backed append admission with its own tenant custody. The
// caller must bootstrap the store's restore admission before opening the log.
func CustodyValidatedEventIngressOption(st *store.Store, access tenantseal.Access) events.OpenOption {
	return restoreEventIngressOptionWithCustody(st, func() tenantseal.Access { return access })
}

func restoreEventIngressAdmissionWithCustody(st *store.Store, access func() tenantseal.Access,
	projector ...func() *projections.Projector,
) events.AppendAdmission {
	var currentProjector func() *projections.Projector
	if len(projector) > 0 {
		currentProjector = projector[0]
	} else if st != nil {
		core := projections.New(st)
		currentProjector = func() *projections.Projector { return core }
	}
	return func(admitCtx context.Context, event events.Event,
		publish func(context.Context) (events.Event, error),
	) (events.Event, error) {
		if err := validateKnownCoreIngress(event); err != nil {
			return events.Event{}, err
		}
		var activeProjector *projections.Projector
		if currentProjector != nil {
			activeProjector = currentProjector()
		}
		if activeProjector != nil {
			if err := activeProjector.ValidatePreappendExtensions(); err != nil {
				return events.Event{}, err
			}
		}
		if activeProjector == nil && currentProjector != nil &&
			projections.OrdinaryExtensionCandidate(event) &&
			!verifiedRootRecoveryAdmission(admitCtx, event) {
			return events.Event{}, errProjectionAdmissionNotReady
		}
		stageCore := stagedCoreIngressEligible(event)
		previewProtectedCore := projections.ProtectedCoreEvent(event)
		previewRegistration := activeProjector != nil && event.Type == projections.EventTenantRegistered
		// Startup recovery can record verified extension facts before catch-up.
		// Once the served projector attaches, extension admission uses its rules.
		if stageCore || previewProtectedCore || previewRegistration ||
			(activeProjector != nil && projections.OrdinaryExtensionCandidate(event)) {
			if activeProjector == nil {
				return events.Event{}, errProjectionAdmissionNotReady
			}
			var published events.Event
			err := events.WithIngressHistoryRead(admitCtx, func(history context.Context) error {
				var admitErr error
				published, admitErr = admitStagedTenantEvent(history, st, activeProjector, access, event, publish,
					stageCore, previewProtectedCore, previewRegistration)
				return admitErr
			})
			return published, err
		}
		if event.Type == projections.EventProjectionTenantQuarantineResolved {
			if err := requireCurrentQuarantineResolution(admitCtx, st, event); err != nil {
				return events.Event{}, err
			}
		}
		var published events.Event
		err := st.WithRestoreEventIngress(admitCtx, event.TenantID, event.ID, event.Type,
			func(ownerCtx context.Context) error {
				var current tenantseal.Access
				if access != nil {
					current = access()
				}
				if current == nil {
					return store.RestoreActivityNoEffect(errProductionIngressCustodyUnavailable)
				}
				if err := validateSealedIngressCandidate(ownerCtx, current, event); err != nil {
					// No publication callback has run. Settle this exact ingress
					// start as proven no-effect so a rejected stale candidate cannot
					// block a later restore or key rotation indefinitely.
					return store.RestoreActivityNoEffect(err)
				}
				var publishErr error
				published, publishErr = publish(ownerCtx)
				return publishErr
			})
		return published, err
	}
}

func stagedCoreIngressEligible(event events.Event) bool {
	return projections.OrdinaryCoreEvent(event)
}

// Stage core events in the producer's tenant transaction, using a keyed
// receipt for protected events. Preview extension events in the same
// transaction. Admission remains held through publication and SQL commit.
func admitStagedTenantEvent(ctx context.Context, st *store.Store, projector *projections.Projector,
	access func() tenantseal.Access, event events.Event,
	publish func(context.Context) (events.Event, error), stageCore, previewProtectedCore, previewRegistration bool,
) (events.Event, error) {
	var published events.Event
	err := st.WithGlobalKeyStateAdmission(ctx, store.KeyStateShared, func(admitted context.Context) error {
		run := func(tx pgx.Tx) error {
			owned := admitted
			if st.HasKeyStateOwnerContext(admitted) {
				require := st.RequireKeyStateOwnerHandle // WithRestoreEventIngress asks PostgreSQL
				if st.HasKeyStateSnapshotEvent(admitted) {
					require = st.RequireKeyStateOwnerTx
				}
				if err := require(admitted, tx, event.TenantID, store.KeyStateShared); err != nil {
					return err
				}
			} else {
				var err error
				owned, err = st.BindKeyStateOwnerTx(admitted, tx, event.TenantID, store.KeyStateShared)
				if err != nil {
					return err
				}
			}
			// A quarantined tenant is refused before anything is published. The check
			// also queues this writer behind the tenant's others, so it comes before
			// the event's identity and the log's position are read.
			quarantine := &store.TenantQuarantineCheck{}
			//
			// The start of the append commits while the event is staged; every publication
			// below waits for it first.
			prepared := store.WithIngressStartBeside(store.WithTenantQuarantineCheck(owned, quarantine))
			return st.WithRestoreEventIngress(prepared, event.TenantID, event.ID, event.Type,
				func(ingress context.Context) error {
					if !quarantine.Done {
						quarantined, err := st.ProjectionTenantQuarantinedTx(ingress, tx, event.TenantID)
						if err != nil {
							return store.RestoreActivityNoEffect(err)
						}
						quarantine.Done, quarantine.Quarantined = true, quarantined
					}
					if quarantine.Quarantined {
						return store.RestoreActivityNoEffect(errProjectionTenantQuarantined)
					}
					var current tenantseal.Access
					if access != nil {
						current = access()
					}
					if current == nil {
						return store.RestoreActivityNoEffect(errProductionIngressCustodyUnavailable)
					}
					if err := validateSealedIngressCandidate(ingress, current, event); err != nil {
						return store.RestoreActivityNoEffect(err)
					}
					if _, found, err := events.IngressEventByID(ingress, event.ID); err != nil {
						return store.RestoreActivityNoEffect(err)
					} else if found {
						if err := st.IngressStarted(ingress); err != nil {
							return err
						}
						var publishErr error
						published, publishErr = publish(ingress)
						if publishErr != nil {
							return publishErr
						}
						return settleAcknowledgedCommandProjection(ingress, st, tx, event, false)
					}
					position, err := events.IngressObserveAppendStream(ingress, event.TenantID)
					if err != nil {
						return store.RestoreActivityNoEffect(err)
					}
					if position.Sequence() == ^uint64(0) {
						return store.RestoreActivityNoEffect(events.ErrAppendPositionChanged)
					}
					candidate := event
					candidate.Sequence = position.Sequence() + 1
					var stageErr error
					staged := stageCore || previewProtectedCore && projector.ProtectedStagingReady()
					if stageCore {
						stageErr = projector.StagePreappendTx(ingress, tx, candidate)
					} else if staged {
						stageErr = projector.StageProtectedPreappendTx(ingress, tx, candidate)
					} else if previewProtectedCore {
						stageErr = projector.PreviewProtectedCoreTx(ingress, tx, candidate)
					} else if previewRegistration {
						stageErr = projector.PreviewTenantRegistrationTx(ingress, tx, candidate)
					} else {
						stageErr = projector.PreviewTransactionalExtensionsTx(ingress, tx, candidate)
					}
					if stageErr != nil {
						return store.RestoreActivityNoEffect(stageErr)
					}
					if err := st.IngressStarted(ingress); err != nil {
						return err
					}
					published, err = events.IngressAtStreamPosition(ingress, event.TenantID, position, publish)
					if errors.Is(err, events.ErrAppendPositionChanged) {
						return store.RestoreActivityNoEffect(err)
					}
					if err != nil {
						return resolveUnacknowledgedStagedPublish(ingress, event, position, err)
					}
					if published.ID != candidate.ID || published.Type != candidate.Type ||
						published.TenantID != candidate.TenantID || published.Sequence != candidate.Sequence ||
						!published.Time.Equal(candidate.Time) || published.SchemaVersion != candidate.SchemaVersion ||
						!bytes.Equal(published.Data, candidate.Data) || !reflect.DeepEqual(published.Actor, candidate.Actor) {
						return store.RestoreActivityNoEffect(events.ErrAppendPositionChanged)
					}
					return settleAcknowledgedCommandProjection(ingress, st, tx, event, staged)
				})
		}
		if found, err := st.StageTenantEventTx(admitted, event.TenantID, run); found || err != nil {
			return err
		}
		return st.WithTenantEventProjection(admitted, event.TenantID, run)
	})
	return published, err
}

// settleAcknowledgedCommandProjection settles the command-apply projection
// start in the producer's transaction after the broker acknowledged the event.
// If that fails (a canceled request, a lost connection), the event is already
// in the canonical log, so the ingress start is complete and is settled as
// terminal; the projection start stays open for canonical replay, which
// projects the event and settles it. Leaving the ingress start open instead
// would block every tenant key-domain and restore operation with nothing
// left to resolve it.
//
// staged says that tx holds the event's projection, and with it the lock which makes the
// catch-up of the read model wait for tx. Without one, as for an audit entry, the catch-up
// reads the log on its own and can be first on a busy server. It has then applied the event
// in full, and nothing of it is left for tx to do.
func settleAcknowledgedCommandProjection(ctx context.Context, st *store.Store, tx pgx.Tx, event events.Event, staged bool) error {
	err := st.SettleCommandProjectionTx(ctx, tx, event.TenantID, event.ID)
	if err == nil || !staged && errors.Is(err, store.ErrCommandProjectionReplayed) {
		return nil
	}
	return store.RestoreActivityTerminal(err)
}

// stagedPublishProofTimeout bounds the post-failure proof below. It runs on a
// context detached from the caller's cancellation, because the usual reason
// the publish outcome is unknown is that the caller's context ended.
const stagedPublishProofTimeout = 5 * time.Second

// resolveUnacknowledgedStagedPublish decides what a failed staged publish
// means for its durable ingress start. The start may be settled as "no effect"
// only on proof that the event is not in the log and cannot arrive later; an
// event that is in the log completes the ingress start; anything else leaves
// the start unresolved (fail closed).
//
// Proof of absence: publication carries expect-last-sequence = position, so a
// late delivery of the same message is refused once the stream head has moved
// past position, and the head never moves back. The head is observed first,
// then the event ID is looked up at a head at least that high, so an event
// stored before the observation is seen by the lookup and none stored after
// it can match. The order must not be swapped.
func resolveUnacknowledgedStagedPublish(ingress context.Context, event events.Event,
	position events.AppendStreamPosition, publishErr error,
) error {
	return proveStagedPublishOutcome(ingress, event, position.Sequence(), publishErr,
		func(ctx context.Context) (uint64, error) {
			head, err := events.IngressObserveAppendStream(ctx, event.TenantID)
			return head.Sequence(), err
		},
		func(ctx context.Context) (events.Event, bool, error) {
			return events.IngressEventByID(ctx, event.ID)
		},
		func(ctx context.Context) (events.StagedPublishResend, error) {
			return events.IngressResendStagedPublish(ctx, event.ID, position)
		})
}

func proveStagedPublishOutcome(ingress context.Context, event events.Event, fence uint64, publishErr error,
	observeHead func(context.Context) (uint64, error),
	lookup func(context.Context) (events.Event, bool, error),
	resend func(context.Context) (events.StagedPublishResend, error),
) error {
	proof, cancel := context.WithTimeout(context.WithoutCancel(ingress), stagedPublishProofTimeout)
	defer cancel()
	head, err := observeHead(proof)
	if err != nil {
		return publishErr
	}
	current, found, err := lookup(proof)
	if err != nil {
		return publishErr
	}
	if found {
		return settleFoundStagedPublish(event, current, publishErr)
	}
	if head > fence {
		return store.RestoreActivityNoEffect(publishErr)
	}
	// Not in the log and the stream has not moved past the publication's fence
	// (a quiet stream): a delayed or never-sent delivery is still possible, and
	// the broker may not have ingested a sent message yet, so neither lookup nor
	// flush proves anything. Re-send the same publish once (same message ID,
	// same bytes, same expected-last-sequence). Either the broker stores it now
	// (the event is in the log), or it refuses the fence (the head moved:
	// look up again; present means stored, absent means never stored and, the
	// fence being passed, never storable), or we learn nothing and the start
	// stays unresolved (fail closed).
	outcome, err := resend(proof)
	if err != nil {
		return publishErr
	}
	switch outcome {
	case events.StagedPublishInLog:
		return store.RestoreActivityTerminal(publishErr)
	case events.StagedPublishFenceRefused:
		current, found, err = lookup(proof)
		if err != nil {
			return publishErr
		}
		if found {
			return settleFoundStagedPublish(event, current, publishErr)
		}
		return store.RestoreActivityNoEffect(publishErr)
	}
	return publishErr
}

// settleFoundStagedPublish completes the ingress start for an event that is in
// the canonical log. The command-apply projection start stays open until
// canonical replay projects the event and settles it, exactly as after a lost
// SQL commit. A conflicting identity is never settled here.
func settleFoundStagedPublish(event, current events.Event, publishErr error) error {
	if current.ID != event.ID || current.TenantID != event.TenantID || current.Type != event.Type {
		return publishErr
	}
	return store.RestoreActivityTerminal(publishErr)
}

// restoreEventIngressOptionsWithJournal is the store-backed producer, exact
// wire, and canonical readback stage. It is not attached to served construction
// until the separate command/projection token can settle after SQL commit.
type ingressJournalAttemptContextKey struct{}

type ingressJournalAttempt struct {
	eventID, tenantID, keyID string
	mac                      []byte
}

func restoreEventIngressOptionsWithJournal(st *store.Store, access func() tenantseal.Access,
	keys journalkey.Files,
) []events.OpenOption {
	return []events.OpenOption{
		events.WithIngressWireStage(func(ctx context.Context, _ events.Event, wireHash string) error {
			return st.StageEventIngressCandidateWire(ctx, wireHash)
		}),
		events.WithStagingAppendAdmission(func(admitCtx context.Context, event events.Event,
			publish func(context.Context) (events.Event, error),
		) (events.Event, error) {
			if err := validateKnownCoreIngress(event); err != nil {
				return events.Event{}, err
			}
			if st.HasKeyStateOwnerContext(admitCtx) && !events.IngressHistoryReadPreheld(admitCtx) {
				return events.Event{}, store.ErrKeyStateOwnerUnavailable
			}
			var published events.Event
			mode := store.KeyStateShared
			if events.RequiresExclusiveKeyStateAdmission(event.Type) {
				mode = store.KeyStateExclusive
			}
			err := st.WithRestoreIngressSession(admitCtx, func(session context.Context) error {
				return st.WithGlobalKeyStateAdmission(session, mode, func(keyState context.Context) error {
					return events.WithIngressHistoryRead(keyState, func(history context.Context) error {
						return st.WithRestoreEventIngress(history, event.TenantID, event.ID, event.Type,
							func(ownerCtx context.Context) error {
								var current tenantseal.Access
								if access != nil {
									current = access()
								}
								if current == nil {
									return store.RestoreActivityNoEffect(errProductionIngressCustodyUnavailable)
								}
								if err := validateSealedIngressCandidate(ownerCtx, current, event); err != nil {
									return store.RestoreActivityNoEffect(err)
								}
								var commitment store.EventIngressProducerCommitment
								err := keys.WithActiveKey(func(keyID string, key []byte) error {
									mac, explicitTime, macErr := events.IngressProducerMAC(ownerCtx, key, keyID, event)
									if macErr != nil {
										return macErr
									}
									commitment = store.EventIngressProducerCommitment{
										TenantScope: event.TenantID, EventID: event.ID, EventType: event.Type,
										KeyID: keyID, MAC: mac, ExplicitTime: explicitTime,
									}
									return st.StageEventIngressProducer(ownerCtx, commitment)
								})
								if err != nil {
									// No producer row means no publication path was entered. A
									// failed SQL stage may be ambiguous, so only a missing key or
									// invalid producer view is proven no effect here.
									if commitment.EventID == "" {
										return store.RestoreActivityNoEffect(err)
									}
									return err
								}
								defer secret.Wipe(commitment.MAC)
								var publishErr error
								published, publishErr = publish(context.WithValue(ownerCtx,
									ingressJournalAttemptContextKey{}, &ingressJournalAttempt{
										eventID: event.ID, tenantID: event.TenantID,
										keyID: commitment.KeyID, mac: commitment.MAC,
									}))
								if publishErr != nil {
									if noPublicationErr := st.VerifyEventIngressNoPublication(ownerCtx); noPublicationErr == nil {
										return store.RestoreActivityNoEffect(publishErr)
									}
								}
								return publishErr
							})
					})
				})
			})
			return published, err
		}),
		events.WithIngressCanonicalProof(func(ctx context.Context, candidate, canonical events.Event,
			canonicalWireHash string, duplicate bool,
		) error {
			attempt, ok := ctx.Value(ingressJournalAttemptContextKey{}).(*ingressJournalAttempt)
			if !ok || attempt == nil || candidate.ID != attempt.eventID ||
				candidate.TenantID != attempt.tenantID || canonical.ID != attempt.eventID ||
				canonical.TenantID != attempt.tenantID {
				return store.ErrRestoreActivityUnresolved
			}
			if err := keys.WithKey(attempt.keyID, func(key []byte) error {
				producerMAC, _, err := events.IngressProducerMAC(ctx, key, attempt.keyID, candidate)
				if err != nil {
					return err
				}
				defer secret.Wipe(producerMAC)
				if !crypto.ConstantTimeEqual(producerMAC, attempt.mac) {
					return store.ErrRestoreActivityUnresolved
				}
				canonicalMAC, _, err := events.IngressCanonicalProducerMAC(ctx, key, attempt.keyID, canonical)
				if err != nil {
					return err
				}
				defer secret.Wipe(canonicalMAC)
				if (!duplicate || candidate.Protection != nil || canonical.Protection != nil) &&
					!crypto.ConstantTimeEqual(producerMAC, canonicalMAC) {
					return store.ErrRestoreActivityUnresolved
				}
				return nil
			}); err != nil {
				return err
			}
			return st.VerifyEventIngressCanonical(ctx, canonicalWireHash, canonical.Sequence, duplicate)
		}),
	}
}
