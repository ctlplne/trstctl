// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// PQC migration is free core (AN-9): the served event log refuses an append
// whose exact (type, schema) has no privacy policy, so these closed policies
// register here, in the owning package, and never behind the ee/ seam.
// TargetConfig and sealed outbox bytes are deliberately opaque; the surrounding
// typed shape still rejects an added field or container change under schema v1.
func init() {
	rejecting := func(shape events.PrivacyPayloadShape, rules ...events.PrivacyFieldRule) events.PrivacyEventPolicy {
		return events.PrivacyEventPolicy{Rules: rules, PayloadShape: shape, RejectSubjectData: true}
	}
	opaque := func(path string) events.PrivacyFieldRule {
		return events.PrivacyFieldRule{Path: path, Mode: events.PrivacyFieldOpaqueExact}
	}
	policies := []struct {
		eventType string
		version   int
		policy    events.PrivacyEventPolicy
	}{
		{EventTLSFindingPrepared, 1, rejecting(events.PrivacyPayloadShapeOf[TLSFindingPrepared]())},
		{EventTLSFindingCompleted, 1, rejecting(events.PrivacyPayloadShapeOf[TLSFindingCompleted](),
			opaque("/intent/target_config"), opaque("/intent/sealed_outbox_payload"))},
		{EventTLSFindingRollbackCompleted, 1, rejecting(events.PrivacyPayloadShapeOf[TLSFindingRollbackCompleted]())},
		{EventTLSFindingFailed, 1, rejecting(events.PrivacyPayloadShapeOf[TLSFindingFailure]())},
		{EventCertificateFindingApplied, 1, rejecting(events.PrivacyPayloadShapeOf[CertificateFindingApplied]())},
		{EventCertificateFindingRenewed, 1, rejecting(events.PrivacyPayloadShapeOf[CertificateFindingRenewed]())},
		{EventCertificateFindingRolledBack, 1, rejecting(events.PrivacyPayloadShapeOf[CertificateFindingRolledBack]())},
		{EventCertificateRollbackRequested, 1, rejecting(events.PrivacyPayloadShapeOf[HostCertificateRollbackRequested](),
			opaque("/intents/*/payload"))},
	}
	// C0543: the receipts that name a job repeat their shape at the version that
	// names it by the tenant's reference; the field set is the same. Only the
	// types in newestReceiptVersion have such a version.
	for _, p := range policies {
		if newest, ok := newestReceiptVersion[p.eventType]; ok && p.version == 1 {
			policies = append(policies, struct {
				eventType string
				version   int
				policy    events.PrivacyEventPolicy
			}{p.eventType, newest, p.policy})
		}
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, p.version, p.policy); err != nil {
			panic(fmt.Sprintf("pqcmigration: register privacy policy for %s v%d: %v", p.eventType, p.version, err))
		}
	}
}
