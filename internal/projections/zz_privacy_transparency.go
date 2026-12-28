// SPDX-License-Identifier: BUSL-1.1

package projections

import "trstctl.com/trstctl/internal/events"

// addTransparencyPrivacyShapes closes what CT logs answered for submissions
// (A213): log URLs, log ids and keys, SCT times, digests and inclusion facts,
// no personal data; and the public certificate bytes recovered for an
// inventory row (A215).
func addTransparencyPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventType: EventCertificateSCTRecorded, Version: 1}] = privacyPayloadShape[CertificateSCTRecorded]()
	shapes[privacyEventPolicyKey{EventType: EventCertificateSCTInclusion, Version: 1}] = privacyPayloadShape[CertificateSCTInclusion]()
	// A215: recovered certificate bytes and where they came from.
	shapes[privacyEventPolicyKey{EventType: EventCertificateDERRecovered, Version: 1}] = privacyPayloadShape[CertificateDERRecovered]()
}

// addCertificatePresencePrivacyShapes closes what a finished scan says about certificates.
func addCertificatePresencePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventType: EventCertificatePresenceChanged, Version: 1}] = privacyPayloadShape[CertificatePresenceChanged]()
	shapes[privacyEventPolicyKey{EventType: EventCertificateInServiceAgain, Version: 1}] = privacyPayloadShape[CertificateInServiceAgain]()
}

// addCertificatePresencePrivacyPolicies declares what a finished scan says about certificates:
// fingerprints, the ID of the scan, and the addresses it read, which are protocol values as in
// the finding that recorded them.
func addCertificatePresencePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	var rules []events.PrivacyFieldRule
	for _, path := range []string{"/run_id", "/not_found/*", "/replaced/*", "/in_use/*",
		"/replaced_by_scan/*/fingerprint", "/replaced_by_scan/*/address", "/replaced_by_scan/*/by"} {
		rules = append(rules, privacyRule(path, events.PrivacyFieldOpaqueExact))
	}
	policies[privacyEventPolicyKey{EventType: EventCertificatePresenceChanged, Version: 1}] = privacyRules(rules...)
	policies[privacyEventPolicyKey{EventType: EventCertificateInServiceAgain, Version: 1}] = privacyRules(
		privacyRule("/restored", events.PrivacyFieldOpaqueExact), privacyRule("/superseded/*", events.PrivacyFieldOpaqueExact))
}
