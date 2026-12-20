// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"bytes"
	"testing"

	"trstctl.com/trstctl/internal/events"
)

func TestSelectedRenewalPreservesOpaqueResponderDuringPrivacyRewrite(t *testing.T) {
	payload := []byte(completePrivacyFixture[privacySelectedRenewal](t, `{"identity_id":"identity-a","from":"deployed","to":"renewing","idempotency_key":"stable-key","origin":{"certificate_id":"certificate-a","fingerprint":"aa4a","owner_id":"application","certificate_owner_id":"a","issuer_source":"ca","issuer_id":"ca","identity_digest":"aa4a","profile":{"requested_ttl_seconds":3600,"effective_ttl_seconds":3600}}}`))
	if !bytes.Contains(payload, []byte(`"certificate_owner_id":"a"`)) {
		t.Fatal("missing separate certificate owner in privacy fixture")
	}
	got, changed, err := events.PseudonymizeEventDataForSubject(payload, "tenant-a", "a", EventIdentityRenewing, LifecycleSelectedRenewalEventSchemaVersion)
	if err != nil || changed || !bytes.Equal(got, payload) {
		t.Fatalf("rewrote an opaque owner reference or rejected a valid reviewed renewal: changed=%t err=%v", changed, err)
	}
	unknown := bytes.Replace(payload, []byte("certificate_owner_id"), []byte("certificate_owner_email"), 1)
	if _, _, err := events.PseudonymizeEventDataForSubject(unknown, "tenant-a", "a", EventIdentityRenewing, LifecycleSelectedRenewalEventSchemaVersion); err == nil {
		t.Fatal("accepted an unclassified owner field")
	}
}
