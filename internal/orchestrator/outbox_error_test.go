// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/managedkeystate"
)

type classifiedOutboxTestError struct{ class string }

func (e classifiedOutboxTestError) Error() string             { return "attacker-controlled detail" }
func (e classifiedOutboxTestError) SafeDeliveryClass() string { return e.class }

func TestOnlyVerifiedChangedChannelTestStopsBeforeRetryBudget(t *testing.T) {
	const mismatch = "notification_test_destination_changed"
	cause := classifiedOutboxTestError{class: mismatch}
	changed := DefiniteNoEffect(cause)
	claim := claimedOutboxEntry{attempts: 1, msg: Message{Destination: "notification.test"}}
	if !claim.terminalFailure(10, changed) {
		t.Fatal("stale test will be retried")
	}
	for _, err := range []error{nil, cause, errors.New(mismatch), DefiniteNoEffect(errors.New(mismatch)), DeferDelivery(changed), DefiniteNoEffect(classifiedOutboxTestError{class: "notification_receiver_not_configured"})} {
		if claim.terminalFailure(10, err) {
			t.Errorf("non-terminal test error was made permanent: %T", err)
		}
	}
	claim.msg.Destination = "notification.approval"
	if claim.terminalFailure(10, changed) {
		t.Fatal("unrelated notice lost its retry budget")
	}
	claim.attempts = 10
	if !claim.terminalFailure(10, cause) || claim.terminalFailure(10, DeferDelivery(cause)) || claim.terminalFailure(10, nil) {
		t.Fatal("existing retry and deferral behavior changed")
	}
}

func TestOnlyBoundInactiveReopeningsStopBeforeRetryBudget(t *testing.T) {
	cause := classifiedOutboxTestError{class: "notification_expiry_reopening_inactive"}
	stopped := DefiniteNoEffect(cause)
	for dest, key := range map[string]string{"notification.expiry_owner": "expiry-reopened-owner:v1", "notification.expiry": "expiry-reopened:leaf:v1"} {
		claim := claimedOutboxEntry{attempts: 1, msg: Message{Destination: dest, IdempotencyKey: key}}
		if !claim.terminalFailure(10, stopped) {
			t.Errorf("inactive %s would retry", dest)
		}
		for _, err := range []error{cause, DeferDelivery(stopped), DefiniteNoEffect(errors.New(cause.class)), DefiniteNoEffect(classifiedOutboxTestError{class: "notification_expiry_contact_changed"}), DefiniteNoEffect(errors.New("store unavailable"))} {
			if claim.terminalFailure(10, err) {
				t.Errorf("ordinary %s failure lost retry budget", dest)
			}
		}
		claim.msg.IdempotencyKey = "expiry:leaf"
		if claim.terminalFailure(10, stopped) {
			t.Errorf("ordinary expiry invalidated for %s", dest)
		}
	}
}

func TestPersistedDeliveryErrorAcceptsOnlyClosedSafeClasses(t *testing.T) {
	const permission = "postgres_session_termination_denied"
	if persistedDeliveryError(classifiedOutboxTestError{class: permission}) != permission || persistedDeliveryError(errors.New(permission)) != "external_delivery_failed" || persistedDeliveryError(classifiedOutboxTestError{class: permission + " details"}) != "external_delivery_failed" {
		t.Error("only the exact typed session refusal may be stored")
	}
	const testTarget = "notification_test_destination_changed"
	if persistedDeliveryError(classifiedOutboxTestError{class: testTarget}) != testTarget || persistedDeliveryError(errors.New(testTarget)) != "external_delivery_failed" {
		t.Fatal("only the typed changed channel test error is safe to persist")
	}
	const changed = "notification_expiry_contact_changed"
	if persistedDeliveryError(classifiedOutboxTestError{class: changed}) != changed || persistedDeliveryError(errors.New(changed)) != "external_delivery_failed" {
		t.Fatal("only the typed expiry contact failure is safe to persist")
	}
	if got := persistedDeliveryError(classifiedOutboxTestError{class: "notification_destination_blocked"}); got != "notification_destination_blocked" {
		t.Fatalf("safe destination policy class = %q", got)
	}
	if got := persistedDeliveryError(errors.New("notification_destination_blocked")); got != "external_delivery_failed" {
		t.Fatal("untrusted prose must not impersonate a policy rejection")
	}
	if got := persistedDeliveryError(classifiedOutboxTestError{class: "notification_receipt_binding_conflict"}); got != "notification_receipt_binding_conflict" {
		t.Fatalf("retained receipt conflict class = %q", got)
	}

	if got := persistedDeliveryError(classifiedOutboxTestError{class: "notification_receiver_not_configured"}); got != "notification_receiver_not_configured" {
		t.Fatalf("missing receiver class = %q", got)
	}
	if got := persistedDeliveryError(classifiedOutboxTestError{class: "external_ca_finalize_failed"}); got != "external_ca_finalize_failed" {
		t.Fatalf("known safe class = %q", got)
	}
	// A206-L1: why a report removal under the retention did not complete.
	for _, class := range []string{"report_removal_refused", "report_removal_kept", "report_removal_unconfirmed"} {
		if got := persistedDeliveryError(classifiedOutboxTestError{class: class}); got != class {
			t.Fatalf("report removal class %s = %q", class, got)
		}
	}
	if got := persistedDeliveryError(errors.New("crypto: leaf profile violation: profile maximum validity leaves no usable lifetime")); got != "external_delivery_failed" {
		t.Fatal("error prose impersonated local validity refusal")
	}
	if got := persistedDeliveryError(classifiedOutboxTestError{class: "certificate_profile_validity_refused"}); got != "external_delivery_failed" {
		t.Fatal("untrusted classifier impersonated typed local refusal")
	}

	if got := persistedDeliveryError(classifiedOutboxTestError{class: "attacker-controlled detail"}); got != "external_delivery_failed" {
		t.Fatalf("untrusted class was persisted as %q", got)
	}
}

func TestClassifiedEffectIndeterminateRetainsOnlyClosedSafeClass(t *testing.T) {
	const unsafe = "upstream response containing private material"
	err := classifiedEffectIndeterminate(classifiedOutboxTestError{class: "external_ca_finalize_failed"})
	if !errors.Is(err, ErrEffectIndeterminate) {
		t.Fatalf("classified error = %v, want ErrEffectIndeterminate", err)
	}
	if strings.Contains(err.Error(), unsafe) || strings.Contains(err.Error(), "attacker-controlled") {
		t.Fatalf("classified error rendered upstream detail: %q", err)
	}
	if got := persistedDeliveryError(err); got != "external_ca_finalize_failed" {
		t.Fatalf("persisted class = %q, want external_ca_finalize_failed", got)
	}

	untrusted := classifiedEffectIndeterminate(classifiedOutboxTestError{class: unsafe})
	if got := persistedDeliveryError(untrusted); got != "external_delivery_failed" {
		t.Fatalf("untrusted class persisted as %q", got)
	}
}

func TestVaultOutboxClassesDoNotReleaseSigningClaim(t *testing.T) {
	for _, code := range []string{"external_ca_profile_refused", "external_ca_vault_request_refused", "external_ca_vault_access_denied", "external_ca_vault_route_missing", "external_ca_vault_result_unconfirmed"} {
		cause := classifiedOutboxTestError{class: code}
		safe := classifiedEffectIndeterminate(cause)
		if !errors.Is(safe, ErrEffectIndeterminate) || persistedDeliveryError(safe) != code || strings.Contains(safe.Error(), cause.Error()) {
			t.Fatalf("lost safe class or duplicate protection for %s", code)
		}
		if persistedDeliveryError(errors.New(code)) == code || persistedDeliveryError(classifiedOutboxTestError{class: code + "-untrusted"}) == code+"-untrusted" {
			t.Fatalf("trusted arbitrary receiver text for %s", code)
		}
	}
}

// B4-03: a certificate profile refusal before any signature ends an issuance
// or renewal job at once, with its own recorded class, instead of spending
// the retry budget on a refusal the same profile will repeat. An undifferentiated
// failure keeps its retries.
func TestProfileRefusalEndsTheJobAtOnce(t *testing.T) {
	refused := DefiniteNoEffect(IssuanceProfileRefused(errors.New(`profile "web" does not allow key algorithm "RSA-2048"`)))
	for _, destination := range []string{"ca.issue", "ca.renew", "external-ca.issue"} {
		claim := claimedOutboxEntry{attempts: 1, msg: Message{Destination: destination}}
		if !claim.terminalFailure(10, refused) {
			t.Errorf("%s: a profile refusal kept its retry budget", destination)
		}
		if claim.terminalFailure(10, IssuanceProfileRefused(errors.New("not proven pre-I/O"))) {
			t.Errorf("%s: a refusal without a no-effect proof was made permanent", destination)
		}
		if claim.terminalFailure(10, DefiniteNoEffect(errors.New("signer busy"))) {
			t.Errorf("%s: an ordinary no-effect failure lost its retries", destination)
		}
	}
	if got := persistedDeliveryError(refused); got != "certificate_profile_refused" {
		t.Fatalf("persisted class = %q, want certificate_profile_refused", got)
	}
	if strings.Contains(persistedDeliveryError(refused), "RSA") {
		t.Fatal("the refusal prose was persisted")
	}
}

// A request that the signer signed before a restore must end at once with its
// own reason: signing it again would give one request two certificates.
func TestSignedBeforeRestoreEndsTheRequestWithItsOwnReason(t *testing.T) {
	err := SignedBeforeRestore()
	claim := claimedOutboxEntry{attempts: 1, msg: Message{Destination: "ca.issue"}}
	if !claim.terminalFailure(10, err) {
		t.Fatal("a request that the signer signed before the restore would be retried")
	}
	if got := persistedDeliveryError(err); got != "signed_before_restore" {
		t.Fatalf("recorded reason = %q", got)
	}
	if claim.terminalFailure(10, DeferDelivery(err)) || claim.terminalFailure(10, ErrSignedBeforeRestore) {
		t.Fatal("only the definite no-effect refusal ends the request")
	}
}

func TestManagedKeyAllocationDeferralRequiresSignerReconciliation(t *testing.T) {
	cause := managedkeystate.ErrAllocationUnconfirmed
	if got := persistedDeliveryError(DeferDelivery(cause)); got != managedkeystate.AllocationUnconfirmed {
		t.Fatalf("lost allocation evidence: %q", got)
	}
	for _, err := range []error{cause, DeferDelivery(errors.New(cause.Error())), DeferDelivery(classifiedOutboxTestError{class: managedkeystate.AllocationUnconfirmed})} {
		if persistedDeliveryError(err) == managedkeystate.AllocationUnconfirmed {
			t.Fatal("an ordinary error was treated as a reconciled allocation")
		}
	}
}
