// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantseal"
)

// These fixtures isolate error reporting only. They do not qualify actual
// ciphertext authentication; the real tenant/AAD controls remain separate.
type ingressCauseAccess struct {
	cause  error
	cipher tenantseal.Cipher
	calls  int
}

func (a *ingressCauseAccess) WithTenant(_ context.Context, _ string, fn func(tenantseal.Cipher) error) error {
	a.calls++
	if a.cause != nil {
		return a.cause
	}
	return fn(a.cipher)
}

type ingressCauseCipher struct {
	verified bool
	cause    error
}

func (ingressCauseCipher) Seal(_, _ []byte) ([]byte, error) {
	return nil, errors.New("unused fixture seal")
}
func (ingressCauseCipher) Open(_, _ []byte) ([]byte, error) {
	return nil, errors.New("unused fixture open")
}
func (c ingressCauseCipher) VerifyRewrapPair(_, _, _ []byte) (bool, error) {
	return c.verified, c.cause
}

func ingressCauseCandidate(t *testing.T) events.Event {
	t.Helper()
	body, err := json.Marshal(projections.CodeSigningCommanded{
		OperationID: "codesign-error-identity", Mode: "key", RequestHash: "request-error-identity", SealedCommand: []byte{1},
	})
	if err != nil {
		t.Fatal(err)
	}
	return events.Event{TenantID: "11111111-1111-4111-8111-111111111111", Type: projections.EventCodeSigningCommanded,
		SchemaVersion: projections.CodeSigningPrivacySafeEventSchemaVersion, Data: body}
}

func TestSealedIngressCandidatePreservesFailureCause(t *testing.T) {
	privateCause := errors.New("synthetic-private-custody-detail")
	socket := fmt.Errorf("synthetic write failed: %w", &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded})
	for name, cause := range map[string]error{
		"deadline":            context.DeadlineExceeded,
		"canceled":            context.Canceled,
		"socket timeout":      socket,
		"custody unavailable": privateCause,
	} {
		t.Run(name, func(t *testing.T) {
			access := &ingressCauseAccess{cause: cause}
			err := validateSealedIngressCandidate(context.Background(), access, ingressCauseCandidate(t))
			if err == nil {
				t.Fatal("unavailable tenant access was accepted")
			}
			if access.calls != 1 {
				t.Fatalf("access calls = %d, want one", access.calls)
			}
			if !errors.Is(err, cause) {
				t.Fatalf("ingress discarded the failure cause: %v", err)
			}
			if got := err.Error(); got != "server: sealed event ingress candidate failed current tenant authentication" {
				t.Fatalf("public refusal exposes or changes internal details: %s", got)
			}
			if name == "socket timeout" {
				expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
				defer cancel()
				classified := requestDeadlineError(expired, "codesign", err)
				if !errors.Is(classified, context.DeadlineExceeded) || !strings.Contains(classified.Error(), "same idempotency key") {
					t.Fatalf("ended request did not retain retryable deadline identity: %v", classified)
				}
			}
		})
	}
}

func TestSealedIngressCandidateVerificationFailureNeverPasses(t *testing.T) {
	for name, tc := range map[string]struct {
		verified bool
		cause    error
		wantPass bool
	}{
		"verified":        {verified: true, wantPass: true},
		"not verified":    {},
		"verifier error":  {cause: errors.New("synthetic-verifier-failure")},
		"true with error": {verified: true, cause: context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			access := &ingressCauseAccess{cipher: ingressCauseCipher{verified: tc.verified, cause: tc.cause}}
			err := validateSealedIngressCandidate(context.Background(), access, ingressCauseCandidate(t))
			if (err == nil) != tc.wantPass {
				t.Fatalf("verification outcome accepted=%v, want %v", err == nil, tc.wantPass)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatal("verifier failure cause was discarded")
			}
			if access.calls != 1 {
				t.Fatalf("access calls = %d, want one", access.calls)
			}
			if err != nil {
				canceled, cancel := context.WithCancel(context.Background())
				cancel()
				classified := requestDeadlineError(canceled, "codesign", err)
				var timeout net.Error
				if errors.As(err, &timeout) && timeout.Timeout() {
					if !errors.Is(classified, context.Canceled) {
						t.Fatal("an actual timeout lost the ended request identity")
					}
				} else if classified != err {
					t.Fatal("an ended request replaced a non-timeout verification refusal")
				}
			}
		})
	}
}
