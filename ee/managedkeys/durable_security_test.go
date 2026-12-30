// SPDX-License-Identifier: LicenseRef-trstctl-EE

package managedkeys

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/managedkeystate"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

type managedKeyCustodySpy struct {
	calls  int
	result signing.ManagedKeyResult
}

type deadlineManagedKeyCustodySpy struct {
	commands []signing.ManagedKeyCommand
}

func (s *deadlineManagedKeyCustodySpy) ManageKey(_ context.Context, command signing.ManagedKeyCommand) (signing.ManagedKeyResult, error) {
	s.commands = append(s.commands, command)
	if len(s.commands) == 1 {
		return signing.ManagedKeyResult{}, status.Error(codes.DeadlineExceeded, "first signer attempt timed out")
	}
	return signing.ManagedKeyResult{}, status.Error(codes.Unavailable, "second signer attempt unavailable")
}

func TestManagedKeyOutboxRetriesOnlyTheSameJournaledCommandAfterSignerDeadline(t *testing.T) {
	_, stored, message := testDurableManagedKeyCommand()
	spy := &deadlineManagedKeyCustodySpy{}
	handler := &durableOutboxHandler{
		signer: spy,
		loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
			return stored, nil
		},
	}
	handled, err := handler.DeliverLicensed(context.Background(), message)
	if !handled || status.Code(err) != codes.Unavailable {
		t.Fatalf("deadline retry: handled=%v err=%v, want second signer answer", handled, err)
	}
	if len(spy.commands) != 2 || spy.commands[0] != spy.commands[1] || spy.commands[0].OperationID != message.IdempotencyKey {
		t.Fatalf("signer retry changed the journaled command: %+v", spy.commands)
	}
}

func TestDurableWaitReturnsPollablePendingOnlyForItsOwnDeadline(t *testing.T) {
	const operationID = "managedkey:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	svc := &durableService{
		waitDuration: 20 * time.Millisecond,
		loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
			return store.ManagedKeyOperation{Status: "queued"}, nil
		},
	}
	_, err := svc.wait(context.Background(), "11111111-1111-1111-1111-111111111111", operationID)
	var pending *api.ManagedKeyOperationPendingError
	if !errors.As(err, &pending) || pending.OperationID != operationID {
		t.Fatalf("own wait deadline = %v; want pending receipt for %s", err, operationID)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = svc.wait(ctx, "11111111-1111-1111-1111-111111111111", operationID)
	if errors.As(err, &pending) {
		t.Fatalf("caller cancellation must not claim an accepted receipt: %v", err)
	}
}

type managedKeyApprovalSpy struct{ calls int }

func (s *managedKeyApprovalSpy) AuthorizeApproval(context.Context, api.ApprovalIntent) (api.ApprovalAuthority, bool, string) {
	s.calls++
	return api.ApprovalAuthority{}, false, "approval deliberately unavailable after original completion"
}

func (s *managedKeyCustodySpy) ManageKey(context.Context, signing.ManagedKeyCommand) (signing.ManagedKeyResult, error) {
	s.calls++
	return s.result, nil
}

func testDurableManagedKeyCommand() (projections.ManagedKeyCommand, store.ManagedKeyOperation, orchestrator.Message) {
	command := projections.ManagedKeyCommand{
		OperationID: "managedkey:operation-1", Provider: "aws-kms", Action: "revoke",
		KeyID: "kms-key-1", Algorithm: string(crypto.RSA2048),
		RequestBinding: "7de7890fd3d4a5d98398c6c3c5af8c08e07fc174e7e1f071f9f5496c097e47d0",
	}
	stored := store.ManagedKeyOperation{
		TenantID: "11111111-1111-1111-1111-111111111111", OperationID: command.OperationID,
		Provider: command.Provider, Action: command.Action, KeyID: command.KeyID,
		Algorithm: command.Algorithm, RequestBinding: command.RequestBinding, Status: "queued", OutboxID: 42,
	}
	payload, _ := json.Marshal(command)
	message := orchestrator.Message{
		ID: 42, TenantID: stored.TenantID, Destination: managedKeyCommandDestination,
		EffectLane:     store.ManagedKeyEffectLane(command.Provider, command.KeyID, command.OperationID),
		IdempotencyKey: command.OperationID, Payload: payload,
	}
	return command, stored, message
}

func TestManagedKeyOutboxRejectsEveryDurableIdentityMismatchBeforeSigner(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*projections.ManagedKeyCommand, *store.ManagedKeyOperation, *orchestrator.Message)
	}{
		{name: "operation", mutate: func(c *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, _ *orchestrator.Message) {
			c.OperationID = "managedkey:other"
		}},
		{name: "stored-operation", mutate: func(_ *projections.ManagedKeyCommand, s *store.ManagedKeyOperation, _ *orchestrator.Message) {
			s.OperationID = "managedkey:other"
		}},
		{name: "provider", mutate: func(c *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, _ *orchestrator.Message) {
			c.Provider = "gcp-kms"
		}},
		{name: "action", mutate: func(c *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, _ *orchestrator.Message) {
			c.Action = "zeroize"
		}},
		{name: "key", mutate: func(c *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, _ *orchestrator.Message) {
			c.KeyID = "kms-key-2"
		}},
		{name: "algorithm", mutate: func(c *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, _ *orchestrator.Message) {
			c.Algorithm = string(crypto.ECDSAP256)
		}},
		{name: "request-binding", mutate: func(c *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, _ *orchestrator.Message) {
			c.RequestBinding = "4f54e11d8ed110e6f4e92510a5194ce2bb03b90b94d1f81ae958de7e0b99b773"
		}},
		{name: "empty-binding", mutate: func(c *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, _ *orchestrator.Message) {
			c.RequestBinding = ""
		}},
		{name: "outbox-row", mutate: func(_ *projections.ManagedKeyCommand, s *store.ManagedKeyOperation, _ *orchestrator.Message) {
			s.OutboxID++
		}},
		{name: "effect-lane", mutate: func(_ *projections.ManagedKeyCommand, _ *store.ManagedKeyOperation, m *orchestrator.Message) {
			m.EffectLane = "managedkey.command:aws-kms:kms-key-attacker-selected"
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			command, stored, message := testDurableManagedKeyCommand()
			test.mutate(&command, &stored, &message)
			message.Payload, _ = json.Marshal(command)
			spy := &managedKeyCustodySpy{}
			handler := &durableOutboxHandler{
				signer: spy,
				loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
					return stored, nil
				},
			}
			handled, err := handler.DeliverLicensed(context.Background(), message)
			if !handled || err == nil {
				t.Fatalf("identity mismatch handled=%v err=%v, want handled failure", handled, err)
			}
			if spy.calls != 0 {
				t.Fatalf("identity mismatch reached isolated signer %d times, want zero", spy.calls)
			}
		})
	}
}

func TestManagedKeyOutboxCallsSignerOnlyForQueuedOperation(t *testing.T) {
	for _, test := range []struct {
		status  string
		wantErr bool
	}{
		{status: "completed"},
		{status: "failed", wantErr: true},
	} {
		t.Run(test.status, func(t *testing.T) {
			_, stored, message := testDurableManagedKeyCommand()
			stored.Status = test.status
			spy := &managedKeyCustodySpy{}
			handler := &durableOutboxHandler{
				signer: spy,
				loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
					return stored, nil
				},
			}
			if test.status == "completed" {
				// Completion is already projected. Even if the signer was removed
				// before an ACK-crash retry, the outbox can safely acknowledge it.
				handler.signer = nil
			}
			handled, err := handler.DeliverLicensed(context.Background(), message)
			if !handled || (err != nil) != test.wantErr {
				t.Fatalf("status=%s handled=%v err=%v wantErr=%v", test.status, handled, err, test.wantErr)
			}
			if spy.calls != 0 {
				t.Fatalf("status=%s reached signer %d times, want zero", test.status, spy.calls)
			}
		})
	}
}

func TestManagedKeyDestructiveResultCannotSubstituteAnotherKey(t *testing.T) {
	for _, action := range []string{"revoke", "zeroize"} {
		t.Run(action, func(t *testing.T) {
			command, stored, message := testDurableManagedKeyCommand()
			command.Action, stored.Action = action, action
			message.Payload, _ = json.Marshal(command)
			spy := &managedKeyCustodySpy{result: signing.ManagedKeyResult{
				Provider: command.Provider, KeyID: "kms-key-attacker-selected",
				Algorithm: crypto.Algorithm(command.Algorithm), PublicDER: []byte("public"), State: action + "d",
			}}
			handler := &durableOutboxHandler{
				signer: spy,
				loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
					return stored, nil
				},
			}
			handled, err := handler.DeliverLicensed(context.Background(), message)
			if !handled || err == nil {
				t.Fatalf("mismatched destructive result handled=%v err=%v, want failure", handled, err)
			}
			if spy.calls != 1 {
				t.Fatalf("signer calls=%d, want one call followed by result rejection", spy.calls)
			}
		})
	}
}

func TestManagedKeyTerminalFailureCarriesRequestBinding(t *testing.T) {
	command, _, _ := testDurableManagedKeyCommand()
	payload, err := managedKeyTerminalFailurePayload(command, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	var failure projections.ManagedKeyCommandFailed
	if err := json.Unmarshal(payload, &failure); err != nil {
		t.Fatal(err)
	}
	if failure.OperationID != command.OperationID || failure.RequestBinding != command.RequestBinding ||
		failure.Provider != command.Provider || failure.Action != command.Action ||
		failure.KeyID != command.KeyID || failure.Error == "" {
		t.Fatalf("terminal failure lost durable identity: %+v", failure)
	}
}

func TestManagedKeyTerminalFailureReportsPendingDeletionOnlyWhenRetained(t *testing.T) {
	command, _, _ := testDurableManagedKeyCommand()
	command.Provider = "azure-key-vault"
	command.Action = "rotate"
	for _, retained := range []bool{false, true} {
		body, err := managedKeyTerminalFailurePayload(command, retained, nil)
		if err != nil {
			t.Fatal(err)
		}
		var failure projections.ManagedKeyCommandFailed
		if err := json.Unmarshal(body, &failure); err != nil {
			t.Fatal(err)
		}
		if failure.DeletionPending != retained || failure.KeyID != command.KeyID || strings.Contains(failure.Error, "still counts") != retained {
			t.Fatalf("retained=%t, wrong terminal state: %+v", retained, failure)
		}
	}
}

func TestManagedKeyTerminalCapacityReasonDoesNotCopyProviderText(t *testing.T) {
	command, _, _ := testDurableManagedKeyCommand()
	command.Action = "rotate"
	for _, cause := range []error{
		status.Error(codes.ResourceExhausted, "provider text"),
		status.Error(codes.ResourceExhausted, "managed-key proof deferred until "+time.Now().UTC().Format(time.RFC3339Nano)),
		status.Error(codes.Unavailable, "provider text"),
	} {
		body, err := managedKeyTerminalFailurePayload(command, false, cause)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "provider text") || strings.Contains(string(body), "tenant_key_limits") {
			t.Fatal("untrusted error copied or reported as signer quota")
		}
	}
	svc := durableService{loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
		return store.ManagedKeyOperation{Status: "failed", LastError: managedkeystate.SignerCapacityFailure}, nil
	}}
	if _, err := svc.wait(context.Background(), "tenant", command.OperationID); !errors.Is(err, api.ErrManagedKeyLimitReached) {
		t.Fatalf("capacity replay lost its reason: %v", err)
	}
}

func TestManagedKeyDurableBindingSurvivesHTTPRecorderGC(t *testing.T) {
	const (
		tenantID       = "11111111-1111-1111-1111-111111111111"
		rawKey         = "raw-key-whose-http-cache-was-collected"
		keyID          = "kms-key-1"
		originalDigest = "7de7890fd3d4a5d98398c6c3c5af8c08e07fc174e7e1f071f9f5496c097e47d0"
		changedCaller  = "4f54e11d8ed110e6f4e92510a5194ce2bb03b90b94d1f81ae958de7e0b99b773"
	)
	operationID, err := durableOperationID(tenantID, rawKey)
	if err != nil {
		t.Fatal(err)
	}
	operation := store.ManagedKeyOperation{
		TenantID: tenantID, OperationID: operationID, Provider: "aws-kms", Action: "revoke",
		KeyID: keyID, Algorithm: string(crypto.RSA2048), RequestBinding: originalDigest,
		Status: "completed", ResultKeyID: keyID, ResultState: "revoked",
	}
	approval := &managedKeyApprovalSpy{}
	keyLoads := 0
	service := &durableService{
		selection: ProviderSelection{Default: "aws-kms", Enabled: []string{"aws-kms"}}, approvals: approval,
		loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
			return operation, nil
		},
		loadKey: func(_ context.Context, _, _, requestedKey string) (store.ManagedKey, error) {
			keyLoads++
			if requestedKey != keyID {
				return store.ManagedKey{}, errors.New("unexpected key lookup")
			}
			return store.ManagedKey{
				TenantID: tenantID, Provider: "aws-kms", KeyID: keyID,
				Algorithm: string(crypto.RSA2048), Version: 1, State: "revoked", PublicDER: []byte("public"),
			}, nil
		},
	}

	if _, err := service.Revoke(context.Background(), tenantID, "", keyID, "different-caller", rawKey, changedCaller); !errors.Is(err, orchestrator.ErrIdempotencyConflict) {
		t.Fatalf("new-recorder changed caller error=%v, want ErrIdempotencyConflict", err)
	}
	if approval.calls != 0 || keyLoads != 0 {
		t.Fatalf("changed caller touched approval/key state: approvals=%d key-loads=%d", approval.calls, keyLoads)
	}

	replay, err := service.Revoke(context.Background(), tenantID, "", keyID, "original-caller", rawKey, originalDigest)
	if err != nil {
		t.Fatalf("new-recorder exact replay: %v", err)
	}
	if replay.KeyID != keyID || replay.State != "revoked" || approval.calls != 0 || keyLoads != 1 {
		t.Fatalf("exact durable replay result=%+v approvals=%d key-loads=%d", replay, approval.calls, keyLoads)
	}
}

type managedKeyExactIntentSpy struct {
	intents []api.ApprovalIntent
}

type managedKeyBusyApprovalSpy struct{}

func (managedKeyBusyApprovalSpy) AuthorizeApproval(context.Context, api.ApprovalIntent) (api.ApprovalAuthority, bool, string) {
	return api.ApprovalAuthority{Failure: store.ErrDatastoreBusy}, false, "approval request unavailable"
}

func TestDurableManagedKeyApprovalStoreBusyIsRetryable(t *testing.T) {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	const keyID = "https://vault.example.test/keys/root/signing/v7"
	service := &durableService{
		selection: ProviderSelection{Default: "azure-key-vault", Enabled: []string{"azure-key-vault"}},
		approvals: managedKeyBusyApprovalSpy{},
		loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
			return store.ManagedKeyOperation{}, pgx.ErrNoRows
		},
		loadKey: func(context.Context, string, string, string) (store.ManagedKey, error) {
			return store.ManagedKey{TenantID: tenantID, Provider: "azure-key-vault", KeyID: keyID,
				Algorithm: string(crypto.ECDSAP384), Version: 9, State: "active"}, nil
		},
	}
	if _, err := service.Zeroize(context.Background(), tenantID, "", keyID, "alice", "same-idempotency-key", "sha256:http-command"); !errors.Is(err, store.ErrDatastoreBusy) {
		t.Fatalf("busy approval persistence error = %v, want retryable datastore busy", err)
	}
}

func (s *managedKeyExactIntentSpy) AuthorizeApproval(_ context.Context, intent api.ApprovalIntent) (api.ApprovalAuthority, bool, string) {
	s.intents = append(s.intents, intent)
	return api.ApprovalAuthority{
		RequestID: "bea71d61-2826-5abf-917a-2163186ca94b", IntentDigest: "sha256:exact-intent",
		Disposition: api.ApprovalDispositionPending,
	}, false, "awaiting exact approval"
}

func TestDurableManagedKeyApprovalIntentBindsCurrentTargetAndCommandEvidence(t *testing.T) {
	const (
		tenantID = "11111111-1111-1111-1111-111111111111"
		keyID    = "https://vault.example.test/keys/root/signing/v7"
	)
	spy := &managedKeyExactIntentSpy{}
	service := &durableService{
		selection: ProviderSelection{Default: "azure-key-vault", Enabled: []string{"azure-key-vault"}}, approvals: spy,
		loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
			return store.ManagedKeyOperation{}, pgx.ErrNoRows
		},
		loadKey: func(context.Context, string, string, string) (store.ManagedKey, error) {
			return store.ManagedKey{
				TenantID: tenantID, Provider: "azure-key-vault", KeyID: keyID,
				Algorithm: string(crypto.ECDSAP384), Version: 9, State: "active",
			}, nil
		},
	}

	for _, idempotencyKey := range []string{"rotate-attempt-a", "rotate-attempt-a", "rotate-attempt-b"} {
		_, err := service.Rotate(context.Background(), tenantID, "", keyID, "alice", idempotencyKey, "sha256:http-command")
		if !errors.Is(err, ErrNotApproved) {
			t.Fatalf("rotate %q error = %v, want ErrNotApproved", idempotencyKey, err)
		}
		var pending *api.ManagedKeyApprovalPendingError
		if !errors.As(err, &pending) || pending.RequestID != "bea71d61-2826-5abf-917a-2163186ca94b" || pending.IntentDigest != "sha256:exact-intent" {
			t.Fatalf("rotate %q lost exact pending request: %v", idempotencyKey, err)
		}
	}
	if len(spy.intents) != 3 {
		t.Fatalf("approval intents = %d, want three", len(spy.intents))
	}
	first := spy.intents[0]
	if first.TenantID != tenantID || first.ResourceKind != "managed_key" ||
		first.ResourceID != keyID || first.ResourceName != keyID || first.Action != ActionRotate ||
		first.Requester != "alice" || first.FromState != "active" || first.ToState != "superseded" ||
		first.TargetVersion != 9 || first.Reason != "authorize one exact managed-key rotate command" || len(first.EvidenceRefs) != 4 {
		t.Fatalf("exact managed-key approval intent = %+v", first)
	}
	if !sameStrings(first.EvidenceRefs, spy.intents[1].EvidenceRefs) {
		t.Fatalf("same Idempotency-Key changed approval evidence: %v vs %v", first.EvidenceRefs, spy.intents[1].EvidenceRefs)
	}
	if sameStrings(first.EvidenceRefs, spy.intents[2].EvidenceRefs) {
		t.Fatalf("fresh Idempotency-Key reused approval intent evidence: %v vs %v", first.EvidenceRefs, spy.intents[2].EvidenceRefs)
	}
	for _, ref := range first.EvidenceRefs {
		if strings.Contains(ref, "rotate-attempt-a") {
			t.Fatal("raw Idempotency-Key leaked into approval evidence")
		}
	}
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func TestDurableManagedKeyFactoryRequiresExactApprovalAuthority(t *testing.T) {
	_, err := NewDurableFactory(ProviderSelection{Default: "aws-kms", Enabled: []string{"aws-kms"}})(server.ManagedKeyServiceDeps{
		Store: &store.Store{}, Log: &events.Log{}, ApprovalChecker: nil,
	})
	if err == nil {
		t.Fatal("durable managed-key factory accepted no exact approval authority")
	}
}

func TestC0431ManagedKeyOutboxPausesGenerateAndRotateWhenReadOnly(t *testing.T) {
	for _, tc := range []struct {
		action    string
		reachSign bool
	}{{"generate", false}, {"rotate", false}, {"revoke", true}, {"zeroize", true}} {
		t.Run(tc.action, func(t *testing.T) {
			_, stored, message := testDurableManagedKeyCommand()
			var command projections.ManagedKeyCommand
			if err := json.Unmarshal(message.Payload, &command); err != nil {
				t.Fatal(err)
			}
			command.Action = tc.action
			message.Payload, _ = json.Marshal(command)
			stored.Action = tc.action
			spy := &deadlineManagedKeyCustodySpy{}
			handler := &durableOutboxHandler{
				signer:   spy,
				writable: func() bool { return false },
				loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) {
					return stored, nil
				},
			}
			_, err := handler.DeliverLicensed(context.Background(), message)
			if tc.reachSign != (len(spy.commands) > 0) {
				t.Fatalf("%s: signer calls = %d, reach want %v (err %v)", tc.action, len(spy.commands), tc.reachSign, err)
			}
			if !tc.reachSign && err == nil {
				t.Fatalf("%s must be refused while read-only", tc.action)
			}
		})
	}
}
