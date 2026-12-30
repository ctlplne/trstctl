// SPDX-License-Identifier: LicenseRef-trstctl-EE

package managedkeys

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

type proofOutboxSpy struct {
	seen  []signing.ManagedKeyCommand
	reply error
}

func (s *proofOutboxSpy) ManageKey(_ context.Context, cmd signing.ManagedKeyCommand) (signing.ManagedKeyResult, error) {
	s.seen = append(s.seen, cmd)
	return signing.ManagedKeyResult{}, s.reply
}

func TestManagedKeyOutboxDefersOnlyPreflightAndCancelsTheOriginalProof(t *testing.T) {
	for _, action := range []string{"generate", "rotate"} {
		t.Run(action, func(t *testing.T) {
			ctx := context.Background()
			command, row, msg := testDurableManagedKeyCommand()
			command.Provider = "azure-key-vault"
			command.Action = action
			if action == "generate" {
				command.KeyID = ""
			}
			row.Provider, row.Action, row.KeyID = command.Provider, command.Action, command.KeyID
			msg.EffectLane = store.ManagedKeyEffectLane(command.Provider, command.KeyID, command.OperationID)
			var err error
			msg.Payload, err = json.Marshal(command)
			if err != nil {
				t.Fatal(err)
			}
			waiting := status.Error(codes.ResourceExhausted, "managed-key proof deferred until "+time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano))
			spy := &proofOutboxSpy{reply: waiting}
			handler := &durableOutboxHandler{signer: spy, loadOperation: func(context.Context, string, string) (store.ManagedKeyOperation, error) { return row, nil }}
			handler.writable = func() bool { return false }
			if _, err := handler.DeliverLicensed(ctx, msg); !orchestrator.IsDeliveryDeferred(err) || len(spy.seen) != 0 {
				t.Fatal("license pause consumed proof attempt")
			}
			handler.writable = func() bool { return true }
			if _, err := handler.DeliverLicensed(ctx, msg); !orchestrator.IsDeliveryDeferred(err) || len(spy.seen) != 1 {
				t.Fatalf("early proof check counted as provider I/O: %v", err)
			}
			spy.reply = status.Error(codes.Aborted, status.Convert(waiting).Message())
			if _, err := handler.DeliverLicensed(ctx, msg); orchestrator.IsDeliveryDeferred(err) || orchestrator.MinimumRetryDelay(err) < time.Minute {
				t.Fatal("provider-backed attempt lost its backoff or got a refund")
			}
			for _, failure := range []error{status.Error(codes.DeadlineExceeded, "lost response"), status.Error(codes.ResourceExhausted, "unrelated quota"), status.Error(codes.Unavailable, "provider failure"), context.Canceled} {
				spy.reply = failure
				if _, err := handler.DeliverLicensed(ctx, msg); orchestrator.IsDeliveryDeferred(err) || !errors.Is(err, failure) || spy.seen[len(spy.seen)-1] != spy.seen[0] {
					t.Fatalf("different command or budget refund: %v", err)
				}
			}

			// The signer has not confirmed cleanup. Do not project a failed
			// operation and orphan an allocated provider object.
			interrupted := errors.New("signer has not confirmed rollback")
			spy.reply = interrupted
			for range 2 {
				if _, err := handler.DeliverLicensedTerminalFailure(ctx, msg, context.DeadlineExceeded); !errors.Is(err, interrupted) || spy.seen[len(spy.seen)-1] != signing.ManagedKeyProofRollback(spy.seen[0]) {
					t.Fatalf("wrong terminal rollback: %v", err)
				}
			}
			count := len(spy.seen)
			row.RequestBinding = "different"
			if _, err := handler.DeliverLicensedTerminalFailure(ctx, msg, context.Canceled); err == nil || len(spy.seen) != count {
				t.Fatal("mismatched durable command reached signer")
			}
		})
	}
}
