// SPDX-License-Identifier: LicenseRef-trstctl-EE

package managedkeys

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/ee/kms/awskms"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/managedkeystate"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// The AWS SDK and adapter issue their normal requests. This in-memory transport
// refuses the first signing challenge and models a seven-day deletion window.
type proofKMS struct {
	sync.Mutex
	loseDelete                 bool
	scenario                   string
	signer                     *crypto.LockedSigner
	visible                    bool
	misses                     int
	dateFailures               int
	alias                      string
	tags                       []struct{ TagKey, TagValue string }
	public                     []byte
	created, signed, scheduled int
	deletion                   time.Time
}

const failedProofKey = "unexposed-kms-key"
const proofLeak = "provider-text-must-never-escape"

func (p *proofKMS) Do(r *http.Request) (*http.Response, error) {
	defer func() { _ = r.Body.Close() }()
	p.Lock()
	defer p.Unlock()
	var in struct {
		KeyID                  string `json:"KeyId"`
		AliasName, TargetKeyID string
		Message                []byte
		Marker                 string
		PendingWindowInDays    int
		KeySpec, KeyUsage      string
		Tags                   []struct{ TagKey, TagValue string }
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return nil, err
	}
	reply := func(code int, body any) (*http.Response, error) {
		data, err := json.Marshal(body)
		return &http.Response{StatusCode: code, Status: fmt.Sprintf("%d %s", code, http.StatusText(code)), Header: http.Header{"Content-Type": {"application/x-amz-json-1.1"}}, Body: io.NopCloser(bytes.NewReader(data)), Request: r}, err
	}
	meta := map[string]any{"KeyId": failedProofKey, "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY", "KeyState": "Enabled", "Enabled": true}
	if !p.deletion.IsZero() {
		meta["KeyState"] = "PendingDeletion"
		meta["Enabled"] = false
		meta["DeletionDate"] = p.deletion.Unix()
	}
	switch r.Header.Get("X-Amz-Target") {
	case "TrentService.DescribeKey":
		if p.alias != "" && in.KeyID == p.alias {
			return reply(200, map[string]any{"KeyMetadata": meta})
		}
		if strings.HasPrefix(in.KeyID, "alias/") {
			return reply(400, map[string]string{"__type": "NotFoundException"})
		}
	case "TrentService.ListKeys":
		keys := []map[string]string{}
		if p.scenario == "lost-create" && !p.visible && p.created > 0 {
			if in.Marker != "" {
				return nil, errors.New("lookup exceeded its page budget")
			}
			p.misses++
			return reply(200, map[string]any{"Keys": keys, "Truncated": true, "NextMarker": "next-page"})
		}
		if p.created != 0 {
			keys = append(keys, map[string]string{"KeyId": failedProofKey})
		}
		return reply(200, map[string]any{"Keys": keys, "Truncated": false})
	case "TrentService.CreateKey":
		if in.KeySpec != "ECC_NIST_P256" || in.KeyUsage != "SIGN_VERIFY" || len(in.Tags) != 2 {
			return nil, errors.New("unexpected AWS create request")
		}
		p.created++
		if p.created > 1 {
			return reply(400, map[string]string{"__type": "LimitExceededException"})
		}
		p.tags = in.Tags
		if p.scenario == "lost-create" {
			return nil, errors.New(proofLeak)
		}
		return reply(200, map[string]any{"KeyMetadata": meta})
	case "TrentService.CreateAlias":
		if in.TargetKeyID != failedProofKey || !strings.HasPrefix(in.AliasName, "alias/") {
			return nil, errors.New("unexpected alias")
		}
		p.alias = in.AliasName
		return reply(200, struct{}{})
	}
	if in.KeyID != failedProofKey {
		return nil, errors.New("unexpected provider key")
	}
	switch r.Header.Get("X-Amz-Target") {
	case "TrentService.DescribeKey":
		if p.scenario == "lost-date" && p.signed > 0 && !p.visible {
			p.dateFailures++
			return reply(400, map[string]string{"__type": "AccessDeniedException", "message": proofLeak})
		}
		meta["CreationDate"] = int64(1730000000)
		return reply(200, map[string]any{"KeyMetadata": meta})
	case "TrentService.ListResourceTags":
		return reply(200, map[string]any{"Tags": p.tags, "Truncated": false})
	case "TrentService.GetPublicKey":
		if !p.deletion.IsZero() {
			return reply(400, map[string]string{"__type": "KMSInvalidStateException"})
		}
		return reply(200, map[string]any{"PublicKey": p.public})
	case "TrentService.Sign":
		p.signed++
		if p.scenario != "" {
			sig, err := p.signer.SignDigest(in.Message, crypto.SignOptions{Hash: crypto.SHA256})
			if err != nil {
				return nil, err
			}
			return reply(200, map[string]any{"Signature": sig})
		}
		return reply(400, map[string]string{"__type": "AccessDeniedException", "message": proofLeak})
	case "TrentService.ScheduleKeyDeletion":
		if in.PendingWindowInDays != 7 {
			return nil, errors.New("unexpected waiting period")
		}
		p.scheduled++
		p.deletion = time.Now().Add(7 * 24 * time.Hour)
		if p.loseDelete {
			return nil, errors.New(proofLeak)
		}
		return reply(200, map[string]any{"KeyId": failedProofKey, "KeyState": "PendingDeletion", "DeletionDate": p.deletion.Unix()})
	}
	return nil, errors.New("unexpected AWS operation")
}

func TestAWSFailedProofRetainsCapacity(t *testing.T) {
	t.Run("scheduled", func(t *testing.T) { checkAWSFailedProof(t, false, "") })
	t.Run("lost-acknowledgement", func(t *testing.T) { checkAWSFailedProof(t, true, "") })
}

func TestAWSAmbiguousAllocation(t *testing.T) {
	for _, scenario := range []string{"lost-create", "lost-date"} {
		t.Run(scenario, func(t *testing.T) { checkAWSFailedProof(t, false, scenario) })
	}
}
func checkAWSFailedProof(t *testing.T, loseDelete bool, scenario string) {
	ctx := t.Context()
	st := openDatesStore(t)
	const tenant = "11111111-2222-4333-8444-111122223333"
	const other = "11111111-2222-4333-8444-111122224444"
	log := managedKeyTestSource(t, st, tenant, other)
	public, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer public.Destroy()
	p := &proofKMS{public: public.Public().DER, loseDelete: loseDelete, scenario: scenario, signer: public}
	dir, err := os.MkdirTemp("", "proof")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Errorf("remove managed-key test directory: %v", err)
		}
	})
	auth, err := crypto.NewSignAuthorizer(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer auth.Destroy()
	var client *signing.Client
	var stop func()
	start := func() *durableOutboxHandler {
		backend, err := awskms.NewSecure("us-east-1", awskms.Credentials{AccessKeyID: "fixture", SecretAccessKey: []byte("test-only")}, awskms.WithHTTPClient(p))
		if err != nil {
			t.Fatal(err)
		}
		sock := filepath.Join(dir, "s")
		serve, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		srv := signing.NewServer(signing.WithAuthorizer(auth), signing.WithManagedKeyProviders(filepath.Join(dir, "journal"), map[string]crypto.RemoteKeyLifecycle{"aws-kms": backend}), signing.WithManagedKeyTenantLimits(map[string]int{"aws-kms": 1}))
		go func() {
			done <- signing.ServeServerWithOptions(serve, sock, srv, signing.ServeOptions{AllowInsecureDevNonLinux: runtime.GOOS != "linux"})
		}()
		stop = func() {
			if client != nil {
				_ = client.Close()
			}
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("signer did not stop")
			}
			srv.Shutdown()
		}
		client, err = signing.DialReady(serve, sock, 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		client.SetLifecycleTokenProvider(auth)
		handler, err := NewDurableOutboxFactory()(editionseam.LicensedOutboxDeps{Store: st, Log: log, ManagedKeyCustody: client})
		if err != nil {
			t.Fatal(err)
		}
		return handler.(*durableOutboxHandler)
	}
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	built, err := NewDurableFactory(ProviderSelection{Default: "aws-kms", Enabled: []string{"aws-kms"}, KeyLimits: map[string]int{"aws-kms": 1}})(server.ManagedKeyServiceDeps{Store: st, Log: log, Idempotency: orchestrator.NewIdempotency(st), ApprovalChecker: refuseDestructive{}})
	if err != nil {
		t.Fatal(err)
	}
	svc := built.(*durableService)
	svc.waitDuration = time.Millisecond
	const binding = "7de7890fd3d4a5d98398c6c3c5af8c08e07fc174e7e1f071f9f5496c097e47d0"
	_, err = svc.Generate(ctx, tenant, "aws-kms", crypto.ECDSAP256, "failed-proof", binding)
	var pending *api.ManagedKeyOperationPendingError
	if !errors.As(err, &pending) {
		t.Fatalf("want pending command: %v", err)
	}
	message := orchestrator.Message{TenantID: tenant}
	if err := st.SystemPool().QueryRow(ctx, `SELECT id,destination,effect_lane,payload,idempotency_key FROM outbox WHERE tenant_id=$1 AND idempotency_key=$2`, tenant, pending.OperationID).Scan(&message.ID, &message.Destination, &message.EffectLane, &message.Payload, &message.IdempotencyKey); err != nil {
		t.Fatal(err)
	}
	if scenario != "" {
		h := start()
		_, first := h.DeliverLicensed(ctx, message)
		if status.Code(first) != codes.Aborted || strings.Contains(first.Error(), proofLeak) {
			t.Errorf("first refusal %v", status.Code(first))
		}
		stop()
		stop = nil
		h = start()
		if _, err := client.ManageKey(ctx, signing.ManagedKeyCommand{TenantID: tenant, Provider: "aws-kms", OperationID: "competitor", Action: signing.ManagedKeyGenerate, Algorithm: crypto.ECDSAP256}); status.Code(err) != codes.ResourceExhausted {
			t.Errorf("contender reached provider, status=%v", status.Code(err))
		}
		_, again := h.DeliverLicensed(ctx, message)
		if status.Code(again) != codes.Aborted {
			t.Errorf("replay gave %v", status.Code(again))
		}
		var deferred error
		for range 2 {
			ok, err := h.DeliverLicensedTerminalFailure(ctx, message, again)
			deferred = err
			if !ok || !orchestrator.IsDeliveryDeferred(err) {
				t.Errorf("ambiguous allocation was not deferred: %v", err)
			}
		}
		// A new lease and an unrelated wait must not erase evidence
		// of a cloud key the signer still cannot account for.
		checkAllocation := func(ctx context.Context, want bool) {
			t.Helper()
			op, err := st.GetManagedKeyOperation(ctx, tenant, pending.OperationID)
			if err != nil || op.AllocationUnconfirmed != want {
				t.Errorf("key operation unconfirmed = %t, want %t: %v", op.AllocationUnconfirmed, want, err)
			}
			row, err := st.GetOperationLedgerRow(ctx, tenant, "managed_key_operation", pending.OperationID)
			if err != nil || (row.Detail == managedkeystate.AllocationUnconfirmed) != want {
				t.Errorf("ledger disagrees with signer evidence, want unconfirmed=%t: %v", want, err)
			}
		}
		checkAllocation(ctx, false) // No dispatcher has recorded the answer yet.
		for i := range 2 {
			now := time.Now().Add(time.Duration(i) * time.Hour)
			outbox := orchestrator.NewOutbox(st, orchestrator.WithNow(func() time.Time { return now }))
			handler := orchestrator.HandlerFunc(func(ctx context.Context, m orchestrator.Message) error {
				if m.ID != message.ID || m.TenantID != tenant || m.IdempotencyKey != pending.OperationID {
					return errors.New("unexpected managed key command")
				}
				if i == 0 {
					return deferred
				}
				checkAllocation(ctx, true)
				return orchestrator.DeferDelivery(errors.New("unrelated pause"))
			})
			sent, err := outbox.DispatchOneScoped(ctx, handler, orchestrator.DestinationScope{IncludeDestinations: []string{message.Destination}})
			if err != nil || !sent {
				t.Fatalf("dispatch %d claimed=%t: %v", i, sent, err)
			}
			checkAllocation(ctx, true)
		}
		op, err := st.GetManagedKeyOperation(ctx, tenant, pending.OperationID)
		if err != nil || op.Status != "queued" || op.ResultState != "" || op.ResultKeyID != "" || len(op.PublicDER) != 0 {
			t.Errorf("expected original queued intent, status=%s state=%s", op.Status, op.ResultState)
		}
		err = st.WithTenantEvent(ctx, tenant, func(ctx context.Context, tx pgx.Tx) error {
			return st.ReserveManagedKeySlotTx(ctx, tx, tenant, "aws-kms", 1, time.Now().Add(48*time.Hour))
		})
		if !errors.Is(err, store.ErrManagedKeyLimitReached) {
			t.Errorf("capacity returned after 48 hours: %v", err)
		}
		p.Lock()
		if p.created != 1 || p.scheduled != 0 || scenario == "lost-create" && p.misses == 0 || scenario == "lost-date" && p.dateFailures == 0 {
			t.Errorf("creates=%d deletes=%d truncated=%d date failures=%d", p.created, p.scheduled, p.misses, p.dateFailures)
		}
		p.visible = true
		p.Unlock()
		stop()
		stop = nil
		h = start()
		for range 2 {
			if _, err := h.DeliverLicensed(ctx, message); err != nil {
				t.Errorf("cannot reconcile: %v", err)
			}
		}
		checkAllocation(ctx, false)
		op, err = st.GetManagedKeyOperation(ctx, tenant, pending.OperationID)
		if err != nil || op.Status != "completed" || op.ResultKeyID != failedProofKey || !bytes.Equal(op.PublicDER, p.public) {
			t.Errorf("exact first key not recovered, status=%s", op.Status)
		}
		p.Lock()
		defer p.Unlock()
		if p.created != 1 || p.scheduled != 0 || p.signed == 0 {
			t.Errorf("creates=%d proofs=%d deletes=%d", p.created, p.signed, p.scheduled)
		}
		return
	}
	var h *durableOutboxHandler
	var cause error
	for i := 0; i < 2; i++ {
		h = start()
		handled, delivered := h.DeliverLicensed(ctx, message)
		cause = delivered
		if !handled || status.Code(cause) != codes.FailedPrecondition || strings.Contains(cause.Error(), proofLeak) {
			t.Errorf("delivery %d returned %v, want a closed proof refusal", i, status.Code(cause))
		}
		if i == 0 {
			stop()
			stop = nil
		}
	}
	reason := "deletion is pending"
	if loseDelete {
		reason = "cleanup is unconfirmed"
		// The worker must consult its signer receipt even if the final RPC
		// acknowledgement also never arrived. Do not trust the raw error.
		cause = status.Error(codes.DeadlineExceeded, proofLeak)
	}
	for i := 0; i < 2; i++ {
		if ok, err := h.DeliverLicensedTerminalFailure(ctx, message, cause); !ok || err != nil {
			t.Fatalf("failure projection: %v", err)
		}
	}
	op, err := st.GetManagedKeyOperation(ctx, tenant, pending.OperationID)
	if err != nil || op.Status != "failed" || op.ResultState != "deletion_pending" || op.ResultKeyID != "" || len(op.PublicDER) != 0 || !strings.Contains(op.LastError, reason) || strings.Contains(op.LastError, proofLeak) {
		t.Errorf("terminal failure lacks a safe pending-deletion result: status=%s state=%s err=%v", op.Status, op.ResultState, err)
	}
	if listed, err := st.ListManagedKeysPage(ctx, tenant, "", "", 10); err != nil || len(listed) != 0 {
		t.Fatal("unconfirmed key visible")
	}
	if _, err = svc.Generate(ctx, tenant, "aws-kms", crypto.ECDSAP256, "over-limit", binding); !errors.Is(err, api.ErrManagedKeyLimitReached) {
		t.Errorf("expected admission refusal, got %v", err)
	}
	for _, tc := range []struct {
		tenant, provider string
		full             bool
	}{{tenant, "aws-kms", true}, {other, "aws-kms", false}, {tenant, "gcp-kms", false}} {
		err := st.WithTenantEvent(ctx, tc.tenant, func(ctx context.Context, tx pgx.Tx) error {
			return st.ReserveManagedKeySlotTx(ctx, tx, tc.tenant, tc.provider, 1, time.Now().Add(48*time.Hour))
		})
		if errors.Is(err, store.ErrManagedKeyLimitReached) != tc.full || (!tc.full && err != nil) {
			t.Errorf("48-hour capacity for %s/%s = %v, full=%v", tc.tenant, tc.provider, err, tc.full)
		}
	}
	var failures int
	if err := log.Replay(ctx, 1, func(e events.Event) error {
		if e.Type == projections.EventManagedKeyCommandFailed && e.TenantID == tenant {
			failures++
			var m projections.ManagedKeyCommandFailed
			if err := json.Unmarshal(e.Data, &m); err != nil {
				return err
			}
			if !m.DeletionPending || m.OperationID != pending.OperationID || m.Error != op.LastError || bytes.Contains(e.Data, []byte(proofLeak)) || bytes.Contains(e.Data, []byte(failedProofKey)) {
				t.Error("failure audit missing a safe, exact deletion marker")
			}
		}
		return nil
	}); err != nil || failures != 1 {
		t.Errorf("failure audit count=%d err=%v", failures, err)
	}
	unknown, err := client.SignerForManagedKey(tenant, "aws-kms", failedProofKey, crypto.ECDSAP256, p.public, signing.PurposeCASign, auth)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unknown.SignDigest(make([]byte, 32), crypto.SignOptions{Hash: crypto.SHA256}); status.Code(err) != codes.FailedPrecondition {
		t.Fatal("unconfirmed key could sign")
	}
	if _, err := client.ManageKey(ctx, signing.ManagedKeyCommand{TenantID: tenant, Provider: "aws-kms", OperationID: "fresh", Action: signing.ManagedKeyGenerate, Algorithm: crypto.ECDSAP256}); status.Code(err) != codes.ResourceExhausted {
		t.Errorf("signer allowed another allocation: %v", status.Code(err))
	}
	p.Lock()
	defer p.Unlock()
	if p.created != 1 || p.scheduled != 1 || p.signed != 1 || !p.deletion.After(time.Now().Add(48*time.Hour)) {
		t.Errorf("provider requests = %d creates, %d proofs, %d scheduled deletions", p.created, p.signed, p.scheduled)
	}
}
