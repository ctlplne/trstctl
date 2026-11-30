// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenantseal"
)

type countingTenantCipherAccess struct{ calls int }

func (a *countingTenantCipherAccess) WithTenant(context.Context, string, func(tenantseal.Cipher) error) error {
	a.calls++
	return errors.New("tenant cipher access is unavailable")
}

type cancelOnCipherRelease struct {
	cipher tenantseal.Cipher
	cancel context.CancelFunc
}

type cancelingKMIPAuthenticator struct {
	cancel context.CancelFunc
	calls  int
}

func (a *cancelingKMIPAuthenticator) Authenticate([]byte) (string, bool) {
	a.calls++
	a.cancel()
	return "client", true
}

func (a cancelOnCipherRelease) WithTenant(_ context.Context, _ string, fn func(tenantseal.Cipher) error) error {
	err := fn(a.cipher)
	a.cancel()
	return err
}

func kmipBatchRequest(operations ...Operation) []byte {
	var batchCount int32
	for range operations {
		batchCount++
	}
	header := ttlvStructure(TagRequestHeader,
		ttlvStructure(TagProtocolVersion,
			ttlvInteger(TagProtocolVersionMajor, 1),
			ttlvInteger(TagProtocolVersionMinor, 4)),
		ttlvInteger(TagBatchCount, batchCount))
	parts := [][]byte{header}
	for _, operation := range operations {
		parts = append(parts, ttlvStructure(TagBatchItem,
			ttlvEnumeration(TagOperation, int32(operation))))
	}
	return ttlvStructure(TagRequestMessage, parts...)
}

func TestKMIPFrameAdmissionBoundsBatchBeforeTenantAccess(t *testing.T) {
	operations := make([]Operation, maxKMIPBatchItems)
	for i := range operations {
		operations[i] = OperationQuery
	}
	if msg, err := DecodeRequestMessage(kmipBatchRequest(operations...)); err != nil || len(msg.BatchItems) != maxKMIPBatchItems {
		t.Fatalf("maximum batch items=%d err=%v, want %d", len(msg.BatchItems), err, maxKMIPBatchItems)
	}
	frame := kmipBatchRequest(append(operations, OperationQuery)...)
	if _, err := DecodeRequestMessage(frame); err == nil {
		t.Fatal("batch above the work limit was decoded")
	}
	understated := bytes.Replace(frame, ttlvInteger(TagBatchCount, 33), ttlvInteger(TagBatchCount, 32), 1)
	if _, err := DecodeRequestMessage(understated); err == nil {
		t.Fatal("batch above the work limit was decoded with a smaller declared count")
	}
	s := New("tenant-a", certAuth{}, &auditsink.Recorder{})
	s.log = new(events.Log)
	access := &countingTenantCipherAccess{}
	s.crypto = access
	response, err := s.HandleFrame(context.Background(), []byte("good-client"), frame)
	if err != nil || access.calls != 0 {
		t.Fatalf("frame admission err=%v tenant access calls=%d, want rejection before access", err, access.calls)
	}
	root, err := ParseTTLV(response)
	if err != nil {
		t.Fatal(err)
	}
	item, ok := root.FirstChild(TagBatchItem)
	if !ok {
		t.Fatal("KMIP response has no batch item")
	}
	reason, err := enumChild(item, TagResultReason)
	if err != nil || reason != resultReasonInvalidMessage {
		t.Fatalf("response reason=%d err=%v, want Invalid Message", reason, err)
	}
}

func TestKMIPFrameAdmissionBoundsKeyPairWork(t *testing.T) {
	if _, err := DecodeRequestMessage(kmipBatchRequest(OperationCreateKeyPair)); err != nil {
		t.Fatalf("one key pair item: %v", err)
	}
	if _, err := DecodeRequestMessage(kmipBatchRequest(OperationCreateKeyPair, OperationCreateKeyPair)); err == nil {
		t.Fatal("multiple key pair items were admitted in one frame")
	}
}

func TestKMIPFrameStopsDispatchAfterContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	auth := &cancelingKMIPAuthenticator{cancel: cancel}
	s := New("tenant-a", auth, &auditsink.Recorder{})
	_, err := s.HandleFrame(ctx, []byte("client"), kmipBatchRequest(OperationQuery, OperationQuery))
	if !errors.Is(err, context.Canceled) || auth.calls != 1 {
		t.Fatalf("ended frame err=%v authentication calls=%d, want cancellation after one item", err, auth.calls)
	}
}

func TestKMIPTenantFrameCapacityKeepsNeighborAvailable(t *testing.T) {
	r := &Runtime{}
	first, ok := r.reserveTenantFrame("tenant-a")
	if !ok {
		t.Fatal("first tenant frame was refused")
	}
	second, ok := r.reserveTenantFrame("tenant-a")
	if !ok {
		t.Fatal("second tenant frame was refused")
	}
	if _, ok := r.reserveTenantFrame("tenant-a"); ok {
		t.Fatal("tenant exceeded its active frame capacity")
	}
	neighbor, ok := r.reserveTenantFrame("tenant-b")
	if !ok {
		t.Fatal("neighbor tenant was denied an independent frame slot")
	}
	neighbor()
	first()
	if retry, ok := r.reserveTenantFrame("tenant-a"); !ok {
		t.Fatal("released tenant slot was unavailable")
	} else {
		retry()
	}
	second()
}

func TestKMIPKeyStateAppendStaysInsideTenantCipherScope(t *testing.T) {
	wrapper, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x53}, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wrapper.Destroy)
	log := openKMIPValidatedFixture(t, func() seal.KeyWrapper { return wrapper })
	requestCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	service, err := NewDurable(context.Background(), "tenant-a", certAuth{}, &auditsink.Recorder{},
		log, wrapper, cancelOnCipherRelease{cipher: legacyTenantCipher{wrapper: wrapper}, cancel: cancel})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	id, err := service.Create(requestCtx, []byte("good-client"), "AES")
	if err != nil || id == "" {
		t.Fatalf("key state append within tenant cipher scope: id=%q err=%v", id, err)
	}
	var recorded bool
	if err := log.Replay(context.Background(), 0, func(event events.Event) error {
		if event.Type == kmipStateCreatedEventType && event.TenantID == "tenant-a" {
			recorded = true
		}
		return nil
	}); err != nil || !recorded {
		t.Fatalf("created state event recorded=%t err=%v", recorded, err)
	}
}
