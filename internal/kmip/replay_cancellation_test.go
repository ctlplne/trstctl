// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/store"
)

// A request can expire while a history cutover holds the read fence. Once
// that fence opens, the next request must observe both the surviving key and
// the other replica's revocation before it can release any key bytes.
func TestKMIPReadAfterInterruptedHistoryReplay(t *testing.T) {
	ctx := t.Context()
	source, _ := openPyKMIPSource(t, pyKMIPTenant)
	open := func() *Server {
		s, err := NewDurable(ctx, pyKMIPTenant, certAuth{}, audit.NewAuditor(source.Log),
			source.Log, source.KEK, source.TenantCrypto)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	writer := open()
	client := []byte("good-client")
	want := bytes.Repeat([]byte{0x63}, 32)
	defer secret.Wipe(want)
	live, err := writer.Register(ctx, client, "AES", want)
	if err != nil {
		t.Fatal(err)
	}
	retired, err := writer.Create(ctx, client, "AES")
	if err != nil {
		t.Fatal(err)
	}
	reader := open()
	if err := writer.Revoke(ctx, client, retired); err != nil {
		t.Fatal(err)
	}
	if err := store.NewHistoryRewriteCoordinator(source.Store).WithCutover(ctx, func(context.Context) error {
		request, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
		key, err := reader.Get(request, client, live)
		defer secret.Wipe(key)
		if len(key) != 0 || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("read during cutover returned %d bytes and error %v", len(key), err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	key, err := reader.Get(ctx, client, live)
	defer secret.Wipe(key)
	if err != nil || !bytes.Equal(key, want) {
		t.Fatalf("read of active key after cutover: %v", err)
	}
	key, err = reader.Get(ctx, client, retired)
	defer secret.Wipe(key)
	if len(key) != 0 || err == nil {
		t.Fatalf("read of revoked key after cutover returned %d bytes and error %v", len(key), err)
	}
}
