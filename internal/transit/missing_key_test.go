// SPDX-License-Identifier: BUSL-1.1

package transit

import (
	"context"
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
)

func TestKeyOperationsSayAnUnknownOrDeletedKeyIsMissing(t *testing.T) {
	ctx := context.Background()
	svc := NewService(auditsink.Nop{})
	t.Cleanup(svc.Destroy)
	const tenant = "11111111-1111-4111-8111-111111111111"
	if _, err := svc.CreateKey(ctx, tenant, "gone", KindAEAD); err != nil {
		t.Fatal(err)
	}
	ct, err := svc.Encrypt(ctx, tenant, "gone", []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteKey(ctx, tenant, "gone"); err != nil {
		t.Fatal(err)
	}
	ops := map[string]func(name string) error{
		"encrypt": func(n string) error { _, err := svc.Encrypt(ctx, tenant, n, []byte("x"), nil); return err },
		"decrypt": func(n string) error { _, err := svc.Decrypt(ctx, tenant, n, ct, nil); return err },
		"rewrap":  func(n string) error { _, err := svc.Rewrap(ctx, tenant, n, ct, nil); return err },
		"hmac":    func(n string) error { _, err := svc.HMAC(ctx, tenant, n, []byte("x")); return err },
		"sign":    func(n string) error { _, _, err := svc.Sign(ctx, tenant, n, []byte("x")); return err },
		"verify":  func(n string) error { return svc.VerifyNamed(ctx, tenant, n, []byte("x"), []byte("s"), []byte("p")) },
		"rotate":  func(n string) error { _, err := svc.Rotate(ctx, tenant, n); return err },
	}
	for name, op := range ops {
		err := op("payments")
		if !errors.Is(err, ErrKeyNotFound) || !strings.Contains(err.Error(), `"payments" does not exist`) || strings.Contains(err.Error(), "AEAD") {
			t.Errorf("%s with an unknown key: %v", name, err)
		}
		err = op("gone")
		if !errors.Is(err, ErrKeyNotFound) || !strings.Contains(err.Error(), `"gone" was deleted`) {
			t.Errorf("%s with a deleted key: %v", name, err)
		}
	}
	if _, err := svc.CreateKey(ctx, tenant, "hm", KindHMAC); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Encrypt(ctx, tenant, "hm", []byte("x"), nil); err == nil || errors.Is(err, ErrKeyNotFound) || !strings.Contains(err.Error(), "is not an AEAD key") {
		t.Errorf("encrypt with an HMAC key: %v", err)
	}
}
