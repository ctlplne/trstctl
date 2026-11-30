// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
)

func TestKMIPManagedObjectCapacityBoundsNewKeys(t *testing.T) {
	s := New("tenant-a", certAuth{}, &auditsink.Recorder{})
	defer s.Close()
	for i := 0; i < maxKMIPManagedObjectsPerTenant-2; i++ {
		s.objects[fmt.Sprintf("fixture-%d", i)] = &ManagedObject{}
	}
	client := []byte("good-client")
	if _, _, err := s.CreateKeyPair(context.Background(), client, KeyPairSpec{Algorithm: "ECDSA", Length: 256}); err != nil {
		t.Fatalf("key pair at remaining capacity: %v", err)
	}
	if got := len(s.objects); got != maxKMIPManagedObjectsPerTenant {
		t.Fatalf("managed objects=%d, want %d", got, maxKMIPManagedObjectsPerTenant)
	}
	if _, err := s.Create(context.Background(), client, "AES"); err == nil || !strings.Contains(err.Error(), "capacity reached") {
		t.Fatalf("symmetric creation at capacity: %v", err)
	}
	if _, err := s.Register(context.Background(), client, "AES", make([]byte, 32)); err == nil || !strings.Contains(err.Error(), "capacity reached") {
		t.Fatalf("registration at capacity: %v", err)
	}
	if _, _, err := s.CreateKeyPair(context.Background(), client, KeyPairSpec{Algorithm: "RSA", Length: 4096}); err == nil || !strings.Contains(err.Error(), "capacity reached") {
		t.Fatalf("key pair creation at capacity: %v", err)
	}
	if got := len(s.objects); got != maxKMIPManagedObjectsPerTenant {
		t.Fatalf("managed objects after refused creation=%d, want %d", got, maxKMIPManagedObjectsPerTenant)
	}
}
