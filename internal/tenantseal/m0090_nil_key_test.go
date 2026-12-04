// SPDX-License-Identifier: BUSL-1.1
package tenantseal

import (
	"context"
	"testing"
)

type m0090EmptyManager struct{}

func (m0090EmptyManager) OpenDomainKEK(context.Context, WrapperRef, []byte, []byte) (TransientDomainKEK, error) {
	return nil, nil
}

func (m0090EmptyManager) CreateDomainKEK(context.Context, WrapperRef, []byte) (TransientDomainKEK, []byte, error) {
	return nil, []byte("wrapped"), nil
}

func (m0090EmptyManager) ConfiguredWrapper(WrapperRef) bool { return true }

// M0090: a registry that answers with neither a key nor an error is a custody
// failure, never a nil key handed to the lifecycle.
func TestM0090RegistryWithoutAKeyIsACustodyFailure(t *testing.T) {
	m := keyRequiringManager{m0090EmptyManager{}}
	if key, err := m.OpenDomainKEK(context.Background(), WrapperRef{}, nil, nil); err == nil || key != nil {
		t.Fatalf("open returned key=%v err=%v, want an error and no key", key, err)
	}
	if key, wrapped, err := m.CreateDomainKEK(context.Background(), WrapperRef{}, nil); err == nil || key != nil || wrapped != nil {
		t.Fatalf("create returned key=%v wrapped=%q err=%v, want an error and nothing else", key, wrapped, err)
	}
}
