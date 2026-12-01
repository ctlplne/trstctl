// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	policyDecisionTimeout = 750 * time.Millisecond
	policyDryRunTimeout   = 2 * time.Second
	policyModuleMaxBytes  = 64 << 10
	policyInputMaxBytes   = 64 << 10
)

var ErrPolicyEvaluationBusy = errors.New("policy: evaluation capacity is busy")

type evaluationBudget struct {
	mu             sync.Mutex
	global         int
	perTenant      map[string]int
	wake           chan struct{}
	globalLimit    int
	perTenantLimit int
}

var (
	decisionBudget = &evaluationBudget{globalLimit: 4, perTenantLimit: 2}
	dryRunBudget   = &evaluationBudget{globalLimit: 2, perTenantLimit: 1}
)

func (b *evaluationBudget) acquire(tenantID string) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reserveLocked(tenantID)
}

func (b *evaluationBudget) acquireContext(ctx context.Context, tenantID string) (func(), error) {
	for {
		b.mu.Lock()
		release, err := b.reserveLocked(tenantID)
		if err == nil {
			b.mu.Unlock()
			return release, nil
		}
		if b.wake == nil {
			b.wake = make(chan struct{})
		}
		wake := b.wake
		b.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", ErrPolicyEvaluationBusy, ctx.Err())
		}
	}
}

func (b *evaluationBudget) reserveLocked(tenantID string) (func(), error) {
	if b.global >= b.globalLimit || b.perTenant[tenantID] >= b.perTenantLimit {
		return nil, ErrPolicyEvaluationBusy
	}
	if b.perTenant == nil {
		b.perTenant = make(map[string]int)
	}
	b.global++
	b.perTenant[tenantID]++
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.global--
		b.perTenant[tenantID]--
		if b.perTenant[tenantID] == 0 {
			delete(b.perTenant, tenantID)
		}
		if b.wake != nil {
			close(b.wake)
			b.wake = make(chan struct{})
		}
	}, nil
}
