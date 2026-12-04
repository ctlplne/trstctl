// SPDX-License-Identifier: BUSL-1.1

//go:build linux || darwin

package workloadapi_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/agent/workloadapi"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
)

// blockingUpstream holds every call until released.
type blockingUpstream struct {
	release chan struct{}
}

func (b *blockingUpstream) FetchWorkloadSVID(ctx context.Context, _ []byte, _, _ []string) (*workloadapi.SVIDSet, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return nil, status.Error(codes.PermissionDenied, "held")
}

// C0276: calls past the in-flight bound are refused at once instead of queuing
// on the agent's shared control-plane channel; a request with too many or too
// long audiences is refused before any upstream call.
func TestC0276WorkloadAPIBoundsCallsAndAudiences(t *testing.T) {
	up := &blockingUpstream{release: make(chan struct{})}
	client := dialWorkloadAPI(t, up)

	var wg sync.WaitGroup
	var mu sync.Mutex
	refused := 0
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(workloadCtx(t), 3*time.Second)
			defer cancel()
			_, err := client.FetchJWTSVID(ctx, &workloadpb.JWTSVIDRequest{Audience: []string{"a"}})
			if status.Code(err) == codes.ResourceExhausted {
				mu.Lock()
				refused++
				mu.Unlock()
			}
		}()
	}
	time.Sleep(time.Second)
	close(up.release)
	wg.Wait()
	if refused == 0 {
		t.Error("40 simultaneous calls were all admitted; none refused at capacity")
	}

	many := make([]string, 17)
	for i := range many {
		many[i] = "a"
	}
	for name, aud := range map[string][]string{"count": many, "length": {strings.Repeat("x", 300)}} {
		_, err := client.FetchJWTSVID(workloadCtx(t), &workloadpb.JWTSVIDRequest{Audience: aud})
		if status.Code(err) != codes.InvalidArgument {
			t.Errorf("audiences too large by %s: %v", name, err)
		}
	}
}

// C0276: one workload cannot mint SVIDs without bound; past the burst its
// requests are refused before any key is generated or upstream call is made.
func TestC0276WorkloadAPIRateLimitsIssuancePerPeer(t *testing.T) {
	up := &blockingUpstream{release: make(chan struct{})}
	close(up.release)
	client := dialWorkloadAPI(t, up)
	refused := 0
	for i := 0; i < 60; i++ {
		_, err := client.FetchJWTSVID(workloadCtx(t), &workloadpb.JWTSVIDRequest{Audience: []string{"a"}})
		if status.Code(err) == codes.ResourceExhausted {
			refused++
		}
	}
	if refused < 20 {
		t.Fatalf("only %d of 60 rapid requests were refused", refused)
	}
}
