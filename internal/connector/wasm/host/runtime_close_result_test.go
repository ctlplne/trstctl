// SPDX-License-Identifier: BUSL-1.1

package host

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
)

type runtimeCloseResultBackend struct {
	wazero.Runtime
	calls   atomic.Int32
	result  error
	entered chan struct{}
	release <-chan struct{}
}

func (b *runtimeCloseResultBackend) Close(context.Context) error {
	b.calls.Add(1)
	if b.entered != nil {
		select {
		case b.entered <- struct{}{}:
		default:
		}
	}
	if b.release != nil {
		<-b.release
	}
	return b.result
}

func TestRuntimeCloseRetainsResult(t *testing.T) {
	for _, fails := range []bool{false, true} {
		name := "success"
		var want error
		if fails {
			name = "failure"
			want = errors.New("public runtime close fixture failure")
		}
		t.Run(name, func(t *testing.T) {
			backend := &runtimeCloseResultBackend{result: want}
			runtime := &Runtime{rt: backend}
			for range 3 {
				if got := runtime.Close(context.Background()); got != want {
					t.Error("Close did not retain its first backend result")
				}
			}
			if backend.calls.Load() != 1 {
				t.Fatal("Close repeated the backend cleanup attempt")
			}
		})
	}
}

func TestRuntimeCloseConcurrentRetainsResult(t *testing.T) {
	for _, fails := range []bool{false, true} {
		name := "success"
		var want error
		if fails {
			name = "failure"
			want = errors.New("public concurrent close fixture failure")
		}
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			var releaseOnce sync.Once
			finishBackend := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(finishBackend)
			backend := &runtimeCloseResultBackend{
				result: want, entered: make(chan struct{}, 1), release: release,
			}
			runtime := &Runtime{rt: backend}
			const callers = 16
			start := make(chan struct{})
			results := make(chan error, callers)
			for range callers {
				go func() {
					<-start
					results <- runtime.Close(context.Background())
				}()
			}
			close(start)
			select {
			case <-backend.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("backend Close did not start")
			}
			finishBackend()
			for range callers {
				select {
				case got := <-results:
					if got != want {
						t.Error("concurrent Close lost the backend result")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("concurrent Close did not finish")
				}
			}
			if backend.calls.Load() != 1 {
				t.Fatal("concurrent Close repeated backend cleanup")
			}
		})
	}
}
