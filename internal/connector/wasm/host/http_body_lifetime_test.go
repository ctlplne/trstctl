// SPDX-License-Identifier: BUSL-1.1

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/wasm/abi"
	"trstctl.com/trstctl/internal/pluginhost"
)

type bodyLifecycleTransport func(*http.Request) (*http.Response, error)

func (f bodyLifecycleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type bodyLifecycleConnector struct {
	connector.Connector
	grant pluginhost.Grant
}

func (c bodyLifecycleConnector) Capabilities() pluginhost.Grant { return c.grant }

func bodyLifecycleClient(roundTrip func(*http.Request) (*http.Response, error)) connector.Sandbox {
	grant := pluginhost.NewGrant(pluginhost.CapNetDial).WithPathPrefix(pluginhost.CapNetDial, "fixture.invalid")
	ops := connector.NewHTTPOps(&http.Client{Transport: bodyLifecycleTransport(roundTrip)})
	return connector.NewSandbox(context.Background(), bodyLifecycleConnector{grant: grant}, ops)
}

func TestPerformHTTPBodyWaitsForTransportClose(t *testing.T) {
	for _, outcome := range []string{"success", "error", "panic"} {
		for _, delayed := range []bool{false, true} {
			name := outcome + "/close-before-return"
			if delayed {
				name = outcome + "/close-after-return"
			}
			t.Run(name, func(t *testing.T) {
				// Public synthetic bytes only; retain this exact owned slice to check erasure.
				body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
				want := bytes.Clone(body)
				defer wipe(body)
				defer wipe(want)
				var sent *http.Request
				sb := bodyLifecycleClient(func(req *http.Request) (*http.Response, error) {
					sent = req
					if req.ContentLength != int64(len(want)) || req.GetBody == nil {
						t.Fatal("request body length or replay support changed")
					}
					if !delayed {
						got, err := io.ReadAll(req.Body)
						if err != nil || !bytes.Equal(got, want) {
							t.Fatal("request body changed before transport consumed it")
						}
						wipe(got)
						if err := req.Body.Close(); err != nil {
							t.Fatal("close original body")
						}
					}
					// A redirect/retry can reopen the body after the first reader closes.
					replay, err := req.GetBody()
					if err != nil {
						t.Fatal("replay refused during the request")
					}
					got, readErr := io.ReadAll(replay)
					closeErr := replay.Close()
					if readErr != nil || closeErr != nil || !bytes.Equal(got, want) {
						t.Fatal("replayed body changed during the request")
					}
					wipe(got)
					switch outcome {
					case "error":
						return nil, errors.New("public transport fixture failure")
					case "panic":
						panic("public transport fixture panic")
					default:
						return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
					}
				})
				op := abi.SandboxOp{Op: abi.SandboxHTTP, Request: &abi.HTTPRequest{
					Method: http.MethodPost, URL: "https://fixture.invalid/", HasBody: true, Body: body,
				}}
				var result abi.SandboxResult
				var panicked bool
				func() {
					defer func() { panicked = recover() != nil }()
					result = perform(context.Background(), sb, op)
				}()
				if sent == nil || panicked != (outcome == "panic") {
					t.Fatal("request outcome changed")
				}
				if outcome != "panic" && (result.Error != nil) != (outcome == "error") {
					t.Fatal("transport error classification changed")
				}
				if delayed {
					if !bytes.Equal(body, want) {
						t.Fatal("body erased while transport still owns a reader")
					}
					got, err := io.ReadAll(sent.Body)
					if err != nil || !bytes.Equal(got, want) {
						t.Fatal("late transport read was corrupted")
					}
					wipe(got)
					if err := sent.Body.Close(); err != nil {
						t.Fatal("close delayed body")
					}
				}
				if !bytes.Equal(body, make([]byte, len(body))) {
					t.Error("completed request retained its owned body bytes")
				}
				late, err := sent.GetBody()
				if late != nil {
					_ = late.Close()
				}
				if err == nil {
					t.Error("completed request admitted another body replay")
				}
			})
		}
	}
}

func TestHostSandboxRetiresDecodedHTTPBody(t *testing.T) {
	for _, outcome := range []string{"success", "error", "panic", "partial-decode"} {
		t.Run(outcome, func(t *testing.T) {
			var sent *http.Request
			sb := bodyLifecycleClient(func(req *http.Request) (*http.Response, error) {
				sent = req
				defer func() { _ = req.Body.Close() }()
				if outcome == "error" {
					return nil, errors.New("public transport fixture failure")
				}
				if outcome == "panic" {
					panic("public transport fixture panic")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
			})
			op := abi.SandboxOp{Op: abi.SandboxHTTP, Request: &abi.HTTPRequest{
				Method: http.MethodPost, URL: "https://fixture.invalid/", HasBody: true,
				Body: []byte{1, 2, 3, 4, 5, 6, 7, 8},
			}}
			data, err := json.Marshal(op)
			if err != nil {
				t.Fatal("encode public operation fixture")
			}
			defer wipe(op.Request.Body)
			defer func() { wipe(data) }()
			if outcome == "partial-decode" {
				// Valid JSON with a late field-type error, after Request.Body decoded.
				data = append(data[:len(data)-1], []byte(",\"files\":false}")...)
			}
			mod := bodyLifecycleModule(t, data)
			state := &callState{ctx: context.Background(), sb: sb}
			defer func() { wipe(state.pending) }()
			ctx := context.WithValue(context.Background(), callStateKey{}, state)
			var packed uint64
			var panicked bool
			func() {
				defer func() { panicked = recover() != nil }()
				opSize := uint64(len(data))
				if opSize > math.MaxUint32 {
					t.Fatal("public operation fixture exceeds wasm32 address space")
					return
				}
				packed = hostSandbox(ctx, mod, 0, uint32(opSize))
			}()
			if outcome == "partial-decode" {
				if packed != uint64(1)<<32 || sent != nil || panicked || state.pending != nil {
					t.Fatal("partially decoded operation reached the sandbox or changed refusal")
				}
				return
			}
			if sent == nil || panicked != (outcome == "panic") {
				t.Fatal("decoded HTTP operation outcome changed")
			}
			if !panicked && packed>>32 != 0 {
				t.Fatal("HTTP operation was refused instead of encoded")
			}
			late, replayErr := sent.GetBody()
			if late != nil {
				_ = late.Close()
			}
			if replayErr == nil {
				t.Fatal("decoded HTTP body remains reusable after operation completion")
			}
		})
	}
}

func bodyLifecycleModule(t *testing.T, data []byte) api.Module {
	t.Helper()
	ctx := context.Background()
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(1))
	t.Cleanup(func() { _ = rt.Close(ctx) })
	// A real default-engine wasm memory, one page, exported as memory; no effects.
	module := []byte{0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1, 7, 10, 1, 6, 109, 101, 109, 111, 114, 121, 2, 0}
	mod, err := rt.Instantiate(ctx, module)
	if err != nil {
		t.Fatal("instantiate public memory-only wasm fixture")
	}
	if !mod.Memory().Write(0, data) {
		t.Fatal("write public operation fixture")
	}
	t.Cleanup(func() {
		if view, ok := mod.Memory().Read(0, mod.Memory().Size()); ok {
			wipe(view)
		}
	})
	return mod
}

func TestPerformHTTPBodyWithRealSandbox(t *testing.T) {
	for _, outcome := range []string{"capability-denied", "unsupported-ops", "local-refusal", "memory-ops"} {
		t.Run(outcome, func(t *testing.T) {
			body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			defer wipe(body)
			grant := pluginhost.NewGrant(pluginhost.CapNetDial).WithPathPrefix(pluginhost.CapNetDial, "fixture.invalid")
			var ops connector.Ops = connector.NewMemoryOps()
			switch outcome {
			case "capability-denied":
				grant = pluginhost.NewGrant()
			case "unsupported-ops":
				ops = struct{ connector.Ops }{}
			case "local-refusal":
				var err error
				ops, err = connector.NewLocalOps(connector.LocalOpsConfig{AllowedRoots: []string{t.TempDir()}})
				if err != nil {
					t.Fatal("create owned local ops fixture")
				}
			}
			sb := connector.NewSandbox(context.Background(), bodyLifecycleConnector{grant: grant}, ops)
			result := perform(context.Background(), sb, abi.SandboxOp{Op: abi.SandboxHTTP, Request: &abi.HTTPRequest{
				Method: http.MethodPost, URL: "https://fixture.invalid/", HasBody: true, Body: body,
			}})
			if (result.Error != nil) != (outcome != "memory-ops") {
				t.Fatal("sandbox refusal classification changed")
			}
			if outcome == "capability-denied" && !errors.Is(result.Error.Decode(), connector.ErrDenied) {
				t.Fatal("capability denial identity changed")
			}
			if !bytes.Equal(body, make([]byte, len(body))) {
				t.Fatal("real sandbox left its completed request body live")
			}
		})
	}
}

func TestPerformHTTPBodyConcurrentReadersAndClose(t *testing.T) {
	body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	want := bytes.Clone(body)
	defer wipe(body)
	defer wipe(want)
	sb := bodyLifecycleClient(func(req *http.Request) (*http.Response, error) {
		start, done := make(chan struct{}), make(chan struct{})
		failures := make(chan string, 3)
		var workers sync.WaitGroup
		workers.Add(3)
		go func() {
			defer workers.Done()
			<-start
			buf := make([]byte, 2)
			defer wipe(buf)
			offset := 0
			for {
				n, err := req.Body.Read(buf)
				if offset+n > len(want) || !bytes.Equal(buf[:n], want[offset:offset+n]) {
					failures <- "active reader bytes changed"
					return
				}
				offset += n
				if err != nil {
					if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
						failures <- "active reader error changed"
					}
					return
				}
			}
		}()
		go func() {
			defer workers.Done()
			<-start
			firstClose := req.Body.Close()
			secondClose := req.Body.Close()
			if firstClose != nil || secondClose != nil {
				failures <- "body close was not idempotent"
			}
		}()
		go func() {
			defer workers.Done()
			<-start
			for range 32 {
				reader, err := req.GetBody()
				if err != nil {
					failures <- "active replay was refused"
					return
				}
				got, readErr := io.ReadAll(reader)
				closeErr := reader.Close()
				equal := bytes.Equal(got, want)
				wipe(got)
				if readErr != nil || closeErr != nil || !equal {
					failures <- "active replay was corrupted"
					return
				}
			}
		}()
		close(start)
		go func() { workers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("body reader/close concurrency did not finish")
		}
		close(failures)
		for failure := range failures {
			t.Error(failure)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	})
	result := perform(context.Background(), sb, abi.SandboxOp{Op: abi.SandboxHTTP, Request: &abi.HTTPRequest{
		Method: http.MethodPost, URL: "https://fixture.invalid/", HasBody: true, Body: body,
	}})
	if result.Error != nil || !bytes.Equal(body, make([]byte, len(body))) {
		t.Fatal("concurrent completed request did not erase its body")
	}
}
