// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateGatewayListenRefusesAddressesThatCannotListen(t *testing.T) {
	for _, ok := range []string{"", "127.0.0.1:8443", "[::1]:8443", "gateway.example:443", ":8443"} {
		if err := validateGatewayListen(ok); err != nil {
			t.Errorf("validateGatewayListen(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"notanaddress", "host:", "host:0", "host:99999", "host:http", "127.0.0.1"} {
		if err := validateGatewayListen(bad); err == nil {
			t.Errorf("validateGatewayListen(%q) accepted an address that cannot listen", bad)
		}
	}
}

func TestGatewayHostsNamesTheListenHostOnlyWhenSpecific(t *testing.T) {
	if got := gatewayHosts("0.0.0.0:8443", ""); len(got) != 0 {
		t.Fatalf("wildcard listen address named hosts %v", got)
	}
	if got := gatewayHosts("gw.example:8443", ""); len(got) != 1 || got[0] != "gw.example" {
		t.Fatalf("hosts = %v", got)
	}
	if got := gatewayHosts("0.0.0.0:8443", "a.example, b.example"); len(got) != 2 {
		t.Fatalf("hosts = %v", got)
	}
}

// A gateway that starts before its first target says why it waits, once for each
// reason, and begins by itself when a target uses it. Any other failure of the
// first try ends the start.
func TestGatewayStartsWhenItsFirstTargetNamesIt(t *testing.T) {
	refused := func(why string) error {
		return errors.New(`access gateway serving certificate: rpc error: code = PermissionDenied desc = host "gw.example" ` + gatewayHostNotBound + ": " + why)
	}
	var tries atomic.Int32
	began, stopped := make(chan struct{}), make(chan struct{})
	var said lockedText
	stop, err := startGatewayWhenBound(t.Context(), time.Millisecond, &said, func() (func(), error) {
		switch tries.Add(1) {
		case 1, 2:
			return nil, refused("no enabled target names this agent yet")
		case 3:
			return nil, refused("the targets that name this agent use gw2.example")
		}
		close(began)
		return func() { close(stopped) }, nil
	})
	if err != nil {
		t.Fatalf("a gateway without a target ended the start: %v", err)
	}
	select {
	case <-began:
	case <-time.After(5 * time.Second):
		t.Fatal("the gateway did not begin by itself")
	}
	text := said.String()
	if strings.Count(text, "\n") != 2 || strings.Count(text, "no enabled target names this agent yet") != 1 ||
		!strings.Contains(text, "use gw2.example") || strings.Contains(text, "rpc error") {
		t.Fatalf("the agent said:\n%s", text)
	}
	// stop ends a gateway that began later, also when it began a moment ago.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		stop()
		select {
		case <-stopped:
			deadline = time.Now()
		default:
		}
	}
	select {
	case <-stopped:
	default:
		t.Fatal("the gateway that began later was not stopped")
	}
	if _, err := startGatewayWhenBound(t.Context(), time.Millisecond, io.Discard, func() (func(), error) {
		return nil, errors.New("access gateway cannot listen")
	}); err == nil {
		t.Fatal("another failure did not end the start")
	}
}

type lockedText struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *lockedText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *lockedText) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}
