// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// C0481: a silent peer's read times out at the idle window, not the ceiling.
func TestC0481SilentPeerReadTimesOutAtIdleWindow(t *testing.T) {
	a, b := net.Pipe()
	defer func() { _ = a.Close() }()
	defer func() { _ = b.Close() }()
	c := &idleReadConn{Conn: a, hard: time.Now().Add(time.Minute), idle: 50 * time.Millisecond}
	start := time.Now()
	_, err := c.Read(make([]byte, 8))
	if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("read = %v after %v, want deadline exceeded promptly", err, time.Since(start))
	}
	if acmeEmailIntakeFirstCommandTimeout >= acmeEmailIntakeSessionTimeout || acmeEmailIntakeMaxSessions <= 4*16 {
		t.Fatal("idle windows must sit under the session ceiling and the global cap above four full sources")
	}
}
