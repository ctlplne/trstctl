// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package csisecrets

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// The driver stops within a bound when the kubelet leaves a call open: it waits a short time for
// the call, and then cuts it off, as the other servers of the agent do.
func TestDriverStopsWithinABoundWhileACallIsOpen(t *testing.T) {
	release := make(chan struct{})
	hung := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hung <- struct{}{}:
		default:
		}
		<-release
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	cp := &controlPlane{srv: srv}
	var logs bytes.Buffer
	d := newTestDriver(t, cp, &fakeMounter{mounted: map[string]bool{}}, filepath.Join(t.TempDir(), "state"), &logs)
	socketDir, err := os.MkdirTemp("", "csi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "csi.sock")
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- d.Serve(ctx, socket) }()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the driver never opened its socket")
		}
	}
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		target := filepath.Join(t.TempDir(), "pods", "uid-1", "volumes", "kubernetes.io~csi", "secrets", "mount")
		_, _ = csi.NewNodeClient(conn).NodePublishVolume(context.Background(),
			publishRequest(target, "pod-token-1", strconv.Itoa(os.Getgid()), map[string]string{"secrets": "password=payments/prod/db-password"}))
	}()
	select {
	case <-hung:
	case <-time.After(10 * time.Second):
		t.Fatal("the call never reached the control plane, so nothing was left open")
	}
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the driver kept waiting for an open call")
	}
}
