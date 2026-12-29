// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package csitrust_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/container-storage-interface/spec/lib/go/csi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"trstctl.com/trstctl/internal/agent/csitrust"
)

// hangingBundles never answers until it is released, as a bundle source stuck on the control plane.
type hangingBundles struct {
	reached chan struct{}
	release chan struct{}
}

func (h *hangingBundles) TrustBundlePEM(context.Context, string) ([]byte, error) {
	select {
	case h.reached <- struct{}{}:
	default:
	}
	<-h.release
	return nil, csitrust.ErrBundleNotFound
}

// The driver stops within a bound when the kubelet leaves a call open: it waits a short time for
// the call, and then cuts it off, as the other servers of the agent do.
func TestDriverStopsWithinABoundWhileACallIsOpen(t *testing.T) {
	source := &hangingBundles{reached: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(func() { close(source.release) })
	socketDir, err := os.MkdirTemp("", "csi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "plugin", "csi.sock")
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- csitrust.NewDriver(source, "node-a", "test").Serve(ctx, socket) }()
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
		_, _ = csi.NewNodeClient(conn).NodePublishVolume(context.Background(), &csi.NodePublishVolumeRequest{
			VolumeId: "csi-1", TargetPath: filepath.Join(socketDir, "mount"), Readonly: true,
			VolumeContext: map[string]string{"csi.storage.k8s.io/ephemeral": "true", "trustBundle": "roots"},
			VolumeCapability: &csi.VolumeCapability{
				AccessType: &csi.VolumeCapability_Mount{Mount: &csi.VolumeCapability_MountVolume{}},
				AccessMode: &csi.VolumeCapability_AccessMode{Mode: csi.VolumeCapability_AccessMode_SINGLE_NODE_READER_ONLY},
			},
		})
	}()
	select {
	case <-source.reached:
	case <-time.After(10 * time.Second):
		t.Fatal("the call never reached the bundle source, so nothing was left open")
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
