// SPDX-License-Identifier: BUSL-1.1

// Package grpcdrain stops a gRPC server within a fixed time, even when a
// client holds a stream open and ignores the close.
package grpcdrain

import (
	"time"

	"google.golang.org/grpc"
)

// Grace is how long open calls get to finish when a server stops. It is part
// of the documented shutdown time: a stream that is still open after it is cut.
const Grace = 2 * time.Second

// Stop stops gs, letting open calls finish for at most grace and then closing
// their connections. GracefulStop alone waits for every stream, and a Workload
// API stream is open for as long as its client wants.
func Stop(gs *grpc.Server, grace time.Duration) {
	stopped := make(chan struct{})
	go func() {
		gs.GracefulStop()
		close(stopped)
	}()
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-stopped:
	case <-timer.C:
		gs.Stop()
		<-stopped
	}
}
