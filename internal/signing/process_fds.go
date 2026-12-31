// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"time"

	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// This bounds only opted-in observation; ordinary Health and key RPCs retain
// their existing deadlines. Batches bound allocation without capping workload FDs.
const processFDSampleTimeout = time.Second
const processFDBatchSize = 128

var errProcessFDObservation = errors.New("signing: process file descriptor observation unavailable")

// ProcessFDObservation identifies the process that counted its own descriptors.
// Counts are public metadata; no descriptor identifiers or targets leave it.
type ProcessFDObservation struct {
	PID     int
	OpenFDs int
}

func processFDContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, processFDSampleTimeout)
}

func (s *Server) processFDObservation(ctx context.Context) *signerpb.ProcessFDObservation {
	if !s.processFDMu.TryLock() {
		return nil
	}
	defer s.processFDMu.Unlock()
	bounded, cancel := processFDContext(ctx)
	defer cancel()
	count, err := selfProcessFDCount(bounded)
	if err != nil || count == 0 || bounded.Err() != nil {
		return nil
	}
	return &signerpb.ProcessFDObservation{Pid: int64(os.Getpid()), OpenFds: count}
}

// ProcessFDCount asks the authenticated signer to count its own descriptors.
// Older, unsupported, canceled and incomplete replies fail closed here; they do
// not make the signer's ordinary liveness probe fail.
func (c *Client) ProcessFDCount(ctx context.Context) (ProcessFDObservation, error) {
	if c == nil {
		return ProcessFDObservation{}, errProcessFDObservation
	}
	resp, err := c.svc.Health(ctx, &signerpb.HealthRequest{IncludeProcessFds: true})
	if err != nil {
		return ProcessFDObservation{}, err
	}
	sample := resp.GetProcessFds()
	if ctx.Err() != nil || resp.GetStatus() != signerpb.HealthResponse_STATUS_SERVING || sample == nil {
		return ProcessFDObservation{}, errProcessFDObservation
	}
	pid, openFDs := sample.GetPid(), sample.GetOpenFds()
	if pid <= 0 || pid > math.MaxInt || openFDs == 0 || openFDs > math.MaxInt {
		return ProcessFDObservation{}, errProcessFDObservation
	}
	return ProcessFDObservation{PID: int(pid), OpenFDs: int(openFDs)}, nil
}

// countProcessFDNames reads only names in bounded batches. The open directory
// itself is excluded by its exact descriptor, never by subtracting an estimate.
func countProcessFDNames(ctx context.Context, observer uint64, next func(int) ([]string, error)) (uint64, error) {
	var count uint64
	seenObserver := false
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		names, err := next(processFDBatchSize)
		if len(names) > processFDBatchSize {
			return 0, errProcessFDObservation
		}
		for _, name := range names {
			descriptor, parseErr := strconv.ParseUint(name, 10, 64)
			if parseErr != nil || strconv.FormatUint(descriptor, 10) != name {
				return 0, errProcessFDObservation
			}
			if descriptor == observer {
				seenObserver = true
			} else {
				count++
			}
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if errors.Is(err, io.EOF) {
			if !seenObserver {
				return 0, errProcessFDObservation
			}
			return count, nil
		}
	}
}
