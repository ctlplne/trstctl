// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"fmt"
	"os"
	"time"
)

// defaultInventoryRescanEvery is how often a running agent scans its
// certificate directories again when nothing else asks it to.
const defaultInventoryRescanEvery = 6 * time.Hour

// minInventoryRescanEvery bounds both the periodic interval and how soon a scan
// requested by finished host work may follow the previous scan, so a busy relay
// cannot keep the scanner running.
const minInventoryRescanEvery = time.Minute

// inventoryRescanSettle lets a service finish reloading and coalesces a burst of
// finished jobs into one scan.
const inventoryRescanSettle = 5 * time.Second

// validInventoryRescanEvery accepts zero (rescan only after host work) or an
// interval of at least one minute.
func validInventoryRescanEvery(every time.Duration) error {
	if every != 0 && every < minInventoryRescanEvery {
		return fmt.Errorf("--inventory-rescan-every must be 0 or at least %s", minInventoryRescanEvery)
	}
	return nil
}

// certificateRescanner scans the certificate directories again after the relay
// finished host work, which may have replaced a certificate file, and on a
// fixed interval. Without it a long-running agent reported only its first
// scan, so discovery kept a certificate that a renewal had already replaced.
// Scans never overlap and never start before the start-up inventory finished.
type certificateRescanner struct {
	requests chan struct{}
}

// startCertificateRescanner returns nil when there is nothing to scan; Request
// on a nil rescanner does nothing.
func startCertificateRescanner(ctx context.Context, startup <-chan struct{}, every, settle, minGap time.Duration, run func(context.Context) error) *certificateRescanner {
	if run == nil {
		return nil
	}
	r := &certificateRescanner{requests: make(chan struct{}, 1)}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-startup:
		}
		var periodic <-chan time.Time
		if every > 0 {
			ticker := time.NewTicker(every)
			defer ticker.Stop()
			periodic = ticker.C
		}
		last := time.Now()
		for {
			select {
			case <-ctx.Done():
				return
			case <-periodic:
			case <-r.requests:
				wait := settle
				if gap := minGap - time.Since(last); gap > wait {
					wait = gap
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
				select { // Work that finished during the wait is covered by this scan.
				case <-r.requests:
				default:
				}
			}
			scanCtx, stop := inventoryScanContext(ctx)
			if err := run(scanCtx); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "trstctl-agent: inventory rescan failed: %v\n", err)
			}
			stop()
			last = time.Now()
		}
	}()
	return r
}

// Request asks for one more scan; requests made before it starts share it.
func (r *certificateRescanner) Request() {
	if r == nil {
		return
	}
	select {
	case r.requests <- struct{}{}:
	default:
	}
}
