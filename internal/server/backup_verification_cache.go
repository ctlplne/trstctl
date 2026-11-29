// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/backup"
)

const backupVerificationInterval = 5 * time.Minute

// backupVerificationCache gives served readers one bounded verification pass
// per interval. A pending or stale result is reported as unknown until the
// background pass finishes; a previous green result is never reused as fresh.
type backupVerificationCache struct {
	mu       sync.Mutex
	verify   func() (backup.VerifyReport, error)
	now      func() time.Time
	interval time.Duration
	finished time.Time
	running  bool
	report   backup.VerifyReport
	err      error
}

func newBackupVerificationCache(verify func() (backup.VerifyReport, error)) *backupVerificationCache {
	return &backupVerificationCache{verify: verify, now: time.Now, interval: backupVerificationInterval}
}

func (c *backupVerificationCache) Verify() (backup.VerifyReport, error) {
	c.mu.Lock()
	now := c.now()
	if !c.running && (c.finished.IsZero() || now.Sub(c.finished) >= c.interval) {
		c.running = true
		go c.refresh()
	}
	if c.running || c.finished.IsZero() || now.Sub(c.finished) >= c.interval {
		c.mu.Unlock()
		return backup.VerifyReport{}, backup.ErrVerificationPending
	}
	report, err := c.report, c.err
	report.Checks = append([]backup.ArtifactCheck(nil), report.Checks...)
	c.mu.Unlock()
	return report, err
}

func (c *backupVerificationCache) refresh() {
	var (
		report backup.VerifyReport
		err    error
	)
	if c.verify == nil {
		err = errors.New("backup verifier is unavailable")
	} else {
		report, err = c.verify()
	}
	c.mu.Lock()
	c.report, c.err = report, err
	c.finished = c.now()
	c.running = false
	c.mu.Unlock()
}
