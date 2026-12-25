// SPDX-License-Identifier: BUSL-1.1

package wallclock

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A machine that slept: its wall clock jumped, and the timer of the runtime noticed nothing.
func TestATimerIsDueWhenTheWallClockSaysSo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var slept atomic.Int64
		clock := Clock{Now: func() time.Time { return time.Now().Add(time.Duration(slept.Load())) }}
		timer := clock.NewTimer(12 * time.Hour)
		defer timer.Stop()
		started := time.Now()
		<-timer.C
		if timer.Due() {
			t.Fatal("due after the first look, twelve hours early")
		}
		slept.Store(int64(13 * time.Hour))
		<-timer.C
		if !timer.Due() {
			t.Fatal("not due although the wall clock passed the moment during the sleep")
		}
		if awake := time.Since(started); awake > 2*look {
			t.Fatalf("the timer took %s awake to notice, want at most two looks", awake)
		}
	})
}

func TestATimerWithoutSleepFiresAtItsMoment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		timer := NewTimer(95 * time.Second)
		defer timer.Stop()
		looks := 0
		for {
			<-timer.C
			looks++
			if timer.Due() {
				break
			}
		}
		if waited := time.Since(started); waited != 95*time.Second || looks != 4 {
			t.Fatalf("due after %s and %d looks, want 1m35s and 4", waited, looks)
		}
		// Used again after it fired, for a moment that is now.
		timer.Reset(0)
		<-timer.C
		if !timer.Due() || time.Since(started) != 95*time.Second {
			t.Fatal("a reset to now did not fire at once")
		}
	})
}
