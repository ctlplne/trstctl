// SPDX-License-Identifier: BUSL-1.1

// Package wallclock waits for a moment on the wall clock.
//
// A timer of the Go runtime counts only the time during which the machine is awake. After a
// laptop slept over night, or a virtual machine was suspended, a timer that was set for the
// middle of a certificate's life fires hours after that certificate has ended. Whoever waits
// for a date uses a Timer from here, which looks at the clock at short intervals.
package wallclock

import "time"

// look is the longest time awake between two looks at the clock.
const look = 30 * time.Second

// Clock makes timers. The zero value reads the machine's clock; tests bring their own.
type Clock struct {
	Now  func() time.Time
	Look time.Duration
}

// Timer sends on C when its moment may have come. The receiver asks Due before it acts.
type Timer struct {
	C     <-chan time.Time
	timer *time.Timer
	clock Clock
	at    time.Time
}

// NewTimer returns a running timer for the moment that is d from now.
func NewTimer(d time.Duration) *Timer { return Clock{}.NewTimer(d) }

// NewTimer returns a running timer for the moment that is d from now on this clock.
func (c Clock) NewTimer(d time.Duration) *Timer {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Look <= 0 {
		c.Look = look
	}
	t := &Timer{timer: time.NewTimer(time.Hour), clock: c}
	t.C = t.timer.C
	t.Reset(d)
	return t
}

// Due reports whether the moment has come. When it has not, the timer runs on by itself.
func (t *Timer) Due() bool {
	left := t.left()
	if left > 0 {
		t.timer.Reset(min(left, t.clock.Look))
	}
	return left <= 0
}

// Reset sets the moment that is d from now, also on a timer that fired or was stopped.
func (t *Timer) Reset(d time.Duration) {
	t.at = t.clock.Now().Add(d).Round(0)
	t.timer.Reset(max(0, min(t.left(), t.clock.Look)))
}

// Stop ends the timer.
func (t *Timer) Stop() { t.timer.Stop() }

// left compares wall clocks: Round removes the reading that stands still during sleep.
func (t *Timer) left() time.Duration { return t.at.Sub(t.clock.Now().Round(0)) }
