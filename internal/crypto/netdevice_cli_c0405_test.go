// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"testing"
	"time"
)

// endless is a device that always has more output.
type endless struct{}

func (endless) Read(p []byte) (int, error) { return copy(p, bytes.Repeat([]byte("x"), len(p))), nil }

// C0405: the CLI output reader returns once the runner is done, even when
// the device has far more unread output than the channel holds.
func TestC0405CLIReaderStopsWhenRunnerReturns(t *testing.T) {
	chunks := make(chan []byte, 16)
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() { pumpCLIOutput(endless{}, chunks, done); close(exited) }()
	time.Sleep(50 * time.Millisecond) // let the channel fill and the reader block on send
	close(done)
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader goroutine is still blocked after the runner returned")
	}
}
