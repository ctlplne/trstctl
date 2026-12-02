// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestAgentSynchronizedWriterHandlesConcurrentOutput(t *testing.T) {
	var output bytes.Buffer
	writer := &agentSynchronizedWriter{writer: &output}
	const workers, lines = 8, 100
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for range lines {
				if _, err := writer.Write([]byte("agent ready\n")); err != nil {
					t.Errorf("write agent output: %v", err)
					return
				}
			}
		}()
	}
	group.Wait()
	if got := output.String(); strings.Count(got, "agent ready\n") != workers*lines || len(got) != workers*lines*len("agent ready\n") {
		t.Fatalf("concurrent output lost complete lines: length=%d", len(got))
	}
	writer.close()
	if _, err := writer.Write([]byte("late message\n")); !errors.Is(err, io.ErrClosedPipe) || strings.Contains(output.String(), "late message") {
		t.Fatalf("closed output accepted a late write: %v", err)
	}
}
