// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// A run that waits says why on the command line, not only in its JSON.
func TestDiscoveryRunsGetSaysWhatAQueuedRunWaitsFor(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"id":"r1","status":"queued","waiting_for":"This run waits for an agent with the network role. Restart it with --relay-claim."}`)
	}))
	t.Cleanup(server.Close)
	var stdout, stderr bytes.Buffer
	code := cli.Run(t.Context(), []string{"discovery", "runs", "get", "r1"}, cli.Env{Server: server.URL, HTTPClient: server.Client()}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 || !strings.Contains(stderr.String(), "Restart it with --relay-claim") {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
}
