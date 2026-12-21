// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type recordingMCPAuditor struct {
	mu     sync.Mutex
	events []string
}

func (r *recordingMCPAuditor) Audit(_ context.Context, eventType, _ string, data []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, eventType+" "+string(data))
	return nil
}

// A call to a tool the caller is not offered, such as a write tool while writes
// are off, is refused and leaves an audit record naming the caller and the tool.
func TestMCPCallToAnUnlistedToolIsAudited(t *testing.T) {
	audit := &recordingMCPAuditor{}
	api := New(nil, nil, nil, WithInsecureHeaderResolver(), WithAISurface(AISurfaceBackend{Audit: audit}))
	call := func(tool string) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/v1/mcp/tools/"+tool, strings.NewReader("{}"))
		r.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
		r.Header.Set("X-Subject", "reader")
		r.Header.Set("X-Roles", "viewer")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w.Code
	}
	if code := call("issue_certificate"); code != http.StatusNotFound {
		t.Fatalf("unlisted write tool = HTTP %d, want 404", code)
	}
	long := strings.Repeat("x", 300)
	if code := call(long); code != http.StatusNotFound {
		t.Fatalf("unknown tool = HTTP %d, want 404", code)
	}
	audit.mu.Lock()
	defer audit.mu.Unlock()
	if len(audit.events) != 2 {
		t.Fatalf("audit records = %q, want two denials", audit.events)
	}
	if !strings.HasPrefix(audit.events[0], "mcp.tool.denied ") || !strings.Contains(audit.events[0], `"tool":"issue_certificate"`) ||
		!strings.Contains(audit.events[0], `"caller":"reader"`) || !strings.Contains(audit.events[0], `"reason":"unlisted"`) {
		t.Fatalf("denial record = %q", audit.events[0])
	}
	if strings.Contains(audit.events[1], long) || !strings.Contains(audit.events[1], strings.Repeat("x", 128)) {
		t.Fatalf("an over-long tool name was not bounded: %d bytes", len(audit.events[1]))
	}
}
