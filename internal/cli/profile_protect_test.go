// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProfilesProtectNamesSavesTheRuleWithThatOneSetting(t *testing.T) {
	var saved string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"items":[{"name":"web","version":2,"spec":{"requires_approval":true,"approval_covers":"rule"}}]}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		saved = string(body)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"state":"awaiting_approval"}`))
	}))
	defer server.Close()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"profiles", "protect-names", "web"}, Env{Server: server.URL, Token: "t"}, strings.NewReader(""), &stdout, &stderr)
	want := `{"expected_active_version":2,"name":"web","spec":{"approval_covers":"names","requires_approval":true}}`
	if code != 0 || saved != want {
		t.Fatalf("protect-names = %d, sent %s, stderr %s", code, saved, stderr.String())
	}
}
