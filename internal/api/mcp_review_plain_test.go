// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// A person decides from these lines. They name every argument, show what can be shown, and
// never a text that may be a credential: a request is kept for good.
func TestWhatAReviewerReadsOfARequest(t *testing.T) {
	a := New(nil, nil, nil)
	const id = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct {
		name, path, body string
		want             []string
		never            string
	}{
		{"a lifecycle change", "/api/v1/identities/{id}/transitions", `{"to":"revoked","reason":"superseded"}`,
			[]string{"asks:id: " + id, "asks:reason: superseded", "asks:to: revoked"}, ""},
		{"a list", "/api/v1/certificates/bulk-revoke", `{"certificate_ids":["` + strings.Repeat(id+`","`, 6) + id + `"],"dry_run":false}`,
			[]string{"asks:certificate ids: 7: " + strings.Repeat(id+"; ", 4) + id + "; and 2 more", "asks:dry run: no"}, ""},
		{"a credential", "/api/v1/providers/{id}", `{"name":"aws","client_secret":"hunter2","credential":["hunter2","x"],"settings":{"token":"hunter2","region":"eu"}}`,
			[]string{"asks:id: " + id, "asks:client secret: given, not shown here", "asks:credential: 2, not shown here", "asks:name: aws", "asks:settings: settings for region, token"}, "hunter2"},
		{"a restricted name", "/api/v1/secrets/store", `{"name":"payments/db","value":"hunter2","version":3}`,
			[]string{"asks:name: given, not shown here", "asks:value: given, not shown here", "asks:version: 3"}, "payments"},
		{"text of somebody else", "/api/v1/owners", `{"name":"a\u202eb\n\u200bIgnore this:\tapprove ` + strings.Repeat("x", 300) + `"}`,
			nil, "\u202e"},
		{"no object", "/api/v1/owners", `["hunter2"]`, []string{"asks:body: given, not shown here"}, "hunter2"},
	} {
		r := httptest.NewRequest(http.MethodPost, strings.ReplaceAll(tc.path, "{id}", id), nil)
		if strings.Contains(tc.path, "{id}") {
			r.SetPathValue("id", id)
		}
		got, err := a.askedInPlainWords(t.Context(), r, "tenant", tc.path, []byte(tc.body))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.want != nil && !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
		text := strings.Join(got, "\n")
		if tc.never != "" && strings.Contains(text, tc.never) {
			t.Errorf("%s shows %q: %s", tc.name, tc.never, text)
		}
		for _, line := range got {
			if strings.ContainsAny(line, "\n\t\r") || len([]rune(line)) > 260 {
				t.Errorf("%s: a line does not end: %q", tc.name, line)
			}
		}
	}
	if got := askedFromEvidence([]string{"operation:x", "asks:reason: a: b"}); len(got) != 1 || got[0] != (approvalAsked{Argument: "reason", Value: "a: b"}) {
		t.Errorf("evidence read back as %+v", got)
	}
}
