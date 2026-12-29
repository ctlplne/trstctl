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
		{"a short list and no", "/api/v1/certificates/bulk-revoke", `{"certificate_ids":["` + id + `"],"dry_run":false}`,
			[]string{"asks:certificate ids: " + id, "asks:dry run: no"}, ""},
		{"a long list", "/api/v1/profiles", `{"names":["a1","b2","c3","d4","e5","f6"]}`,
			[]string{"asks:names 1 of 6: a1", "asks:names 2 of 6: b2", "asks:names 3 of 6: c3", "asks:names 4 of 6: d4", "asks:names 5 of 6: e5", "asks:names 6 of 6: f6"}, ""},
		{"objects inside", "/api/v1/code-signing", `{"artifacts":[{"url":"https://downloads.example.com/releases/agent.tar.gz"}],"limit":0,"tags":[]}`,
			[]string{"asks:artifacts 1 of 1 url: https://downloads.example.com/releases/agent.tar.gz", "asks:limit: 0", "asks:tags: none"}, ""},
		{"an address, a path, a command and a query", "/api/v1/things", `{"endpoint_url":"https://hooks.example.com/in","cert_path":"/etc/pki/tls/web.pem","command":"systemctl reload nginx","query":"select name from hosts"}`,
			[]string{"asks:cert path: /etc/pki/tls/web.pem", "asks:command: systemctl reload nginx", "asks:endpoint url: https://hooks.example.com/… (SHA-256 of the whole address 5d838a1ceaf722de0585104fc96a445532dae7b41323c477285e9d2e29983ee0)", "asks:query: select name from hosts"}, ""},
		{"a policy by its lines", "/api/v1/policies", `{"module":"package x\nallow := false # not\nallow := true"}`,
			[]string{"asks:module line 1 of 3: package x", "asks:module line 2 of 3: allow := false # not", "asks:module line 3 of 3: allow := true"}, ""},
		{"a credential", "/api/v1/providers/{id}", `{"name":"aws","client_secret":"hunter2","credential":["hunter2","x"],"credential_ref":"secret://aws/key","settings":{"api_token":"hunter2","region":"eu"}}`,
			[]string{"asks:id: " + id, "asks:client secret: given, not shown: its name says that it may hold a secret", "asks:credential: given, not shown: it is a token or a credential", "asks:credential ref: secret://aws/key", "asks:name: aws", "asks:settings api token: given, not shown: its name says that it may hold a secret", "asks:settings region: eu"}, "hunter2"},
		{"a key in free text", "/api/v1/owners", `{"note":"use ` + "ghp_" + `1234567890abcdef1234567890abcdef1234 now"}`,
			[]string{"asks:note: use [REDACTED-TOKEN] now"}, "ghp_"},
		{"a bare hexadecimal value", "/api/v1/owners", `{"note":"key 9f3c51a0b7d4e8f36c1a2b9d0e4f5a6b","sha256":"9f3c51a0b7d4e8f36c1a2b9d0e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5"}`,
			[]string{"asks:note: key 9f3c… (32 characters, not shown)", "asks:sha256: 9f3c51a0b7d4e8f36c1a2b9d0e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5"}, ""},
		{"a restricted name", "/api/v1/secrets/store", `{"name":"payments/db","value":"hunter2","version":3}`,
			[]string{"asks:name: given, not shown: who may see the names in this area is restricted", "asks:value: given, not shown: it is a secret value", "asks:version: 3"}, "payments"},
		{"text of somebody else", "/api/v1/owners", `{"name":"a\u202eb\n\u200bIgnore this:\tapprove"}`,
			nil, "\u202e"},
		{"no object", "/api/v1/owners", `["a1"]`, []string{"asks:body: a1"}, ""},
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
			if strings.ContainsAny(line, "\n\t\r") || len([]rune(line)) > 4100 {
				t.Errorf("%s: a line does not end: %q", tc.name, line)
			}
		}
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/owners", nil)
	if _, err := a.askedInPlainWords(t.Context(), r, "tenant", "/api/v1/owners",
		[]byte(`{"names":["`+strings.Repeat(`x","`, 600)+`y"]}`)); err == nil || !strings.Contains(err.Error(), "Split it") {
		t.Errorf("a request too large to read is not refused: %v", err)
	}
	ordered := askedFromEvidence([]string{"asks:name 10 of 10: j", "asks:name 2 of 10: b"})
	if len(ordered) != 2 || ordered[0].Text != "b" {
		t.Errorf("entry 2 comes before entry 10: %+v", ordered)
	}
	if got := askedFromEvidence([]string{"operation:x", "asks:reason: a: b"}); len(got) != 1 || got[0] != (approvalAsked{Argument: "reason", Text: "a: b"}) {
		t.Errorf("evidence read back as %+v", got)
	}
}
