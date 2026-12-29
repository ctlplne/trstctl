// SPDX-License-Identifier: BUSL-1.1

package cloudanswer

import (
	"net/http"
	"strings"
	"testing"
)

func TestReasonTakesTheNamedFieldsOfAnAnswer(t *testing.T) {
	const arn = "arn:aws:acm:eu-west-1:123456789012:certificate/a4c098cc-1111-2222-3333-444455556666"
	for name, tc := range map[string]struct {
		header http.Header
		body   string
		want   []string
		gone   []string
	}{
		"aws json": {body: `{"__type":"com.amazon.coral#AccessDeniedException","Message":"User is not authorized to perform: acm:ImportCertificate on resource: ` + arn + `","extra":"not-kept"}`,
			want: []string{"AccessDeniedException", "acm:ImportCertificate", arn}, gone: []string{"not-kept"}},
		"aws header":               {header: http.Header{"X-Amzn-Errortype": {"ThrottlingException:http://x"}}, body: `{}`, want: []string{"ThrottlingException"}},
		"aws query":                {body: `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no iam:ListUsers</Message></Error></ErrorResponse>`, want: []string{"AccessDenied", "iam:ListUsers"}},
		"azure":                    {body: `{"error":{"code":"Forbidden","message":"no certificates/import/action","innererror":{"code":"ForbiddenByRbac"}}}`, want: []string{"ForbiddenByRbac", "certificates/import/action"}},
		"google":                   {body: `{"error":{"code":403,"status":"PERMISSION_DENIED","message":"certificatemanager.certs.update denied"}}`, want: []string{"PERMISSION_DENIED", "certificatemanager.certs.update"}},
		"vault":                    {body: `{"errors":["permission denied"]}`, want: []string{"permission denied"}},
		"a sent value and a token": {body: `{"message":"bad value hunter2secret and Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFy123456"}`, want: []string{"[removed]"}, gone: []string{"hunter2secret", "Zm9vYmFy"}},
		"not an error document":    {body: `certificate body -----BEGIN`, want: []string{"without a reason"}, gone: []string{"BEGIN"}},
	} {
		got := Reason(403, tc.header, []byte(tc.body), []byte("hunter2secret"))
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q does not name %q", name, got, want)
			}
		}
		for _, gone := range tc.gone {
			if strings.Contains(got, gone) {
				t.Errorf("%s: %q keeps %q", name, got, gone)
			}
		}
		if len(got) > MaxBytes+4 || strings.ContainsAny(got, "\r\n") {
			t.Errorf("%s: %q is not one bounded line", name, got)
		}
	}
}
