// SPDX-License-Identifier: BUSL-1.1

package aimodel

import (
	"strings"
	"testing"
)

func TestN0098CompoundKeyNamesAndBase64URLAreRedacted(t *testing.T) {
	for _, in := range []string{
		"DB_PASSWORD=hunter2",
		"X_API_KEY=abc",
		"dbPassword: s3cr3t",
		`{"db_password": "tiny"}`,
		"curl --password hunter2 https://example.test",
		"Authorization: Basic dXNlcjpwYXNzd29yZA==",
		"value Ab3_Ab3-Ab3_Ab3-Ab3_Ab3-Ab3_x",
	} {
		out := DefaultRedactor(in)
		for _, leak := range []string{"hunter2", "abc", "s3cr3t", "tiny", "dXNlcjpwYXNzd29yZA", "Ab3_Ab3-Ab3"} {
			if strings.Contains(in, leak) && strings.Contains(out, leak) {
				t.Errorf("DefaultRedactor(%q) = %q leaked %q", in, out, leak)
			}
		}
	}
	for _, in := range []string{"DB_PASSWORD=hunter2", "X_API_KEY=abc", "dbPassword: s3cr3t"} {
		if _, ok := StructuredSecret(in); !ok {
			t.Errorf("StructuredSecret missed %q", in)
		}
	}
	if !ResidualSecret("Ab3_Ab3-Ab3_Ab3-Ab3_Ab3-Ab3_x") {
		t.Error("ResidualSecret missed a base64url run")
	}
	for _, benign := range []string{"kebab-case-identifier-that-is-long-enough", "123e4567-e89b-12d3-a456-426614174000", "some_snake_case_function_name_here"} {
		if ResidualSecret(benign) {
			t.Errorf("ResidualSecret flagged benign %q", benign)
		}
	}
}
