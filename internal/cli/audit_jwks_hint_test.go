// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestAuditJWKSNamesTheCommandThatFetchesTheKeys(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), []string{"audit", "jwks"}, Env{}, strings.NewReader(""), &stdout, &stderr)
	if code != 2 || !strings.Contains(stderr.String(), "trstctl-cli audit verification-keys > audit.jwks.json") {
		t.Fatalf("audit jwks = %d %q", code, stderr.String())
	}
}
