// SPDX-License-Identifier: BUSL-1.1

package validity

import (
	"strings"
	"testing"
)

// N0245: a service account key larger than any real one is not parsed.
func TestN0245OversizedGCPKeyIsNotParsed(t *testing.T) {
	body := strings.Repeat("QUFB", 8<<10)
	doc := `{"type":"service_account","client_email":"a@p.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\n` + body + `\n-----END PRIVATE KEY-----\n"}`
	if _, _, _, ok := GCPServiceAccountKey([]byte(doc)); ok {
		t.Fatal("an oversized key was returned for parsing")
	}
}
