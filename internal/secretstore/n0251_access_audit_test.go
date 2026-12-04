// SPDX-License-Identifier: BUSL-1.1

package secretstore

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"trstctl.com/trstctl/internal/auditsink"
)

// N0251: the denial audit payload stays valid JSON when the principal header holds a control character.
func TestN0251DenyAuditPayloadIsValidJSON(t *testing.T) {
	rec := &auditsink.Recorder{}
	a := &APIServer{audit: rec, tenantID: "t"}
	r := httptest.NewRequest("GET", "/v1/secret/a", nil)
	r.Header.Set("X-Principal", "p\x01q")
	a.deny(r, "no\x07")
	recs := rec.Records()
	if len(recs) != 1 || !json.Valid(recs[0].Data) {
		t.Fatalf("records = %+v", recs)
	}
}
