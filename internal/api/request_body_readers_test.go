// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/inputtext"
)

// A field that stands twice in a request is refused, at any depth and in any letter case,
// before anything is made of it.
func TestARequestSaysEachFieldOnce(t *testing.T) {
	type nested struct {
		Operations map[string]string `json:"operations"`
		Spec       []struct {
			Days int `json:"days"`
		} `json:"spec"`
	}
	for _, body := range []string{
		`{"operations":{"enroll":"allow"},"operations":{"brand":"allow"}}`,
		`{"operations":{"enroll":"allow"},"Operations":{"brand":"allow"}}`,
		`{"operations":{"enroll":"allow","enroll":"deny"}}`,
		`{"spec":[{"days":1,"DAYS":2}]}`,
		`{"spec":[{"days":1,"d\u0061ys":2}]}`,
	} {
		var into nested
		err := decodeJSON(httptest.NewRequest("POST", "/", strings.NewReader(body)), &into)
		if err == nil || !strings.Contains(err.Error(), "twice") {
			t.Errorf("%s = %v", body, err)
		}
	}
	// Names that are the sender's own may differ in letter case, and only there.
	for body, into := range map[string]any{
		`{"values":{"path":"a","PATH":"b"}}`:                     &secretImportRequest{},
		`{"data":{"user":"a","User":"b"}}`:                       &vaultKVWriteRequest{},
		`{"items":[{"requestObject":{"labels":{"a":1,"A":2}}}]}`: &kubernetesAuditEventList{},
	} {
		if err := oneSpelling(into, []byte(body)); err != nil {
			t.Errorf("%s = %v", body, err)
		}
		if err := oneSpelling(into, []byte(strings.Replace(body, `{`, `{"x":1,"x":2,`, 1))); !errors.Is(err, inputtext.ErrSecondSpelling) {
			t.Errorf("a field twice beside %s = %v", body, err)
		}
	}
}

// Every place that reads a request body says how it refuses a field that stands twice. A new
// one fails here until it has said so.
func TestEveryReaderOfARequestBodyRefusesASecondField(t *testing.T) {
	const once, notJSON = "checks each field once", "reads no JSON of its own"
	readers := map[string]string{
		"../api/api.go":                               once,    // the issuer and the profile of a route's scope; decodeJSON reads the body again
		"../api/json_decode.go":                       once,    // decodeJSON
		"../api/licensed_route_seam.go":               notJSON, // requires nonempty bytes, then the same mutation recorder and decodeJSON
		"../api/mutation.go":                          notJSON, // the digest that a key is bound to
		"../api/signin_body.go":                       once,
		"../api/vault_compat.go":                      once, // decodeVendorJSON
		"../api/vault_compat_dynamic.go":              once,
		"../api/vault_compat_kv_extra.go":             once,
		"../api/vault_compat_wrapping.go":             once,
		"../api/secret_scan_hooks.go":                 once,
		"../api/cbom_import.go":                       once,
		"../api/service_account_rotation_manifest.go": once,    // its own decoder, which refuses a second field
		"../api/ssh_workflow.go":                      notJSON, // a binary revocation list
		"../api/pki_secret_recovery.go":               notJSON, // PEM
		"../server/factory_est.go":                    notJSON, // a certificate request
		"../server/slack_app.go":                      once,
		"../../ee/provider/handler.go":                once, // serveIdempotentMutation reads every change first
		"../../ee/provider/uncertain_deliveries.go":   once, // behind serveIdempotentMutation
		"../../ee/provider/scim.go":                   once,
		"../../ee/enterpriseauth/scim_handler.go":     once,
		"../estate/api.go":                            once,
		"../api/access.go":                            once,    // only asks whether there is a body for decodeJSON
		"../api/agents.go":                            once,    // the same
		"../api/migration.go":                         once,    // the same
		"../api/connectors_lifecycle.go":              once,    // decodeJSON
		"../api/application_catalog_review.go":        once,    // decodeJSON
		"../api/cbom.go":                              once,    // decodeJSON
		"../api/mcp_secret_review.go":                 once,    // puts back what decodeJSON reads
		"../api/ownership_import.go":                  notJSON, // CSV
		"../api/auth.go":                              notJSON, // a form or a SAML answer
		"../api/token_introspection.go":               notJSON, // a form
		"../server/protocol_ssh.go":                   once,
		"../server/revocation.go":                     notJSON, // OCSP
		"../server/token_exchange.go":                 notJSON, // a form
		"../protocols/acme/acme.go":                   once,    // jose.ParseACMEJWS
		"../protocols/cmp/cmp.go":                     notJSON,
		"../protocols/scep/scep.go":                   notJSON,
		"../protocols/est/est.go":                     notJSON,
		"../../ee/enterpriseauth/signin_saml.go":      notJSON,
		"../../ee/provider/oidc_logout.go":            notJSON, // a form
		"../../ee/provider/saml_authenticator.go":     notJSON,
	}
	if _, err := os.Stat("../../ee"); err != nil {
		t.Log("a copy without ee/: the paid readers are not checked here")
	}
	reads := regexp.MustCompile(`\br\.Body\b`)
	for _, pattern := range []string{"../api/*.go", "../server/*.go", "../protocols/*/*.go", "../estate/*.go", "../cmdbsync/*.go", "../adcsforests/*.go", "../../ee/*/*.go"} {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			source, err := os.ReadFile(file) // #nosec G304 -- this repository's own sources
			if err != nil {
				t.Fatal(err)
			}
			if reads.Match(source) && readers[file] == "" {
				t.Errorf("%s reads a request body: say how it refuses a field that stands twice", file)
			}
		}
	}
}
