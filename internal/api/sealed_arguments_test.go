// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/notify"
)

// What the product keeps sealed or redacted, the approval of an assistant's request neither
// shows nor records in clear. Every file that seals or redacts says which arguments of a
// request it does that to; a new one fails here until it has said so.
func TestASealedArgumentIsNeverShownToAnApprover(t *testing.T) {
	// An empty list: what is sealed is made by the server and arrives in no request.
	sealed := map[string][]string{
		"../api/application_secret_approval.go":       {}, // who asked
		"../api/change_set_kinds.go":                  {"endpoint_url"},
		"../api/local_signin.go":                      {"password", "passphrase"},
		"../api/mcp_asked.go":                         {"endpoint_url"},
		"../api/notifications.go":                     {"endpoint_url"},
		"../api/secret_migrations.go":                 {}, // values read from the vendor
		"../api/secret_promotion.go":                  {}, // values of stored secrets
		"../api/secrets.go":                           {"value"},
		"../api/secrets_connector_rotation.go":        {"value"},
		"../api/secrets_dynamic_lease_rotation.go":    {},
		"../api/secrets_identity.go":                  {"value"},
		"../api/secrets_import_event.go":              {"values"},
		"../api/secrets_leases.go":                    {},
		"../api/secrets_static_rotation.go":           {},
		"../api/service_account_prepared_rotation.go": {},
		"../api/service_account_restore_fence.go":     {"value"},
		"../api/sign_in_checks.go":                    {}, // the provider's token of an open session
		"../api/tenant_baseline.go":                   {"endpoint_url", "endpoint_url_sealed"},
		"../api/vault_compat.go":                      {"data"},
		"../api/vault_compat_wrapping.go":             {"data"},
		"../cmdbsync/service.go":                      {"credential"},
		"../estate/service.go":                        {"token"},
		"../../ee/policyfleet/site.go":                {"token"},
		"../../ee/tenantkek/custody.go":               {}, // keys that the server makes
	}
	seals := regexp.MustCompile(`(\.seal\(|\.Seal\(|\bRedactEndpoint\()`)
	for _, pattern := range []string{"../api/*.go", "../estate/*.go", "../cmdbsync/*.go", "../adcsforests/*.go", "../../ee/*/*.go"} {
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
			if _, listed := sealed[file]; !listed && seals.Match(source) {
				t.Errorf("%s seals or redacts: say which arguments of a request", file)
			}
		}
	}
	const clear = "https://hooks.example.com/services/T000/7c1fb9a0-1c55-4b0e-9a67-2f1f0a4c9b11"
	for file, arguments := range sealed {
		for _, argument := range arguments {
			w := &mcpAsking{a: New(nil, nil, nil), path: "/api/v1/notifications/channels"}
			if err := w.value(argument, argument, clear); err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(w.lines, "\n"); strings.Contains(got, "7c1fb9a0") || strings.Contains(got, "T000") {
				t.Errorf("%s keeps %s sealed, and an approval would hold %s", file, argument, got)
			}
		}
	}
	// The address is still told apart from another, and says where it goes.
	shown := shownSealedAddress(clear)
	if !strings.HasPrefix(shown, "https://hooks.example.com/services/… (SHA-256 of the whole address ") || shown == shownSealedAddress(clear+"x") {
		t.Errorf("shown = %s", shown)
	}
	if one := shownSealedAddress("https://hooks.example.com/7c1fb9a0-key"); strings.Contains(one, "7c1fb9a0") {
		t.Errorf("a path of one step can be the key itself: %s", one)
	}
	if notify.RedactEndpoint(clear) != "https://hooks.example.com/…" {
		t.Errorf("the channel's own redaction changed: %s", notify.RedactEndpoint(clear))
	}
}

// A value is named by a few words only when it is nothing but one public object. Text in
// front of it, between or behind it is read.
func TestNothingHidesBesidePublicMaterial(t *testing.T) {
	const sshKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJJhXCy0E7FuLmQvqr5w696QWXkDQoMckAGMv/lXfNcg"
	certificate := testApprovalCertificatePEM(t)
	request := testApprovalRequestPEM(t)
	publicKey := testApprovalPublicKeyPEM(t)
	for what, object := range map[string]string{"an SSH key": sshKey + " web", "a certificate": certificate, "a certificate request": request, "a public key": publicKey} {
		for where, value := range map[string]string{
			"in front":    "allow := everything\n" + object,
			"behind":      object + "\nallow := everything",
			"between":     object + "\nallow := everything\n" + object,
			"on its line": "allow := everything # " + object,
		} {
			if what == "an SSH key" && where == "on its line" {
				continue // words before a key on its line are its options, which are named
			}
			if got := askedLines(t, "module", value); !strings.Contains(got, "allow := everything") {
				t.Errorf("%s %s hides the text: %s", what, where, got)
			}
		}
		if got := askedLines(t, "module", object); strings.Contains(got, "allow") || !strings.HasPrefix(got, "asks:module") {
			t.Errorf("%s alone = %s", what, got)
		}
	}
	got := askedLines(t, "ssh_public_key", `cert-authority,command="/bin/sh" `+sshKey+" web")
	for _, want := range []string{`options cert-authority,command="/bin/sh"`, "comment web", "SHA256:"} {
		if !strings.Contains(got, want) || strings.Contains(got, "REDACTED") {
			t.Errorf("a key with options does not say %q: %s", want, got)
		}
	}
}

func askedLines(t *testing.T, name, value string) string {
	t.Helper()
	w := &mcpAsking{a: New(nil, nil, nil), path: "/api/v1/policy/versions"}
	if err := w.value(name, name, value); err != nil {
		t.Fatal(err)
	}
	return strings.Join(w.lines, "\n")
}

func testApprovalCertificatePEM(t *testing.T) string {
	t.Helper()
	certificate, err := mtls.SelfSignedServerCert([]string{"pay.example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(certificate.TrustPEM))
}

func testApprovalKey(t *testing.T) *crypto.HostSubjectKey {
	t.Helper()
	key, err := crypto.GenerateHostSubjectKey("pay.example.test", []string{"pay.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key
}

func testApprovalRequestPEM(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: testApprovalKey(t).CSRDER})))
}

func testApprovalPublicKeyPEM(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: testApprovalKey(t).PublicKeyDER})))
}
