// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// The control plane only carries a signing request to the tenant's approver
// and brings back the answer. The request it hands over must be the one the
// tenant-side tool parses, and a refusal must come back as the tenant's
// reason, not as an approval.
func TestTenantApprovalCommandCarriesTheRequestAndTheAnswer(t *testing.T) {
	dir := t.TempDir()
	seen := filepath.Join(dir, "request.json")
	approval := bytes.Repeat([]byte{0x5A}, 90)
	script := filepath.Join(dir, "ask-tenant.sh")
	body := "#!/bin/sh\ncat >" + seen + "\nprintf '%s\\n' '" + base64.StdEncoding.EncodeToString(approval) + "'\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	message := []byte("the content to be signed")
	digest, err := crypto.Digest(crypto.SHA256, message)
	if err != nil {
		t.Fatal(err)
	}
	const tenant = "7c1f0a52-3b1e-4f0e-9a51-3f6d2c8e4b10"
	intent := crypto.SignIntent{KeyHandle: "tenant-ca", Purpose: int32(signing.PurposeCASign), Hash: crypto.SHA256, Digest: digest, Message: message,
		Approval: crypto.SignApproval{Principal: "operator@msp.example.test", OperationID: "op-1"}}

	got, err := newTenantApprovalCommand(script).ApproveTenantSign(tenant, intent)
	if err != nil {
		t.Fatalf("ApproveTenantSign: %v", err)
	}
	if !bytes.Equal(got, approval) {
		t.Fatal("the command's approval did not come back unchanged")
	}
	request, err := os.ReadFile(seen) // #nosec G304 -- test tempdir path (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	gotTenant, parsed, err := crypto.ParseTenantSignRequest(request)
	if err != nil {
		t.Fatalf("the tenant-side parser refused the request: %v", err)
	}
	if gotTenant != tenant || parsed.KeyHandle != "tenant-ca" || !bytes.Equal(parsed.Digest, digest) || !bytes.Equal(parsed.Message, message) ||
		parsed.Approval.Principal != "operator@msp.example.test" || parsed.Approval.OperationID != "op-1" {
		t.Fatalf("request reached the tenant as %q %+v", gotTenant, parsed)
	}

	refuse := filepath.Join(dir, "refuse.sh")
	if err := os.WriteFile(refuse, []byte("#!/bin/sh\ncat >/dev/null\necho 'names login.bank.example.test, which the policy does not allow' >&2\nexit 1\n"), 0o700); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	if _, err := newTenantApprovalCommand(refuse).ApproveTenantSign(tenant, intent); err == nil || !strings.Contains(err.Error(), "the policy does not allow") {
		t.Fatalf("refusal: err = %v, want the tenant's reason", err)
	}
	silent := filepath.Join(dir, "silent.sh")
	if err := os.WriteFile(silent, []byte("#!/bin/sh\ncat >/dev/null\n"), 0o700); err != nil { // #nosec G306 -- fixture file in a test tempdir; the mode is part of the fixture (CWE-276)
		t.Fatal(err)
	}
	if _, err := newTenantApprovalCommand(silent).ApproveTenantSign(tenant, intent); err == nil {
		t.Fatal("an empty answer was taken as an approval")
	}
}
