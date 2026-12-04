// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/awssignin"
)

// C0239: an STS response's issued secret key and session token never reach a
// recording, whole or cut off by the bounded head, in XML or JSON.
func TestC0239RecordedSTSResponseCarriesNoIssuedCredential(t *testing.T) {
	injected := awssignin.Credentials{AccessKeyID: []byte("AKIAINJECTEDKEY0001"), SecretAccessKey: []byte("injected-secret-key-value"), SessionToken: []byte("injected-session-token-value")}
	for name, body := range map[string]string{
		"xml":          `<AssumeRoleResponse><Credentials><AccessKeyId>ASIANEW</AccessKeyId><SecretAccessKey>NEWSECRETVALUE123</SecretAccessKey><SessionToken>NEWTOKENVALUE456</SessionToken></Credentials></AssumeRoleResponse>`,
		"xml cut off":  `<Credentials><SecretAccessKey>NEWSECRETVALUE123`,
		"json":         `{"Credentials":{"SecretAccessKey":"NEWSECRETVALUE123","SessionToken":"NEWTOKENVALUE456"}}`,
		"json cut off": `{"Credentials":{"SessionToken":"NEWTOKENVALUE456`,
	} {
		got := string(maskAWSHead(injected, []byte(body), len(body)))
		if strings.Contains(got, "NEWSECRET") || strings.Contains(got, "NEWTOKEN") {
			t.Fatalf("%s: recorded head carries an issued credential: %q", name, got)
		}
		if !strings.Contains(got, "[masked:credential]") {
			t.Fatalf("%s: nothing was masked: %q", name, got)
		}
	}
	if got := string(maskAWSHead(injected, []byte("<GetCallerIdentityResponse><Account>1</Account></GetCallerIdentityResponse>"), 70)); !strings.Contains(got, "<Account>1</Account>") {
		t.Fatalf("an ordinary response was altered: %q", got)
	}
}
