// SPDX-License-Identifier: BUSL-1.1
package assessment

import "testing"

// N0130: a tenant-chosen ca_pem never anchors trust for the AWS public
// origins and needs the private-endpoint opt-in elsewhere.
func TestN0130TenantCAPEMRefused(t *testing.T) {
	const body = `"session_file_ref":"env:APPROVED","principals":[{"kind":"iam_user","name":"workload"}],"assessment":{"checks":[{"principal_arn":"arn:aws:iam::111122223333:user/workload","action":"s3:GetObject","resource":"arn:aws:s3:::owned/report","resource_account_id":"111122223333","context":{"complete":true}}]}`
	pem := `"ca_pem":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",`
	for name, raw := range map[string]string{
		"default endpoint":            `{` + pem + body + `}`,
		"opt-in but default endpoint": `{` + pem + `"allow_private_endpoint":true,` + body + `}`,
		"opt-in but aws endpoint":     `{` + pem + `"allow_private_endpoint":true,"endpoint":"https://iam.us-gov.amazonaws.com",` + body + `}`,
		"private endpoint no opt-in":  `{` + pem + `"endpoint":"https://iam.corp.example",` + body + `}`,
	} {
		if _, err := DecodeSource([]byte(raw)); err == nil {
			t.Fatalf("%s: ca_pem admitted", name)
		}
	}
}
