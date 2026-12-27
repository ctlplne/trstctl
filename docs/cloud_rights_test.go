// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tables of Azure and Google rights have to name what each call needs. Each file lists
// the rights of its calls and how many places build a request, so that a new call fails
// this test until the tables name its right.
func TestAzureAndGoogleRightsTablesNameEveryCall(t *testing.T) {
	page, err := os.ReadFile("features/deployment-connectors.md")
	if err != nil {
		t.Fatal(err)
	}
	const vault, google = "Microsoft.KeyVault/vaults/", "secretmanager."
	for file, want := range map[string]struct {
		requests int
		rights   []string
	}{
		"../internal/connector/azurekv/azurekv.go": {4, []string{vault + "certificates/read", vault + "certificates/import/action", vault + "secrets/getSecret/action"}},
		"../internal/connector/gcpcm/gcpcm.go": {5, []string{"certificatemanager.certs.get", "certificatemanager.certs.list", "certificatemanager.certs.create",
			"certificatemanager.certs.update", "certificatemanager.operations.get", "certificatemanager.certmapentries.update"}},
		"../internal/secretsync/cloud_scoped.go": {2, []string{vault + "secrets/readMetadata/action", vault + "secrets/getSecret/action", vault + "secrets/delete",
			google + "secrets.list", google + "versions.access", google + "secrets.delete"}},
		"../internal/discovery/cloudkeys/gcpsakeys/gcpsakeys.go": {1, []string{"iam.serviceAccounts.list", "iam.serviceAccountKeys.list",
			"policyanalyzer.serviceAccountKeyLastAuthenticationActivities.query"}},
		"../internal/discovery/cloudkeys/azureappsecrets/azureappsecrets.go": {1, []string{"Application.Read.All", "AuditLog.Read.All"}},
	} {
		source, err := os.ReadFile(filepath.FromSlash(file))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(source), "http.NewRequestWithContext("); got != want.requests {
			t.Errorf("%s builds %d requests, this test knows %d: name the right of the new call", file, got, want.requests)
		}
		for _, right := range want.rights {
			if !strings.Contains(string(page), "`"+right+"`") {
				t.Errorf("%s needs %s, which the rights tables do not name", file, right)
			}
		}
	}
	for _, right := range []string{vault + "secrets/setSecret/action", google + "versions.add", google + "secrets.create"} {
		if !strings.Contains(string(page), "`"+right+"`") {
			t.Errorf("delivery needs %s, which the rights tables do not name", right)
		}
	}
}
