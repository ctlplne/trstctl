// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The table of AWS rights has to name every action that the code calls: a missing one is a
// run that fails in somebody's account.
func TestAWSRightsTableNamesEveryCall(t *testing.T) {
	page, err := os.ReadFile("features/deployment-connectors.md")
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]string{"CertificateManager": "acm", "secretsmanager": "secretsmanager"}
	named := regexp.MustCompile(`"(CertificateManager|secretsmanager)\.([A-Z][A-Za-z]+)"`)
	query := regexp.MustCompile(`"Action"(?:: \{|: |, )"([A-Z][A-Za-z]+)"`)
	bare := regexp.MustCompile(`(?:\.read|\.call)\(ctx, "([A-Z][A-Za-z]+)"`)
	for file, service := range map[string]string{
		"../internal/connector/acm/acm.go":                         "elasticloadbalancing",
		"../internal/discovery/cloudsecret/awssm/awssm.go":         "",
		"../internal/secretsync/pushers.go":                        "",
		"../internal/secretsync/secrets_manager_scoped.go":         "secretsmanager",
		"../internal/discovery/cloudkeys/awsiamkeys/awsiamkeys.go": "iam",
		"../internal/discovery/cloudkms/awskms/awskms.go":          "kms",
		"../internal/dynsecret/aws_honeytoken.go":                  "iam",
	} {
		source, err := os.ReadFile(filepath.FromSlash(file))
		if err != nil {
			t.Fatal(err)
		}
		var actions []string
		for _, m := range named.FindAllStringSubmatch(string(source), -1) {
			actions = append(actions, targets[m[1]]+":"+m[2])
		}
		if service != "" {
			for _, m := range append(query.FindAllStringSubmatch(string(source), -1), bare.FindAllStringSubmatch(string(source), -1)...) {
				actions = append(actions, service+":"+m[1])
			}
		}
		if len(actions) == 0 {
			t.Errorf("%s: no call found; this test reads it no longer", file)
		}
		for _, action := range actions {
			if !strings.Contains(string(page), "`"+action+"`") {
				t.Errorf("%s calls %s, which the table of AWS rights does not name", file, action)
			}
		}
	}
}
