// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The decoder exposes public key fingerprints that were inside Base64 in the
// published receiver vector. Pin only the eight reviewed immutable locations.
func TestGitleaksHistoricalDelegationThumbprintPinsAreExact(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	ignore := readRepoFile(t, root, ".gitleaksignore")
	for _, fingerprint := range []string{
		"a56bd26affc5cdbd44808aabd2f6cfdb138d6b58:docs/examples/agent-delegation-vector.json:generic-api-key:11",
		"a56bd26affc5cdbd44808aabd2f6cfdb138d6b58:docs/examples/agent-delegation-vector.json:generic-api-key:12",
		"a56bd26affc5cdbd44808aabd2f6cfdb138d6b58:docs/examples/agent-delegation-vector.json:generic-api-key:85",
		"a56bd26affc5cdbd44808aabd2f6cfdb138d6b58:docs/examples/agent-delegation-vector.json:generic-api-key:86",
		"a56bd26affc5cdbd44808aabd2f6cfdb138d6b58:docs/examples/agent-delegation-vector.json:generic-api-key:98",
		"a56bd26affc5cdbd44808aabd2f6cfdb138d6b58:docs/examples/agent-delegation-vector.json:generic-api-key:99",
		"955fae58079022c714770ce3b8c5264f00607003:docs/examples/agent-delegation-vector.json:generic-api-key:11",
		"955fae58079022c714770ce3b8c5264f00607003:docs/examples/agent-delegation-vector.json:generic-api-key:12",
	} {
		if got := strings.Count(ignore, fingerprint); got != 1 {
			t.Errorf("historical public-key fingerprint %q occurs %d times, want once", fingerprint, got)
		}
	}
}

// Keep credential detection active in the exact document named by those pins,
// both as plain JSON and inside the wrapper the new scanner decodes by default.
func TestServedGitleaksScanDetectsPlantedSecretInDelegationVector(t *testing.T) {
	bin := pinnedGitleaks(t)
	root := filepath.Clean(filepath.Join("..", ".."))
	target := t.TempDir()
	if err := os.WriteFile(filepath.Join(target, ".gitleaks.toml"), []byte(readRepoFile(t, root, ".gitleaks.toml")), 0o600); err != nil {
		t.Fatal(err)
	}
	var vector map[string]json.RawMessage
	if err := json.Unmarshal([]byte(readRepoFile(t, root, "docs/examples/agent-delegation-vector.json")), &vector); err != nil {
		t.Fatal(err)
	}
	plantedPAT := strings.Join([]string{"ghp", "16C7e42F292c6912E7710c838347Ae178B4a"}, "_")
	plantedKey := strings.Replace(conformanceKeyPEM, conformanceKeyBody(), "Q"+conformanceKeyBody()[1:], 1)
	genericKey := strings.Join([]string{"q9BZ3sNfH72WmRa4", "T8VkP65cYxU1dLoE"}, "")
	set := func(name, value string) {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		vector[name] = raw
	}
	set("api_key", genericKey)
	set("github_token", plantedPAT)
	set("private_key", plantedKey)
	nested, err := json.Marshal(map[string]string{"api_key": genericKey})
	if err != nil {
		t.Fatal(err)
	}
	set("scan_control_encoded", base64.StdEncoding.EncodeToString(nested))
	raw, err := json.MarshalIndent(vector, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(target, "docs", "examples", "agent-delegation-vector.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	lines := map[string]int{}
	for i, line := range strings.Split(string(raw), "\n") {
		for _, name := range []string{"api_key", "github_token", "private_key", "scan_control_encoded"} {
			if strings.HasPrefix(strings.TrimSpace(line), `"`+name+`":`) {
				lines[name] = i + 1
			}
		}
	}
	report, err := (&GitleaksRunner{Binary: bin, AllowedRoots: []string{target}}).ScanWithOptions(context.Background(), target, ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for name, rule := range map[string]string{
		"api_key": "generic-api-key", "github_token": "github-pat",
		"private_key": "private-key", "scan_control_encoded": "generic-api-key",
	} {
		seen := false
		for _, finding := range report.Findings {
			if filepath.ToSlash(finding.File) == "docs/examples/agent-delegation-vector.json" && finding.Line == lines[name] && finding.RuleID == rule {
				seen = true
			}
		}
		if !seen {
			t.Errorf("the same vector path hid planted %s at line %d (%s)", name, lines[name], rule)
		}
	}
}
