// SPDX-License-Identifier: BUSL-1.1

package stacksettings

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func hostJobsConfig(dir string) *config.Config {
	cfg := &config.Config{}
	cfg.CA.CertFile = filepath.Join(dir, "ca", "issuing-ca.crt")
	cfg.AgentChannel.Enabled = true
	cfg.AgentChannel.ClaimableJobKinds = []string{"discovery.run", "endpoint.renew"}
	cfg.CA.PublicationBaseURL = "http://127.0.0.1:63103"
	return cfg
}

// A restored stack that starts without the old compose override must say what is missing.
func TestRestoredStackNamesWhatItLacks(t *testing.T) {
	dir := t.TempDir()
	old := Capture(hostJobsConfig(dir))

	bare := &config.Config{}
	bare.CA.CertFile = filepath.Join(dir, "ca", "issuing-ca.crt")
	bare.AgentChannel.Enabled = true
	bare.AgentChannel.ClaimableJobKinds = []string{"discovery.run"}
	if err := Write(filepath.Join(dir, "ca", RestoredFileName), old); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	Record(bare, func(msg string) { warnings = append(warnings, msg) }, func(msg string, err error) { t.Fatalf("%s: %v", msg, err) })
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{"endpoint.renew", "http://127.0.0.1:63103", "TRSTCTL_CA_PUBLICATION_BASE_URL"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings lack %q:\n%s", want, joined)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ca", RestoredFileName)); !os.IsNotExist(err) {
		t.Errorf("the restored record stayed after it was compared: %v", err)
	}
	if _, ok, err := Read(filepath.Join(dir, "ca", FileName)); err != nil || !ok {
		t.Errorf("the settings of this start were not recorded: %v %v", ok, err)
	}

	warnings = nil
	if err := Write(filepath.Join(dir, "ca", RestoredFileName), old); err != nil {
		t.Fatal(err)
	}
	Record(hostJobsConfig(dir), func(msg string) { warnings = append(warnings, msg) }, func(string, error) {})
	if len(warnings) != 0 {
		t.Errorf("a stack with the same settings warned: %v", warnings)
	}
}

// Every variable that a message tells a person to set is one that the control plane reads.
func TestMessagesNameSettingsThatExist(t *testing.T) {
	full := Snapshot{AgentJobKinds: []string{"endpoint.renew"}, AgentChannelPublicAddr: "a:1", CAPublicationBaseURL: "http://a", CAHierarchyRevocationURL: "http://b",
		CRLDistributionPoints: []string{"http://c"}, OCSPServers: []string{"http://d"}, NotBeforeSkew: "30s"}
	source, err := os.ReadFile(filepath.Join("..", "config", "config.go"))
	if err != nil {
		t.Fatal(err)
	}
	lines := append(full.Missing(Snapshot{}), full.Summary()...)
	if len(lines) < 7 {
		t.Fatalf("only %d messages for seven settings: %q", len(lines), lines)
	}
	for _, name := range regexp.MustCompile(`TRSTCTL_[A-Z_]+`).FindAllString(strings.Join(lines, " "), -1) {
		if !strings.Contains(string(source), `"`+name+`"`) {
			t.Errorf("a message names %s, which no setting has", name)
		}
	}
}
