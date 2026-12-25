// SPDX-License-Identifier: BUSL-1.1

package stacksettings

import (
	"os"
	"path/filepath"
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
