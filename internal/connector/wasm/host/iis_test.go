// SPDX-License-Identifier: BUSL-1.1

package host_test

import (
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/iis/iistest"
	"trstctl.com/trstctl/internal/connector/wasm/host"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// File and import errors can be returned after the host performed the action.
// The site must keep its old binding while staging secrets may still exist.
type interruptedImport struct {
	*iistest.Server
	failAt       string
	cleaned      []string
	bindAttempts int
}

func (s *interruptedImport) WriteFile(path string, data []byte) error {
	if len(data) == 0 {
		s.cleaned = append(s.cleaned, path)
		if strings.HasSuffix(path, s.failAt) || s.failAt == "import and cleanup" {
			return errors.New("cleanup refused")
		}
	}
	if err := s.Server.WriteFile(path, data); err != nil {
		return err
	}
	if len(data) > 0 && strings.HasPrefix(s.failAt, "stage ") && strings.HasSuffix(path, strings.TrimPrefix(s.failAt, "stage ")) {
		return errors.New("stage response lost")
	}
	return nil
}

func (s *interruptedImport) Exec(name string, args []string) error {
	if name == "netsh" {
		s.bindAttempts++
	}
	if name == "powershell" && s.failAt == "import and cleanup" {
		return errors.New("import refused")
	}
	return s.Server.Exec(name, args)
}

func TestIISRequiresClearedImportFilesBeforeBinding(t *testing.T) {
	rt, err := host.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cert, key := testCredential(t)
	defer secret.Wipe(key)
	direct, bound := build(t, rt, "iis")
	for mode, c := range map[string]connector.Connector{"native": direct, "embedded": bound} {
		for _, tc := range []struct {
			failAt   string
			attempts int
			reasons  []string
		}{
			{".pfx", 2, []string{"clear staged PFX"}},
			{".pw", 2, []string{"clear staged password"}},
			{"import and cleanup", 2, []string{"import refused", "clear staged PFX", "clear staged password"}},
			{"stage .pfx", 1, []string{"stage response lost"}},
			{"stage .pw", 2, []string{"stage response lost"}},
		} {
			t.Run(mode+"/"+tc.failAt, func(t *testing.T) {
				const addr = "0.0.0.0:443"
				ops := &interruptedImport{Server: iistest.New(), failAt: tc.failAt}
				if err := ops.Server.Exec("netsh", []string{"http", "add", "sslcert", "ipport=" + addr, "certhash=prior"}); err != nil {
					t.Fatal(err)
				}
				_, err := connector.Run(t.Context(), c, ops, connector.NewDeployment("listener", cert, key))
				if err == nil {
					t.Error("deployment reported success despite incomplete cleanup")
				}
				if got, ok := ops.Binding(addr); !ok || got != "prior" || ops.bindAttempts != 0 {
					t.Errorf("old binding changed or attempted, attempts=%d", ops.bindAttempts)
				}
				if len(ops.cleaned) != tc.attempts || tc.attempts == 2 && ops.cleaned[0] == ops.cleaned[1] {
					t.Errorf("cleanup attempts = %d, want %d distinct files", len(ops.cleaned), tc.attempts)
				}
				for _, reason := range tc.reasons {
					if err != nil && !strings.Contains(err.Error(), reason) {
						t.Errorf("missing %q in %v", reason, err)
					}
				}
				if strings.HasPrefix(tc.failAt, "stage ") {
					for _, data := range ops.Files() {
						if len(data) != 0 {
							t.Error("staging error left a populated file")
						}
					}
				}
			})
		}
	}
}
