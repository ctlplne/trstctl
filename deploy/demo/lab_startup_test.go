// SPDX-License-Identifier: BUSL-1.1

package demo

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// The launcher bypasses Compose dependencies. On first use the person needs
// the seed's organization marker and the seed needs the person's access key.
// Exercise both launcher paths with recorded commands and no running services.
func TestPartnerLabStartsPersonBesideSeed(t *testing.T) {
	const recorder = `#!/bin/sh
printf '%s\n' "$*" >> "$CALLS"
case "$*" in
  "volume ls "*) if [ "$CASE" = retained ]; then echo saved; fi ;;
  "compose "*" run --rm -T --no-deps --pull never trstctl license install-id") echo tci-0000000000000000000000000000000f ;;
  "compose "*" ps -a -q lab-init") echo init ;;
  "wait init") echo 0 ;;
  "compose "*" ps -q trstctl") echo control ;;
  "inspect -f {{.State.Running}} control") echo true ;;
  "inspect -f {{len .NetworkSettings.Networks}} control") echo 1 ;;
  "port control 8443") echo 127.0.0.1:9443 ;;
  "compose "*" up -d --no-deps demo-person") if [ "$CASE" = failed ]; then exit 19; fi ;;
esac
`
	for _, scenario := range []string{"fresh", "retained", "failed"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			for name, script := range map[string]string{"docker": recorder, "curl": "#!/bin/sh\nexit 0\n", "lsof": "#!/bin/sh\nexit 0\n"} {
				if err := root.WriteFile(name, []byte(script), 0o500); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", "lab/run.sh")
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "CASE=" + scenario, "CALLS=" + filepath.Join(dir, "calls"),
				"TRSTCTL_LAB_PROJECT=lab-person-test", "TRSTCTL_LAB_BUILD_COMMIT=test", "TRSTCTL_LAB_BUILD_DATE=test",
				"TRSTCTL_LAB_RUN_JOURNEYS=0", "TRSTCTL_LAB_RUN_DOD=0"}
			output, runErr := cmd.CombinedOutput()
			raw, err := root.ReadFile("calls")
			if err != nil {
				t.Fatal(err)
			}
			calls := string(raw)
			const seed = " run --rm --no-deps demo-seed\n"
			if scenario == "failed" {
				if runErr == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 19 || strings.Contains(calls, seed) {
					t.Fatalf("person startup failure did not stop seeding: %v %s", runErr, output)
				}
				return
			}
			if runErr != nil {
				t.Fatalf("launcher: %v %s", runErr, output)
			}
			if strings.Contains(calls, "trstctl license install-id") != (scenario == "retained") {
				t.Fatal("wrong installation recovery path")
			}
			if err := requireSourceOrder(calls, []string{"port control 8443\n", " up -d --no-deps demo-oidc\n", " oidc-loopback ", " up -d --no-deps demo-person\n", seed, " run --rm --no-deps lab-bootstrap\n"}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The webhook only publishes TXT records inside the lab. Both trstctl's
// propagation check and Pebble must ask the DNS server that can see them.
func TestPartnerLabValidationResolver(t *testing.T) {
	const setting = "TRSTCTL_PROTOCOLS_ACME_VALIDATION_RESOLVER"
	const resolver = "pebble-challtestsrv:8053"
	lab := parseComposeAt(t, "lab", "docker-compose.yml")
	if !slices.Contains(lab.Services["pebble"].Command, resolver) {
		t.Fatal("Pebble must use the lab challenge server")
	}
	getenv := func(key string) string {
		if key == setting {
			value, _ := lab.Services["trstctl"].Environment[key].(string)
			return value
		}
		return ""
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		t.Fatal(err)
	}
	validation := cfg.Protocols.ACMEValidation
	if validation.Resolver != resolver || len(validation.PrivateCIDRs) != 0 {
		t.Fatalf("lab validation DNS must match Pebble without opening private networks, got %+v", validation)
	}
	for name, svc := range parseCompose(t).Services {
		if _, ok := svc.Environment[setting]; ok {
			t.Fatalf("ordinary demo service %s must not inherit lab validation DNS", name)
		}
	}
}

func TestPartnerLabCertificateRule(t *testing.T) {
	lab := parseComposeAt(t, "lab", "docker-compose.yml")
	if !slices.Contains(lab.Services["lab-runner"].Volumes, "./lab/retained-binding.mjs:/lab/retained-binding.mjs:ro") {
		t.Fatal("lab runner needs the binding and certificate rule checks")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--test", "lab/retained-binding.test.mjs")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("lab certificate rules: %v\n%s", err, out)
	}
}
