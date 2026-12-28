// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"slices"
	"testing"
)

// An installed service has to run with everything that the person who installed
// it gave, the upgrade settings among them.
func TestServiceKeepsEveryGivenFlag(t *testing.T) {
	args := serviceArguments(agentOptions{enrollURL: "https://cp", caBundle: "ca.pem", serverAddr: "cp:9443", commonName: "w1"})
	args = withGivenFlags(args, [][2]string{
		{"service", "install"}, {"bootstrap-token", "secret"}, {"enroll-url", "https://cp"},
		{"upgrade-dir", `C:\up`}, {"upgrade-consent-file", `C:\up.conf`}, {"upgrade-publisher-key", `C:\p.pub`},
		{"self-upgrade", "true"}, {"inventory-cert-roots", `C:\certs`},
	})
	for _, want := range []string{`--upgrade-dir=C:\up`, `--upgrade-consent-file=C:\up.conf`, `--upgrade-publisher-key=C:\p.pub`,
		"--self-upgrade=true", `--inventory-cert-roots=C:\certs`, "--service=run"} {
		if !slices.Contains(args, want) {
			t.Errorf("service arguments miss %s: %v", want, args)
		}
	}
	for _, a := range args {
		if a == "--service=install" || a == "--bootstrap-token=secret" || a == "--enroll-url=https://cp" {
			t.Errorf("service arguments carry %s: %v", a, args)
		}
	}
}

func TestRunsAsServiceReadsEveryFlagForm(t *testing.T) {
	for _, args := range [][]string{{"--service=run"}, {"--service", "run"}, {"-service=run", "--key", "k"}} {
		if !runsAsService(args) {
			t.Errorf("%v is a service's command line", args)
		}
	}
	if runsAsService([]string{"--service=install"}) || runsAsService(nil) {
		t.Error("an installation or a console run was taken for the service")
	}
	if got := argumentValue([]string{"--key", `C:\k`, "--name=a"}, "key", "agent.key"); got != `C:\k` {
		t.Errorf("key = %q", got)
	}
}
