// SPDX-License-Identifier: BUSL-1.1

package helm

import (
	"os/exec"
	"strings"
	"testing"
)

func helmTemplate(t *testing.T, extra ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		t.Skip("helm is not installed")
	}
	args := append([]string{"template", "trstctl", "trstctl", "--namespace", "trstctl", "-f", "trstctl/values-evaluation.yaml"}, extra...)
	out, err := exec.Command("helm", args...).CombinedOutput() // #nosec G204 -- the chart test's own helm template invocation (CWE-78)
	return string(out), err
}

// A value of the wrong form stops the chart where it is rendered, with the correct form, instead of
// replacing a working pod with one that crashes.
func TestChartRefusesAPublicationAddressWithoutItsScheme(t *testing.T) {
	for _, bad := range []string{"pki.example.com", "ftp://pki.example.com", "http://pki.example.com/crl", "http://user@pki.example.com", "http://pki.example.com?x=1"} {
		out, err := helmTemplate(t, "--set", "publication.baseURL="+bad)
		if err == nil || !strings.Contains(out, "publication.baseURL") || !strings.Contains(out, "http://pki.example.com") {
			t.Errorf("publication.baseURL=%q was accepted or the refusal does not say the correct form: %v %s", bad, err, out)
		}
	}
	for _, good := range []string{"http://pki.example.com", "https://pki.example.com:8443", "http://trstctl.trstctl.svc"} {
		if out, err := helmTemplate(t, "--set", "publication.baseURL="+good); err != nil {
			t.Errorf("publication.baseURL=%q was refused: %s", good, out)
		}
	}
	if out, err := helmTemplate(t, "--set", "publication.http.servicePort=eighty"); err == nil || !strings.Contains(out, "servicePort") {
		t.Errorf("a service port that is no number was accepted: %v %s", err, out)
	}
}

// Before an upgrade replaces the working pod, a Job loads the new settings with the image's own
// checker. It runs for helm upgrade only, never for helm template, helm install or the output that
// is applied with kubectl, and it can be turned off.
func TestUpgradeChecksTheNewSettingsBeforeReplacingThePod(t *testing.T) {
	plain, err := helmTemplate(t)
	if err != nil || strings.Contains(plain, "preflight") {
		t.Fatalf("a plain render holds the preflight hook: %v", err)
	}
	upgrade, err := helmTemplate(t, "--is-upgrade", "--set", "publication.baseURL=http://pki.example.com")
	if err != nil {
		t.Fatal(err)
	}
	containsAll(t, "the upgrade render", upgrade,
		"kind: Job",
		"name: trstctl-preflight",
		"helm.sh/hook: pre-upgrade",
		`args: ["--check-settings"]`,
		"TRSTCTL_POSTGRES_DSN",
		"TRSTCTL_CA_PUBLICATION_BASE_URL: http://pki.example.com",
	)
	// The Job reads the new ConfigMap, not the one that the old pod runs on, and a network rule
	// that lets nothing in or out is there before its pod.
	hooks := func(render string) int { return strings.Count(render, "helm.sh/hook: pre-upgrade") }
	if !strings.Contains(upgrade, "name: trstctl-preflight\n") || hooks(upgrade) != 3 {
		t.Errorf("the hook is not a ConfigMap of the new settings, a network rule and a Job:\n%s", upgrade)
	}
	open, err := helmTemplate(t, "--is-upgrade", "--set", "networkPolicy.enabled=false")
	if err != nil || hooks(open) != 2 || strings.Contains(open, "kind: NetworkPolicy") {
		t.Errorf("without network rules the hook is not a ConfigMap and a Job (%v):\n%s", err, open)
	}
	off, err := helmTemplate(t, "--is-upgrade", "--set", "preflight.enabled=false")
	if err != nil || strings.Contains(off, "preflight") {
		t.Fatalf("preflight.enabled=false still renders the hook: %v", err)
	}
}

// The schema must accept every mode that the chart documents and its templates support: a mode
// that is missing from it turns a working installation into one that cannot be upgraded.
func TestSchemaAcceptsEveryDocumentedMode(t *testing.T) {
	for _, set := range [][]string{
		{"--set", "tls.mode=internal"},
		{"--set", "tls.mode=file", "--set", "tls.existingSecret=trstctl-tls"},
		{"--set", "tls.mode=disabled", "--set", "tls.allowPlaintextDev=true"},
		{"--set", "signer.mode=sidecar"},
		{"--set", "nats.identity=nkey"},
		{"--set", "nats.identity=credentials"},
		{"--set", "nats.identity=mtls"},
	} {
		if out, err := helmTemplate(t, set...); err != nil {
			t.Errorf("%v was refused: %s", set, out)
		}
	}
	if out, err := helmTemplate(t, "--set", "tls.mode=intrnal"); err == nil || !strings.Contains(out, "mode") {
		t.Errorf("a misspelled mode was accepted: %v %s", err, out)
	}
}
