// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"strings"
	"testing"
	"time"
)

func TestKubernetesIssuerConfigFailsBeforeAgentBootstrap(t *testing.T) {
	if err := (k8sOptions{signerURL: "https://trstctl.example.test/issue"}).validateIssuerConfig(); err == nil || !strings.Contains(err.Error(), "require --cert-manager-controller") {
		t.Fatalf("orphan signer flags did not fail closed: %v", err)
	}
	valid := k8sOptions{
		controller: true, signerURL: "https://trstctl.example.test/api/v1/ca/authorities/ca/issue",
		signerTokenFile: t.TempDir() + "/token", reconcileEvery: 30 * time.Second,
	}
	if err := valid.validateIssuerConfig(); err != nil {
		t.Fatalf("valid operator configuration rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*k8sOptions)
		want string
	}{
		{name: "conflicting-signing-modes", edit: func(k *k8sOptions) { k.issuer = "trstctl" }, want: "cannot combine"},
		{name: "missing-url", edit: func(k *k8sOptions) { k.signerURL = "" }, want: "--bridge-signer-url"},
		{name: "missing-token", edit: func(k *k8sOptions) { k.signerTokenFile = "" }, want: "--bridge-signer-token-file"},
		{name: "insecure-url", edit: func(k *k8sOptions) { k.signerURL = "http://trstctl.example.test/issue" }, want: "must be HTTPS"},
		{name: "url-credential", edit: func(k *k8sOptions) { k.signerURL = "https://user:pass@trstctl.example.test/issue" }, want: "without credentials"},
		{name: "zero-interval", edit: func(k *k8sOptions) { k.reconcileEvery = 0 }, want: "must be positive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			options := valid
			tc.edit(&options)
			if err := options.validateIssuerConfig(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("configuration error %v, want %q", err, tc.want)
			}
		})
	}
}

// C0048: the approver is refused without a requester list, and the list
// without the approver.
func TestCSRApproverNeedsARequesterListC0048(t *testing.T) {
	base := k8sOptions{controller: true, signerURL: "https://trstctl.example.test/issue", signerTokenFile: "/tok", reconcileEvery: time.Second, csrApprover: true}
	if err := base.validateIssuerConfig(); err == nil || !strings.Contains(err.Error(), "--k8s-csr-approver-requesters") {
		t.Fatalf("approver without requesters: %v", err)
	}
	base.csrApproverRequesters = []string{"group:platform"}
	if err := base.validateIssuerConfig(); err != nil {
		t.Fatalf("approver with requesters: %v", err)
	}
	base.csrApprover = false
	if err := base.validateIssuerConfig(); err == nil || !strings.Contains(err.Error(), "requires --k8s-csr-approver") {
		t.Fatalf("requesters without approver: %v", err)
	}
}

func TestTheSignerTokensEndIsLoggedOnceADay(t *testing.T) {
	var log strings.Builder
	notice := signerTokenEndNotice("/run/token", &log)
	end := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	notice(end)
	notice(end)
	if got := log.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "/run/token ends 2027-03-01T12:00:00Z") {
		t.Fatalf("log = %q, want one line with the file and the end", got)
	}
}
