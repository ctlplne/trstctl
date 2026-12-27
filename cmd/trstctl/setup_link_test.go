// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/firstrun"
)

func setupLinkEnv(link string, extra map[string]string) func(string) string {
	return func(k string) string {
		if k == "TRSTCTL_SETUP_LINK_FILE" {
			return link
		}
		return extra[k]
	}
}

func TestSetupLinkPrintsClaimedExpiredAndMissingMessages(t *testing.T) {
	link := filepath.Join(t.TempDir(), "setup", "first-admin-link.txt")
	getenv := setupLinkEnv(link, nil)
	var out bytes.Buffer

	// Nothing written yet.
	if err := runSetupLinkAt(nil, getenv, &out, time.Now()); err == nil || !strings.Contains(err.Error(), "Restart the service to issue a new link") {
		t.Fatalf("missing link error = %v", err)
	}
	// A live link prints the URL, expiry and fingerprint.
	exp := time.Now().Add(30 * time.Minute)
	if err := firstrun.WriteLinkFile(link, firstrun.Link{URL: []byte("https://localhost:8443/setup#code=ABCD"), ExpiresAt: exp, Fingerprint: "cafe"}); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runSetupLinkAt(nil, getenv, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"https://localhost:8443/setup#code=ABCD", "Expires:", "cafe", "that is expected"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
	// Expired.
	err := runSetupLinkAt(nil, getenv, &out, exp.Add(time.Minute))
	if err == nil || !strings.Contains(err.Error(), "expired") || !strings.Contains(err.Error(), "Restart the service to issue a new one") {
		t.Fatalf("expired error = %v", err)
	}
	// Claimed.
	if err := firstrun.MarkClaimed(link); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runSetupLinkAt(nil, getenv, &out, time.Now()); err != nil || !strings.Contains(out.String(), "already set up") {
		t.Fatalf("claimed = %q %v", out.String(), err)
	}
	// First run off and extra arguments.
	if err := runSetupLinkAt(nil, setupLinkEnv(link, map[string]string{"TRSTCTL_SETUP_FIRST_RUN": "off"}), &out, time.Now()); err == nil || !strings.Contains(err.Error(), "off") {
		t.Fatalf("off = %v", err)
	}
	if err := runSetupLinkAt([]string{"x"}, getenv, &out, time.Now()); err == nil {
		t.Fatal("extra argument accepted")
	}
}

// With the operator's own certificate, the link does not call it self-signed.
func TestSetupLinkNamesTheOperatorsCertificateFile(t *testing.T) {
	link := filepath.Join(t.TempDir(), "setup", "first-admin-link.txt")
	if err := firstrun.WriteLinkFile(link, firstrun.Link{URL: []byte("https://localhost:8443/setup#code=ABCD"), ExpiresAt: time.Now().Add(time.Hour), Fingerprint: "cafe"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	getenv := setupLinkEnv(link, map[string]string{"TRSTCTL_SERVER_TLS_MODE": "file",
		"TRSTCTL_SERVER_TLS_CERT_FILE": "/etc/trstctl/tls.crt", "TRSTCTL_SERVER_TLS_KEY_FILE": "/etc/trstctl/tls.key"})
	if err := runSetupLinkAt(nil, getenv, &out, time.Now()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "self-signed") || !strings.Contains(out.String(), "server.tls.cert_file") {
		t.Fatalf("output:\n%s", out.String())
	}
}
