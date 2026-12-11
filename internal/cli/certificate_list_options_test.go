// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cli"
)

func TestCertificateListSearchExpiryAndTable(t *testing.T) {
	var cap capture
	body := `{"items":[{"id":"leaf-id","subject":"CN=payments","status":"active","not_after":"2027-01-01T00:00:00Z","owner_id":"ops-team"}],"next_cursor":"page-two"}`
	srv := mockServer(t, 200, body, &cap)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client()}
	before := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	code, out, errs := run(t, []string{"certs", "list", "--q", "pay & roll", "--expiring-in", "30d", "--output", "table"}, env, "")
	if code != 0 {
		t.Fatalf("list exit %d: %s", code, errs)
	}
	query, err := url.ParseQuery(cap.Query)
	if err != nil {
		t.Fatal(err)
	}
	cutoff, err := time.Parse(time.RFC3339, query.Get("expiring_before"))
	if err != nil || cutoff.Before(before) || cutoff.After(time.Now().UTC().Add(30*24*time.Hour)) {
		t.Fatalf("invalid 30-day cutoff %q", query.Get("expiring_before"))
	}
	if query.Get("q") != "pay & roll" || len(query) != 2 || cap.Path != "/api/v1/certificates" {
		t.Fatalf("incorrect inventory request %s?%s", cap.Path, cap.Query)
	}
	for _, value := range []string{"leaf-id", "CN=payments", "active", "2027-01-01", "ops-team"} {
		if !strings.Contains(out, value) {
			t.Fatalf("table missing %q: %s", value, out)
		}
	}
	if !strings.Contains(errs, "page-two") || !strings.Contains(errs, cutoff.Format(time.RFC3339)) {
		t.Fatalf("continuation lacks the cursor and fixed cutoff: %s", errs)
	}
	code, out, errs = run(t, []string{"certificates", "list", "--q", "pay & roll", "--expiring-before", cutoff.Format(time.RFC3339), "--cursor", "page-two"}, env, "")
	if code != 0 || !strings.Contains(out, `"items"`) || !strings.Contains(cap.Query, "cursor=page-two") {
		t.Fatalf("JSON continuation %d: %s %s", code, out, errs)
	}
}

func TestCertificateListTablePreservesSingleRowsAndPendingRevocation(t *testing.T) {
	var cap capture
	body := `{"items":[{"id":"leaf","sans":["payments\nsecondary"],"revocation_pending":true}]}`
	srv := mockServer(t, 200, body, &cap)
	env := cli.Env{Server: srv.URL, HTTPClient: srv.Client()}
	code, out, errs := run(t, []string{"certificates", "list", "--output", "table"}, env, "")
	if code != 0 || strings.Count(out, "\n") != 2 || !strings.Contains(out, `payments\nsecondary`) || !strings.Contains(out, "revocation pending") {
		t.Fatalf("table exit %d: %q %s", code, out, errs)
	}
}

func TestCertificateListRejectsAmbiguousOptionsBeforeRequest(t *testing.T) {
	for _, flags := range [][]string{
		{"--expiring-in", "30"}, {"--expiring-in", "0d"}, {"--expiring-in", "-2d"},
		{"--expiring-in", "999999999999999999d"}, {"--expiring-in", "2d", "--expiring-before", "2027-01-01T00:00:00Z"},
		{"--output", "yaml"},
	} {
		var cap capture
		srv := mockServer(t, 200, `{"items":[]}`, &cap)
		code, _, msg := run(t, append([]string{"certificates", "list"}, flags...), cli.Env{Server: srv.URL, HTTPClient: srv.Client()}, "")
		if code != 2 || msg == "" || cap.Method != "" {
			t.Errorf("flags %v => exit %d, method %q, stderr %q", flags, code, cap.Method, msg)
		}
	}
}

func TestCertificateListAliasHelpAndEmptyTable(t *testing.T) {
	code, help, errs := run(t, []string{"certs", "list", "--help"}, cli.Env{}, "")
	if code != 0 || !strings.Contains(help, "--expiring-in") || !strings.Contains(help, "--output") {
		t.Fatalf("list help %d: %s %s", code, help, errs)
	}
	var cap capture
	srv := mockServer(t, 200, `{"items":[]}`, &cap)
	code, out, errs := run(t, []string{"certs", "list", "--output=table"}, cli.Env{Server: srv.URL, HTTPClient: srv.Client()}, "")
	if code != 0 || !strings.Contains(out, "No certificates") {
		t.Fatalf("empty table %d: %s %s", code, out, errs)
	}
}
