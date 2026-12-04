// SPDX-License-Identifier: BUSL-1.1

package ctmonitor_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/ctlog"
	"trstctl.com/trstctl/internal/crypto/ctlog/ctlogtest"
	"trstctl.com/trstctl/internal/discovery/ctmonitor"
	"trstctl.com/trstctl/internal/netsec"
)

// N0166: a wildcard certificate for the parent covers a watched hostname one
// label below it.
func TestN0166WildcardCoversWatchedHostname(t *testing.T) {
	for _, tc := range []struct {
		cert, watched string
		want          bool
	}{
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "example.com.evil.net", false},
		{"*.example.com", "badexample.com", false},
		{"api.example.com", "api.example.com", true},
	} {
		if got := ctmonitor.DomainMatch(tc.cert, tc.watched); got != tc.want {
			t.Errorf("DomainMatch(%q, %q) = %v, want %v", tc.cert, tc.watched, got, tc.want)
		}
	}
}

// N0164: one entry the parser cannot read does not fail the batch.
func TestN0164UnparseableEntryIsPassedOver(t *testing.T) {
	der, _, err := ctlogtest.IssueCert("ok", "ok.example.com")
	if err != nil {
		t.Fatal(err)
	}
	body := ctlogtest.GetEntriesBody(ctlogtest.LogEntry{LeafInput: []byte{1, 2, 3}}, ctlogtest.X509Entry(der))
	entries, err := ctlog.ParseEntriesWindow(10, body, 2)
	if err != nil || len(entries) != 2 || !entries[0].Unparsed || entries[0].Index != 10 || entries[1].Unparsed || entries[1].Index != 11 {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	if _, err := ctlog.ParseEntries(10, body); err == nil {
		t.Fatal("the strict parser accepted a bad entry")
	}
}

// N0167: a log that returns more entries than the window asked for is refused
// before any of them is decoded.
func TestN0167EntriesBeyondTheWindowAreRefused(t *testing.T) {
	der, _, err := ctlogtest.IssueCert("ok", "ok.example.com")
	if err != nil {
		t.Fatal(err)
	}
	e := ctlogtest.X509Entry(der)
	if _, err := ctlog.ParseEntriesWindow(0, ctlogtest.GetEntriesBody(e, e, e), 2); err == nil {
		t.Fatal("three entries were accepted for a window of two")
	}
}

// M0046: a failed fetch names a closed reason, not the transport's text (no
// resolved address, no port).
func TestM0046FetchFailureIsAClosedReason(t *testing.T) {
	srv := ctlogtest.NewServer()
	url := srv.URL()
	srv.Close()
	f := ctmonitor.NewHTTPFetcherWithClient(netsec.InsecureLoopbackClient(2 * time.Second))
	_, err := f.TreeSize(context.Background(), url)
	if err == nil || err.Error() != "ctmonitor: GET /ct/v1/get-sth: unreachable" {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatal("the error carries the address")
	}
}
