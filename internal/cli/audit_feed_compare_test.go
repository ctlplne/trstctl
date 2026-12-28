// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/eventspec"
)

// A protected record stands at the collector in two forms: the signed one, and a readable copy
// for the people there. The comparison must find a change of the open fields in either form, and
// must not say "nothing is changed" about what it cannot compare.
func TestTheReadableCopyAtTheCollectorIsComparedOrNamed(t *testing.T) {
	record := audit.Record{Sequence: 7, ID: "e7", Type: "tenant.member.upserted", TenantID: "t", Hash: "h7",
		Time: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
		Data: json.RawMessage(`{"format":"trstctl.protected-audit-source/v1","sealed":"c2VhbGVk"}`)}
	details := []auditsink.ReadableEvent{{Sequence: 7, ID: "e7", Data: json.RawMessage(`{"subject":"mallory","roles":["admin"]}`),
		Actor: &eventspec.Actor{Subject: "root"}}}
	for _, provider := range []string{auditsink.ProviderSplunkHEC, auditsink.ProviderSentinel, auditsink.ProviderSyslog, auditsink.ProviderElastic} {
		var sent bytes.Buffer
		if err := auditsink.WriteCollectorBatchWithReadable(&sent, auditsink.FeedBatch{Provider: provider, BatchID: "b", EndSequence: 7,
			ChainHead: "h7", Records: []audit.Record{record}}, details); err != nil {
			t.Fatal(err)
		}
		// What people read of the type stands before the signed one; in Elastic that is a field of its own.
		typeOfTheCopy := "the type in the readable copy"
		if provider == auditsink.ProviderElastic {
			typeOfTheCopy = "event.action"
		}
		changed := func(from, to string) string {
			if !strings.Contains(sent.String(), from) {
				t.Fatalf("%s: %q is not in %s", provider, from, sent.String())
			}
			return strings.Replace(sent.String(), from, to, 1)
		}
		for name, tc := range map[string]struct {
			received string
			finding  string
		}{
			"as sent":            {sent.String(), ""},
			"type of the copy":   {changed("tenant.member.upserted", "tenant.member.viewed"), typeOfTheCopy},
			"person of the copy": {changed("mallory", "anna"), ""},
			"field twice":        {changed(`"sequence":7`, `"sequence":7,"sequence":7`), "stands twice"},
		} {
			if provider == auditsink.ProviderSentinel && name == "field twice" {
				tc.received = changed(`"Sequence":7`, `"Sequence":7,"Sequence":7`)
			}
			report := compareFeedCopy([]audit.Record{record}, readFeedCopy([]byte(tc.received)))
			var out bytes.Buffer
			report.write(&out)
			if found := strings.Join(report.findings, "\n"); (tc.finding == "") != (found == "") || !strings.Contains(found, tc.finding) {
				t.Errorf("%s, %s: findings %q, want %q", provider, name, found, tc.finding)
			}
			if !strings.Contains(out.String(), "1 record(s) carry a readable copy") || strings.Contains(out.String(), "nothing is missing, doubled or changed") {
				t.Errorf("%s, %s: the report does not say what it could not compare:\n%s", provider, name, out.String())
			}
		}
	}
}

// What an Elastic search answers is compared as it was saved, without a tool in between.
func TestAnElasticSearchAnswerIsComparedAsSaved(t *testing.T) {
	record := audit.Record{Sequence: 3, ID: "e3", Type: "certificate.issued", TenantID: "t", Hash: "h3",
		Time: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC), Data: json.RawMessage(`{"serial":"01"}`)}
	var sent bytes.Buffer
	if err := auditsink.WriteCollectorBatch(&sent, auditsink.FeedBatch{Provider: auditsink.ProviderElastic, BatchID: "b", EndSequence: 3,
		ChainHead: "h3", Records: []audit.Record{record}}); err != nil {
		t.Fatal(err)
	}
	document := strings.Split(sent.String(), "\n")[1]
	for changed, want := range map[string]string{document: "", strings.Replace(document, `"@timestamp":"2026`, `"@timestamp":"2025`, 1): "@timestamp"} {
		answer := `{"took":1,"hits":{"total":{"value":1},"hits":[{"_index":"audit","_id":"e3","_source":` + changed + `}]}}`
		report := compareFeedCopy([]audit.Record{record}, readFeedCopy([]byte(answer)))
		if found := strings.Join(report.findings, "\n"); report.compared != 1 || (want == "") != (found == "") || !strings.Contains(found, want) {
			t.Errorf("compared %d, findings %q, want %q", report.compared, found, want)
		}
	}
}
