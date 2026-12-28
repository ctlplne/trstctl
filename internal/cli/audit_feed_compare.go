// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// audit feeds compare lays what a collector received beside a signed export of the log. Both
// are read on this machine.

const (
	auditFeedCompareLimit = 512 << 20
	auditFeedTrailerType  = "trstctl.audit.chain_trailer"
)

func auditFeedCompareUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli audit feeds compare --received <file> --export <file> --audit-jwks <file>")
	_, _ = fmt.Fprintln(w, "\nCompares the records a collector received from an audit feed with a signed export from 'audit export'")
	_, _ = fmt.Fprintln(w, "and names what is missing, doubled or changed. --received is the collector's own copy: syslog messages,")
	_, _ = fmt.Fprintln(w, "Splunk or Elastic documents, or Sentinel arrays, as they arrived. Repeat --export for the parts of a split")
	_, _ = fmt.Fprintln(w, "export. The exit status is 0 only when nothing differs. Nothing is sent anywhere.")
	_, _ = fmt.Fprintln(w, "\nExample: trstctl-cli audit feeds compare --received siem.log --export audit.json --audit-jwks audit.jwks.json")
}

func runAuditFeedCompare(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("trstctl-cli audit feeds compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	received := fs.String("received", "", "the collector's copy of the records, or - for stdin")
	var exports auditArtifactFlag
	fs.Var(&exports, "export", "a signed export from 'audit export'; repeat it for the parts of a split export")
	jwksFile := fs.String("audit-jwks", "", "the audit evidence public JWK set, pinned separately")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *received == "" || *jwksFile == "" || len(exports) == 0 || len(fs.Args()) != 0 {
		_, _ = fmt.Fprintln(stderr, "error: --received, --export and --audit-jwks are required")
		return 2
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	jwks, err := readAuditVerifyFile(*jwksFile, auditVerifyTrustFileLimit)
	if err != nil {
		return fail(fmt.Errorf("read audit JWK set: %w", err))
	}
	keys, err := jose.ParseJWKSet(jwks)
	if err != nil {
		return fail(fmt.Errorf("parse audit JWK set: %w", err))
	}
	var records []audit.Record
	for _, path := range exports {
		raw, err := readAuditVerifyFile(path, auditanchor.MaxArtifactBytes)
		if err != nil {
			return fail(fmt.Errorf("read export: %w", err))
		}
		bundle, err := auditanchor.SignedRecords(raw, keys)
		if err != nil {
			return fail(fmt.Errorf("verify export %s: %w", path, err))
		}
		records = append(records, bundle.Records...)
	}
	copyBytes, err := readAuditVerifyInput(*received, stdin, auditFeedCompareLimit)
	if err != nil {
		return fail(fmt.Errorf("read received records: %w", err))
	}
	got := readFeedCopy(copyBytes)
	if len(got.records) == 0 {
		return fail(errors.New("the received file holds no audit record"))
	}
	report := compareFeedCopy(records, got)
	report.write(stdout)
	if len(report.findings) > 0 {
		return 1
	}
	return 0
}

// feedCopyRecord is one record as a collector holds it.
type feedCopyRecord struct {
	sequence                  uint64
	id, kind, at, actor, hash string
	roles                     []string
	data                      json.RawMessage
}

type feedCopyBatch struct {
	PrevHash  string `json:"prev_hash"`
	ChainHead string `json:"chain_head"`
	After     uint64 `json:"after_sequence"`
	End       uint64 `json:"end_sequence"`
}

type feedCopy struct {
	records []feedCopyRecord
	batches []feedCopyBatch
}

// readFeedCopy takes every record and batch trailer out of the collector's copy, whatever
// stands around the JSON values: a syslog header, a byte count, a bulk action line.
func readFeedCopy(data []byte) feedCopy {
	var out feedCopy
	for len(data) > 0 {
		start := bytes.IndexAny(data, "{[")
		if start < 0 {
			break
		}
		data = data[start:]
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			data = data[1:]
			continue
		}
		out.take(value)
		data = data[decoder.InputOffset():]
	}
	return out
}

func (c *feedCopy) take(value any) {
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			c.take(item)
		}
	case map[string]any:
		// Elastic keeps the record under "trstctl", Splunk under "event".
		for _, wrapper := range []string{"trstctl", "event"} {
			if inner, ok := v[wrapper].(map[string]any); ok && inner["type"] != nil {
				c.take(inner)
				return
			}
		}
		c.takeRecord(v)
	}
}

func (c *feedCopy) takeRecord(v map[string]any) {
	field := func(names ...string) any {
		for _, name := range names {
			if value, ok := v[name]; ok {
				return value
			}
		}
		return nil
	}
	text := func(names ...string) string {
		s, _ := field(names...).(string)
		return s
	}
	kind := text("type", "EventType")
	if kind == auditFeedTrailerType {
		var batch feedCopyBatch
		if raw, err := json.Marshal(field("data", "Data")); err == nil && json.Unmarshal(raw, &batch) == nil {
			c.batches = append(c.batches, batch)
		}
		return
	}
	// A protected record carries the signed form beside the readable one; the export holds
	// the signed form.
	if signed, ok := field("signed_record", "SignedRecord").(map[string]any); ok {
		c.takeRecord(signed)
		return
	}
	record := feedCopyRecord{id: text("id", "RecordId"), kind: kind, at: text("time", "TimeGenerated"),
		actor: text("actor_subject", "ActorSubject"), hash: text("chain_hash", "ChainHash", "hash")}
	number, ok := field("sequence", "Sequence").(json.Number)
	if !ok || record.id == "" || kind == "" {
		return
	}
	sequence, err := number.Int64()
	if err != nil || sequence <= 0 {
		return
	}
	record.sequence = uint64(sequence)
	switch roles := field("actor_roles", "ActorRoles").(type) {
	case string:
		record.roles = strings.Fields(roles)
	case []any:
		for _, role := range roles {
			record.roles = append(record.roles, fmt.Sprint(role))
		}
	}
	if actor, ok := v["actor"].(map[string]any); ok {
		record.actor, _ = actor["subject"].(string)
		roles, _ := actor["roles"].([]any)
		for _, role := range roles {
			record.roles = append(record.roles, fmt.Sprint(role))
		}
	}
	if data := field("data", "Data"); data != nil {
		record.data, _ = json.Marshal(data)
	}
	c.records = append(c.records, record)
}

// differs names the fields in which a received record is not the exported one.
func (r feedCopyRecord) differs(want audit.Record) []string {
	var out []string
	if r.id != want.ID {
		out = append(out, "id")
	}
	if r.kind != want.Type {
		out = append(out, "type")
	}
	if at, err := time.Parse(time.RFC3339Nano, r.at); err != nil || !at.Equal(want.Time) {
		out = append(out, "time")
	}
	actor, roles := "", []string(nil)
	if want.Actor != nil {
		actor, roles = want.Actor.Subject, want.Actor.Roles
	}
	if r.actor != actor || strings.Join(r.roles, " ") != strings.Join(roles, " ") {
		out = append(out, "actor")
	}
	if !sameJSON(r.data, want.Data) {
		out = append(out, "data")
	}
	return out
}

func sameJSON(a, b []byte) bool {
	read := func(data []byte) any {
		var value any
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if decoder.Decode(&value) != nil {
			return nil
		}
		return value
	}
	return reflect.DeepEqual(read(a), read(b))
}

type feedComparison struct {
	compared, ownRecords int
	first, last          uint64
	findings, notes      []string
}

func compareFeedCopy(exported []audit.Record, got feedCopy) feedComparison {
	var out feedComparison
	want := map[uint64]audit.Record{}
	erasure := false
	for _, record := range exported {
		want[record.Sequence] = record
		erasure = erasure || record.Type == "privacy.subject.erased"
		if out.first == 0 || record.Sequence < out.first {
			out.first = record.Sequence
		}
		out.last = max(out.last, record.Sequence)
	}
	say := func(format string, args ...any) { out.findings = append(out.findings, fmt.Sprintf(format, args...)) }
	seen := map[uint64]feedCopyRecord{}
	doubled := map[uint64]int{}
	var newest uint64
	var rehashed []uint64
	for _, record := range got.records {
		if record.sequence < out.first || record.sequence > out.last {
			continue
		}
		newest = max(newest, record.sequence)
		if before, ok := seen[record.sequence]; ok {
			if reflect.DeepEqual(before, record) {
				doubled[record.sequence]++
				continue
			}
			say("changed: record %d arrived twice with different content", record.sequence)
			continue
		}
		seen[record.sequence] = record
		expected, ok := want[record.sequence]
		if !ok {
			say("changed: record %d (%s) is not in the export", record.sequence, record.kind)
			continue
		}
		out.compared++
		switch fields := record.differs(expected); {
		case len(fields) > 0:
			say("changed: record %d (%s): %s differs from the export", record.sequence, expected.Type, strings.Join(fields, ", "))
		case record.hash != expected.Hash:
			rehashed = append(rehashed, record.sequence)
		}
	}
	for sequence, times := range doubled {
		say("doubled: record %d arrived %d times", sequence, times+1)
	}
	var waiting []uint64
	for sequence, record := range want {
		if _, ok := seen[sequence]; ok {
			continue
		}
		switch {
		case ownFeedRecord(record.Type):
			out.ownRecords++
		case sequence > newest:
			waiting = append(waiting, sequence)
		default:
			say("missing: record %d (%s) never arrived", sequence, record.Type)
		}
	}
	// An erasure rewrites earlier records, and with them every later hash of the log.
	if len(rehashed) > 0 {
		sort.Slice(rehashed, func(i, j int) bool { return rehashed[i] < rehashed[j] })
		line := fmt.Sprintf("%d record(s) from %d on have the same content and another hash", len(rehashed), rehashed[0])
		if erasure {
			out.notes = append(out.notes, line+": the export holds an erasure, which rewrites the hashes of the log after the records it changed")
		} else {
			say("changed: %s", line)
		}
	}
	batches := append([]feedCopyBatch(nil), got.batches...)
	sort.Slice(batches, func(i, j int) bool { return batches[i].After < batches[j].After })
	for i := 1; i < len(batches); i++ {
		before, next := batches[i-1], batches[i]
		if next.After > before.End && before.End != 0 && next.After >= out.first && before.End <= out.last {
			say("missing: a batch after record %d and up to %d never arrived", before.End, next.After)
		} else if next.After == before.End && next.PrevHash != before.ChainHead && !erasure {
			say("changed: the batch after record %d does not continue the chain of the batch before it", next.After)
		}
	}
	if len(waiting) > 0 {
		sort.Slice(waiting, func(i, j int) bool { return waiting[i] < waiting[j] })
		out.notes = append(out.notes, fmt.Sprintf("%d record(s) of the export, from %d on, are newer than anything received; a later delivery can still bring them",
			len(waiting), waiting[0]))
	}
	sort.Strings(out.findings)
	return out
}

func ownFeedRecord(kind string) bool {
	for _, prefix := range audit.FeedProgressTypePrefixes() {
		if strings.HasPrefix(kind, prefix) {
			return true
		}
	}
	return false
}

func (r feedComparison) write(w io.Writer) {
	_, _ = fmt.Fprintf(w, "compared %d received record(s) with the signed export of records %d to %d\n", r.compared, r.first, r.last)
	_, _ = fmt.Fprintf(w, "  %d record(s) of the export are the feed's own delivery records, which a feed does not send\n", r.ownRecords)
	for _, line := range r.notes {
		_, _ = fmt.Fprintf(w, "  note: %s\n", line)
	}
	for _, line := range r.findings {
		_, _ = fmt.Fprintf(w, "  %s\n", line)
	}
	if len(r.findings) == 0 {
		_, _ = fmt.Fprintln(w, "nothing is missing, doubled or changed")
	}
}
