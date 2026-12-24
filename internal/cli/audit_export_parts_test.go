// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditanchor"
	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// splitExportServer answers audit export the way the API does: a bundle of at
// most two records signs fine, a larger one is refused with 413.
type splitExportServer struct {
	signer  *jose.SigningKey
	records []auditchain.Record
}

func (s splitExportServer) part(after uint64, limit int) []byte {
	var selected []auditchain.Record
	for _, r := range s.records {
		if r.Sequence > after && len(selected) < limit {
			selected = append(selected, r)
		}
	}
	// The unfiltered chain: a part's seed is the head before its first record.
	var seed string
	for _, r := range s.records {
		if len(selected) > 0 && r.Sequence == selected[0].Sequence {
			break
		}
		seed = r.Hash
	}
	head := seed
	if len(selected) > 0 {
		head = selected[len(selected)-1].Hash
	}
	bundle := audit.Bundle{
		TenantID: "t1", GeneratedAt: time.Now().UTC(), Query: audit.Query{TenantID: "t1", AfterSequence: after, Limit: limit},
		Records: selected, Count: len(selected), PrevHash: seed, ChainHead: head,
	}
	payload, _ := json.Marshal(bundle)
	signed, _ := s.signer.SignArtifact(jose.ArtifactAuditExport, payload)
	raw, _ := json.Marshal(auditanchor.NewEvidenceEnvelope(signed, head, auditanchor.Anchor{Kind: auditanchor.KindNone, ChainHead: head}, nil, nil))
	return raw
}

func newSplitExportServer(t *testing.T) (splitExportServer, string) {
	t.Helper()
	signer, err := jose.GenerateRSASigningKey("split-export")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	var records []auditchain.Record
	for i := 1; i <= 7; i++ {
		records = append(records, auditchain.Record{Sequence: uint64(i), ID: "r" + strconv.Itoa(i), Type: "certificate.issued", TenantID: "t1", Time: at.Add(time.Duration(i) * time.Second)})
	}
	auditchain.Seal(records)
	jwks, err := signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(t.TempDir(), "audit.jwks.json")
	if err := os.WriteFile(keys, jwks, 0o600); err != nil {
		t.Fatal(err)
	}
	return splitExportServer{signer: signer, records: records}, keys
}

func TestAuditExportWritesNumberedPartsWhenTooLargeAndVerifyJoinsThem(t *testing.T) {
	t.Parallel()
	fake, keys := newSplitExportServer(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit == 0 || limit > 3 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = w.Write([]byte(`{"code":"audit_export_too_large"}`))
			return
		}
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		_, _ = w.Write(fake.part(after, limit))
	}))
	t.Cleanup(server.Close)
	base := filepath.Join(t.TempDir(), "export")
	var stdout, stderr bytes.Buffer
	code := cli.Run(t.Context(), []string{"audit", "export", "--out", base}, cli.Env{Server: server.URL, HTTPClient: server.Client()}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	parts, _ := filepath.Glob(base + ".part-*.json")
	if len(parts) != 3 {
		t.Fatalf("parts = %v, stderr=%q", parts, stderr.String())
	}
	verify := func(paths ...string) (int, string, string) {
		args := []string{"audit", "verify", "--audit-jwks", keys}
		for _, p := range paths {
			args = append(args, "--artifact", p)
		}
		var out, errs bytes.Buffer
		code := cli.Run(t.Context(), args, cli.Env{}, strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}
	if code, out, errs := verify(parts...); code != 0 || !strings.Contains(out, `"complete": true`) || !strings.Contains(out, `"record_count": 7`) || !strings.Contains(errs, "3 signed parts verified") {
		t.Fatalf("verify exit=%d out=%s err=%s", code, out, errs)
	}
	if code, _, errs := verify(parts[0], parts[2]); code == 0 || !strings.Contains(errs, "a part is missing between") {
		t.Fatalf("missing middle part: exit=%d err=%s", code, errs)
	}
	if code, _, errs := verify(parts[0], parts[1]); code == 0 || !strings.Contains(errs, "the final part is missing") {
		t.Fatalf("missing last part: exit=%d err=%s", code, errs)
	}
}
