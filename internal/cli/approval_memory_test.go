// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"net/url"
	"testing"
	"time"
)

// Keep finding a pending approval after an upgrade. The cache IDs come from
// the original v1 encoder, including its trailing separator for an empty body.
func TestApprovalMemoryReadsV1Keys(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		id   string
	}{
		{"empty", nil, "64709d5d5b126fa88ce6730caed33da496ceae21712af3055db9c9180c118a39"},
		{"json", []byte("{\"reason\": \"CHG 24\"}\n"), "838549eab9d65027fca8cdbe557fec9d4318747491bdf3d8f58ebd04633fca95"},
		{"binary", []byte{0xff, 0, 0x80, '\n'}, "7637baecc38d55a090e1906f6167d9863a359190bc7d7adcc7d5668e02b3eaae"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := Env{ConfigDir: t.TempDir()}
			query := url.Values{"z": {"first", "second"}, "a": {"a + b"}}
			open := func(body []byte) *approvalMemory {
				return openApprovalMemory(env, "https://control.example", "tenant-a", "POST",
					"/api/v1/commands", query, body, "application/octet-stream")
			}
			body := bytes.Clone(tc.body)
			m := open(body)
			if m.id != tc.id {
				t.Fatalf("v1 approval cache ID changed to %s", m.id)
			}
			if !bytes.Equal(body, tc.body) {
				t.Fatal("approval lookup modified the request before sending it")
			}
			if err := m.save(map[string]approvalMemoryEntry{tc.id: {Key: "pending", At: time.Now()}}); err != nil {
				t.Fatal(err)
			}
			if key, ok := m.recall(); !ok || key != "pending" {
				t.Fatal("lost the pending v1 approval")
			}
			if _, ok := open(append(body, ' ')).recall(); ok {
				t.Fatal("changed body reused the pending approval")
			}
		})
	}
}

func BenchmarkApprovalMemoryLargeBody(b *testing.B) {
	env := Env{ConfigDir: b.TempDir()}
	body := make([]byte, 1<<20)
	b.ReportAllocs()
	for b.Loop() {
		openApprovalMemory(env, "https://control.example", "tenant-a", "POST",
			"/api/v1/commands", nil, body, "application/octet-stream")
	}
}
