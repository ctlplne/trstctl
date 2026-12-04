// SPDX-License-Identifier: BUSL-1.1

package doctor

import (
	"bytes"
	"strings"
	"testing"
)

// N0127: DUR-2 reports lane families, not the per-session and per-member
// identifiers inside a lane name, and the terminal report prints no raw control
// characters.
func TestN0127StalledLaneReportsFamilyOnly(t *testing.T) {
	const member = "member-subject-n0127@example.test"
	systemExec(t, `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, effect_lane, created_at)
		VALUES ('3a0127aa-0000-4000-8000-000000000001', 'notify', '\x00', 'n0127-key',
		        'approval:emergency:session-n0127:approver:`+member+`', now() - interval '2 hours')`)
	t.Cleanup(func() { systemExec(t, `DELETE FROM outbox WHERE idempotency_key = 'n0127-key'`) })
	r, out, _ := runDoctor(t)
	p := probeByID(t, r, "DUR-2")
	if strings.Contains(p.Detail, member) || strings.Contains(p.Detail, "session-n0127") || strings.Contains(out, member) {
		t.Fatalf("DUR-2 leaked a lane identifier: %q", p.Detail)
	}
	if !strings.Contains(p.Detail, "approval") {
		t.Fatalf("DUR-2 did not name the lane family: %q", p.Detail)
	}
}

func TestN0127RenderedReportHasNoControlCharacters(t *testing.T) {
	var buf bytes.Buffer
	renderReport(&buf, Receipt{Probes: []Probe{{ID: "X-1", Group: "g", Status: StatusWarn, Detail: "bad \x1b[2J line\r\nspoof"}}})
	if strings.ContainsAny(buf.String(), "\x1b\r") || strings.Contains(buf.String(), "\nspoof") {
		t.Fatalf("report carries control characters: %q", buf.String())
	}
}
