// SPDX-License-Identifier: BUSL-1.1

package retirement

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/eventspec"
)

func TestRequestedLegacyEventBytesAndDecodeAreUnchanged(t *testing.T) {
	legacy := validRequested() // LedgerPosition 41, no TenantPosition
	ev, err := EncodeRequested(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if ev.SchemaVersion != SchemaV1 || !bytes.Contains(ev.Data, []byte(`"ledger_position":41`)) ||
		bytes.Contains(ev.Data, []byte("tenant_position")) {
		t.Fatalf("legacy event: schema %d data %s", ev.SchemaVersion, ev.Data)
	}
	// ledger_position keeps its place in the encoding, so retained bytes and
	// the command identity derived from them do not move.
	if i, j := bytes.Index(ev.Data, []byte(`"final_epoch"`)), bytes.Index(ev.Data, []byte(`"ledger_position"`)); i < 0 || j <= i ||
		bytes.Index(ev.Data, []byte(`"required_set"`)) < j {
		t.Fatalf("legacy field order changed: %s", ev.Data)
	}
	decoded, err := DecodeRequested(ev)
	if err != nil || decoded.LedgerPosition != 41 || decoded.TenantPosition != 0 {
		t.Fatalf("legacy decode: %+v %v", decoded, err)
	}
	again, err := EncodeRequested(decoded)
	if err != nil || !bytes.Equal(again.Data, ev.Data) {
		t.Fatalf("legacy event does not re-encode identically: %v", err)
	}
}

func TestRequestedTenantFrameBindsSchemaToFrame(t *testing.T) {
	v := validRequested()
	v.LedgerPosition, v.TenantPosition = 0, 12
	ev, err := EncodeRequested(v)
	if err != nil {
		t.Fatal(err)
	}
	if ev.SchemaVersion != SchemaV2 || bytes.Contains(ev.Data, []byte("ledger_position")) ||
		!bytes.Contains(ev.Data, []byte(`"tenant_position":12`)) {
		t.Fatalf("tenant-frame event: schema %d data %s", ev.SchemaVersion, ev.Data)
	}
	if got, err := DecodeRequested(ev); err != nil || got.TenantPosition != 12 {
		t.Fatalf("tenant-frame decode: %+v %v", got, err)
	}
	// An event cannot pick its own interpretation: the version and the frame
	// must agree in both directions, and unknown versions are refused.
	wrongVersion := ev
	wrongVersion.SchemaVersion = SchemaV1
	if _, err := DecodeRequested(wrongVersion); err == nil {
		t.Fatal("a tenant-position payload decoded as schema 1")
	}
	legacy, _ := EncodeRequested(validRequested())
	legacy.SchemaVersion = SchemaV2
	if _, err := DecodeRequested(legacy); err == nil {
		t.Fatal("a ledger-position payload decoded as schema 2")
	}
	unknown := ev
	unknown.SchemaVersion = 3
	if _, err := DecodeRequested(unknown); err == nil {
		t.Fatal("an unknown schema version decoded")
	}
	both := validRequested()
	both.TenantPosition = 12
	if _, err := EncodeRequested(both); err == nil {
		t.Fatal("a command naming both frames was encoded")
	}
	// Distinct frames are distinct commands.
	if CommandEventID(v) == CommandEventID(validRequested()) {
		t.Fatal("tenant-frame and legacy commands share an identity")
	}
}

func TestRefusedFramesMirrorRequested(t *testing.T) {
	legacy := RefusedV1{TenantID: "t", KeyID: "k", CommandEventID: "c", FinalEpoch: 2, LedgerPosition: 9, RefusalRecord: []byte("r")}
	ev, err := EncodeRefused(legacy)
	if err != nil || ev.SchemaVersion != SchemaV1 || strings.Contains(string(ev.Data), "tenant_position") {
		t.Fatalf("legacy refusal: %+v %v", ev, err)
	}
	if got, err := DecodeRefused(ev); err != nil || got.LedgerPosition != 9 {
		t.Fatalf("legacy refusal decode: %+v %v", got, err)
	}
	tenant := RefusedV1{TenantID: "t", KeyID: "k", CommandEventID: "c", FinalEpoch: 2, TenantPosition: 5, RefusalRecord: []byte("r")}
	ev, err = EncodeRefused(tenant)
	if err != nil || ev.SchemaVersion != SchemaV2 || strings.Contains(string(ev.Data), "ledger_position") {
		t.Fatalf("tenant refusal: %+v %v", ev, err)
	}
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(ev.Data, &probe); err != nil || probe["tenant_position"] == nil {
		t.Fatalf("tenant refusal payload: %s", ev.Data)
	}
	if _, err := DecodeRefused(eventspec.Event{Type: ev.Type, TenantID: ev.TenantID, SchemaVersion: SchemaV1, Data: ev.Data}); err == nil {
		t.Fatal("tenant refusal decoded as schema 1")
	}
}

func TestCompletionDigestTenantIgnoresStreamPositions(t *testing.T) {
	mk := func(seqs ...uint64) []eventspec.Event {
		out := make([]eventspec.Event, len(seqs))
		for i, s := range seqs {
			out[i] = eventspec.Event{ID: "e", Type: "dependency.released", TenantID: "t", Sequence: s, SchemaVersion: 1, Data: []byte(`{"i":` + string(rune('0'+i)) + `}`)}
		}
		return out
	}
	quiet, busy := mk(1, 2, 3), mk(900, 40000, 7000001)
	if !bytes.Equal(CompletionDigestTenant(quiet, "dependency.released"), CompletionDigestTenant(busy, "dependency.released")) {
		t.Fatal("tenant-frame completion digest depends on stream positions")
	}
	if bytes.Equal(CompletionDigest(quiet, "dependency.released"), CompletionDigest(busy, "dependency.released")) {
		t.Fatal("legacy completion digest unexpectedly ignores positions; the contrast test is meaningless")
	}
}
