// SPDX-License-Identifier: BUSL-1.1

package events

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// N0191: recovery must verify the frozen source against the signed continuity
// report. A source that changed after the report was signed fails Open instead
// of being scrubbed unverified.
func TestN0191RecoveryRejectsTamperedFrozenSource(t *testing.T) {
	ctx := context.Background()
	cfg := config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()}
	log, err := openRewriteLog(t, cfg)
	if err != nil {
		t.Fatalf("Open embedded: %v", err)
	}
	if _, err := log.Append(ctx, Event{
		ID: "target", Type: "fixture.opaque.rewrite",
		TenantID: "11111111-1111-1111-1111-111111111111",
		Data:     []byte(`{"opaque":"deployment-ciphertext"}`),
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	log.rewriteTestHook = func(phase rewritePhase) error {
		if phase == rewritePhaseActivated {
			return errRewriteTestCrash
		}
		return nil
	}
	_, err = log.RewriteTenantData(ctx, "11111111-1111-1111-1111-111111111111",
		func(_ string, _ int, data []byte) ([]byte, bool, error) {
			return bytes.ReplaceAll(data, []byte("deployment"), []byte("tenant")), true, nil
		},
		rewriteProofOptions(t)...,
	)
	if !errors.Is(err, errRewriteTestCrash) {
		t.Fatalf("RewriteTenantData error = %v, want activated crash", err)
	}
	_, target, err := log.resolveActiveStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	info, err := log.infoForStream(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	report, err := rewriteReportFromMetadata(info.Config.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	// The frozen source must be handed to the history walk, not shadowed away.
	source, err := log.recoveredRewriteSource(ctx, report)
	if err != nil || source == nil {
		t.Fatalf("recoveredRewriteSource = %v, %v; want the frozen source", source, err)
	}
	report.SourceConfigDigest = "tampered"
	if _, err := log.recoveredRewriteSource(ctx, report); err == nil {
		t.Fatal("a source whose config differs from the signed report was accepted")
	}
	report.SourceStream = "no-such-source"
	if gone, err := log.recoveredRewriteSource(ctx, report); err != nil || gone != nil {
		t.Fatalf("a deleted source = %v, %v; want nil, nil", gone, err)
	}
	_ = log.Close()
}
