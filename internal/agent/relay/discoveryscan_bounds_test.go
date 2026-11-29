// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery/mcpprobe"
	"trstctl.com/trstctl/internal/discovery/netscan"
)

func TestRelayScanSinkKeepsTLSMetadataWithinTheReportBound(t *testing.T) {
	sink := &relayScanSink{}
	err := sink.Record(t.Context(), netscan.Found{Address: "127.0.0.1:443", Cert: certinfo.Info{
		SHA256Fingerprint: "fingerprint", Subject: strings.Repeat("s", mcpprobe.MaxObservationTextBytes+1),
	}})
	if err == nil || len(sink.findings) != 0 {
		t.Fatalf("unbounded certificate metadata entered the report: findings=%d err=%v", len(sink.findings), err)
	}
}
