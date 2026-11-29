// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/discovery/netscan"
)

// Part 4: the relay forwards what its scanner observed on the served chain,
// as hashes and check codes, beside the leaf's metadata.
func TestRelayScanSinkCarriesTheKeyObservation(t *testing.T) {
	var sink relayScanSink
	spki := strings.Repeat("a", 64)
	issuerSPKI := strings.Repeat("c", 64)
	issuerCert := strings.Repeat("d", 64)
	fingerprint := strings.Repeat("e", 64)
	keys := netscan.KeyObservation{SPKISHA256: spki, AuthorityKeyID: "bb", ChainSPKISHA256: []string{issuerSPKI}, ChainCertSHA256: []string{issuerCert}, WeakKeyChecks: []string{"key_size"}}
	if err := sink.Record(context.Background(), netscan.Found{Address: "10.0.0.1:443", Cert: certinfo.Info{SHA256Fingerprint: fingerprint, Subject: "CN=x"}, Keys: keys}); err != nil {
		t.Fatal(err)
	}
	f := sink.findings[0]
	if f.SPKISHA256 != spki || f.AuthorityKeyID != "bb" || f.ChainSPKISHA256[0] != issuerSPKI || f.ChainCertSHA256[0] != issuerCert || f.WeakKeyChecks[0] != "key_size" || f.Fingerprint != fingerprint {
		t.Fatalf("finding = %+v", f)
	}
}
