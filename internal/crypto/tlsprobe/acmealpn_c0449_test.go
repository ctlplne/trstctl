// SPDX-License-Identifier: BUSL-1.1

package tlsprobe

import (
	"context"
	"crypto/tls"
	"testing"
)

func TestC0449ACMEALPNCertificateChecks(t *testing.T) {
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i)
	}
	probe := func(t *testing.T, san string, critical bool) Result {
		t.Helper()
		addr, stop, err := NewACMEALPNTestServerFor(digest, san, critical)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		res, err := Probe(context.Background(), addr, WithALPN(ACMETLSALPNProto), WithServerName("example.test"))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	good := probe(t, "example.test", true)
	if got, err := good.CheckACMETLSALPN01("EXAMPLE.test"); err != nil || len(got) != 32 {
		t.Fatalf("conforming certificate rejected: %v", err)
	}
	if _, err := probe(t, "other.test", true).CheckACMETLSALPN01("example.test"); err == nil {
		t.Fatal("wrong SAN accepted")
	}
	if _, err := probe(t, "example.test", false).CheckACMETLSALPN01("example.test"); err == nil {
		t.Fatal("non-critical acmeIdentifier accepted")
	}
	old := good
	old.TLSVersion = tls.VersionTLS11
	if _, err := old.CheckACMETLSALPN01("example.test"); err == nil {
		t.Fatal("TLS 1.1 accepted")
	}
	if good.TLSVersion < tls.VersionTLS12 {
		t.Fatalf("probe negotiated %x", good.TLSVersion)
	}
	short := good
	short.NegotiatedProtocol = ""
	if _, err := short.CheckACMETLSALPN01("example.test"); err == nil {
		t.Fatal("missing ALPN accepted")
	}
}
