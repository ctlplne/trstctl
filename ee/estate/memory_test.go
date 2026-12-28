// SPDX-License-Identifier: LicenseRef-trstctl-EE

package estate

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// peak runs do and returns the most heap in use while it ran, above what was in
// use before it.
func peak(do func()) uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	base, most := stats.HeapInuse, stats.HeapInuse
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				var now runtime.MemStats
				runtime.ReadMemStats(&now)
				most = max(most, now.HeapInuse)
			}
		}
	}()
	do()
	close(stop)
	<-done
	return most - base
}

// honest is the components of n certificates, as the free export writes them.
func honest(n int) []cbom.CycloneDXAssetJS {
	assets := make([]cbom.CycloneDXAsset, n)
	certificates := make([]cbom.CycloneDXCertificate, n)
	facts := cbom.AssetFacts{FirstSeen: time.Now(), LastObserved: time.Now(), ObservedBy: "network-scan", Evidence: cbom.EvidenceObserved,
		Owner: "platform-team", Application: "billing", BusinessUnit: "operations", Environment: "production", Status: "active",
		PublicKeyHash: strings.Repeat("e", 64)}
	for i := range n {
		fp := crypto.SHA256Hex([]byte(fmt.Sprint(i)))
		assets[i] = cbom.CycloneDXAsset{ID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Kind: "certificate-key",
			Location: fmt.Sprintf("service-%d.internal.example:443", i), Algorithm: "RSA", KeyBits: 2048, CertificateFingerprint: fp,
			Strength: "acceptable", QuantumVulnerable: true, MigrationTarget: "ML-DSA-65", Facts: facts}
		certificates[i] = cbom.CycloneDXCertificate{Fingerprint: fp, Subject: fmt.Sprintf("CN=service-%d.internal.example", i),
			Issuer: "CN=Example Corp Issuing CA 1", Serial: fp[:32], NotBefore: time.Now(), NotAfter: time.Now().AddDate(1, 0, 0),
			KeyRefs: []string{assets[i].ID}, Locations: []string{assets[i].Location}, Facts: facts}
	}
	return cbom.CycloneDXWith(assets, cbom.CycloneDXSupplement{Certificates: certificates}, cbom.CycloneDXMeta{}).Components
}

// Reading a hostile export takes a bounded amount of memory and ends in a
// refusal; reading 100,000 honest entries fits well inside the same bound.
func TestEstateReadingMemoryIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("reads large documents; skipped in -short")
	}
	if raceDetectorOn {
		t.Skip("the race detector's own memory and time are not the product's; make ee-test runs this without it")
	}
	key, err := jose.GenerateRSASigningKey("m")
	if err != nil {
		t.Fatal(err)
	}
	const allowed = 800 << 20
	read := func(name string, write func(p *packer) error, want string) {
		t.Helper()
		var bundle Bundle
		p, err := newPacker(everyPart)
		if err != nil {
			t.Fatal(err)
		}
		if err := write(p); err != nil {
			t.Fatal(err)
		}
		entries, unpacked := p.entries, p.unpacked
		if bundle, _, err = p.seal(key, bundleHeader{}); err != nil {
			t.Fatal(err)
		}
		header, packed, err := verifyBody(bundle)
		if err != nil {
			t.Fatal(err)
		}
		var got int
		var failure error
		start := time.Now()
		most := peak(func() {
			var out map[string]Fact
			out, _, failure = facts("i", header, packed, nil)
			got = len(out)
		})
		t.Logf("%s: %d components, %d MiB unpacked, %d MiB packed; %d entries, peak heap %d MiB in %s, refusal %v",
			name, entries, unpacked>>20, len(packed)>>20, got, most>>20, time.Since(start).Round(time.Millisecond), failure)
		if want == "" && failure != nil || want != "" && (failure == nil || !strings.Contains(failure.Error(), want)) {
			t.Fatalf("%s: %v, want %q", name, failure, want)
		}
		if most > allowed {
			t.Fatalf("%s: peak heap %d MiB", name, most>>20)
		}
	}
	// Written as raw bytes past the packer's own bounds, as a hostile writer would.
	raw := func(p *packer, chunk []byte, times int) error {
		for i := range times {
			if i > 0 {
				if _, err := p.zw.Write([]byte{','}); err != nil {
					return err
				}
			}
			if _, err := p.zw.Write(chunk); err != nil {
				return err
			}
		}
		return nil
	}
	long := strings.Repeat("x", 500)
	many := func(i int) []byte {
		c, _ := json.Marshal(map[string]any{"type": "cryptographic-asset", "bom-ref": fmt.Sprintf("%d%s", i, long), "name": long,
			"evidence":   map[string]any{"occurrences": []map[string]string{{"location": long + "1"}, {"location": long + "2"}, {"location": long + "3"}, {"location": long + "4"}}},
			"properties": []map[string]string{{"name": "trstctl:owner", "value": long}, {"name": "trstctl:application", "value": long}}})
		return c
	}
	read("distinct long entries", func(p *packer) error {
		for i := range 200000 {
			chunk := many(i)
			if i > 0 {
				chunk = append([]byte{','}, chunk...)
			}
			if _, err := p.zw.Write(chunk); err != nil {
				return err
			}
		}
		return nil
	}, "too long for one center")
	read("one huge component", func(p *packer) error {
		if _, err := p.zw.Write([]byte(`{"name":"`)); err != nil {
			return err
		}
		filler := []byte(strings.Repeat("a", 1<<20))
		for range 512 {
			if _, err := p.zw.Write(filler); err != nil {
				return err
			}
		}
		_, err := p.zw.Write([]byte(`"}`))
		return err
	}, "more than one center reads")
	read("one entry repeated past the unpacked bound", func(p *packer) error { return raw(p, many(1), 220000) }, "more than one center reads")
	read("100,000 honest entries", func(p *packer) error { return p.add(honest(100000)) }, "")
}

// verifyBody unpacks a bundle's signed header and body without a registration.
func verifyBody(b Bundle) (bundleHeader, []byte, error) {
	var header bundleHeader
	packed, err := base64.StdEncoding.DecodeString(b.Body)
	header.Data = everyPart
	return header, packed, err
}
