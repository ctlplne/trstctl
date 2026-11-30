// SPDX-License-Identifier: BUSL-1.1

package secretsync

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestValueDigestUsesJobBoundKeyedEvidence(t *testing.T) {
	key := func(domain, material []byte) ([]byte, error) {
		message := append(append([]byte{}, domain...), material...)
		return crypto.HMACSHA256([]byte("test-only-digest-key"), message), nil
	}
	value := []byte("short-test-value")
	first, err := ValueDigest(key, "tenant-a", "job-a", value)
	if err != nil || !strings.HasPrefix(first, "hmac-sha256:") || strings.Contains(first, crypto.SHA256Hex(value)) {
		t.Fatalf("keyed digest = %q, err = %v", first, err)
	}
	for _, pair := range [][2]string{{"tenant-a", "job-a"}, {"tenant-b", "job-a"}, {"tenant-a", "job-b"}} {
		other, err := ValueDigest(key, pair[0], pair[1], value)
		if err != nil {
			t.Fatal(err)
		}
		if pair[0] == "tenant-a" && pair[1] == "job-a" && other != first {
			t.Fatal("same job did not preserve its digest")
		}
		if pair[0] != "tenant-a" || pair[1] != "job-a" {
			if other == first {
				t.Fatal("another tenant or job reused this digest")
			}
		}
	}
	match, err := ValueMatchesDigest(key, "tenant-a", "job-a", value, first)
	if err != nil || !match {
		t.Fatalf("recorded value match = %v, err = %v", match, err)
	}
	match, err = ValueMatchesDigest(key, "tenant-a", "job-b", value, first)
	if err != nil || match {
		t.Fatalf("different job match = %v, err = %v", match, err)
	}
}

func TestValueDigestReadsRetainedJobFormat(t *testing.T) {
	value := []byte("retained-test-value")
	match, err := ValueMatchesDigest(nil, "tenant-a", "job-a", value, crypto.SHA256Hex(value))
	if err != nil || !match {
		t.Fatalf("retained job match = %v, err = %v", match, err)
	}
	if _, err := ValueDigest(nil, "tenant-a", "job-a", value); err == nil {
		t.Fatal("new job accepted no digest key")
	}
}
