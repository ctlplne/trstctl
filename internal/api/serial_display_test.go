// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestCertificateResponseWritesTheSerialInWholeBytes(t *testing.T) {
	got := toCertificateResponseAt(store.Certificate{Serial: "cd4f43a"}, time.Now()).Serial
	if got != "0cd4f43a" {
		t.Fatalf("serial %q, want the openssl form 0cd4f43a", got)
	}
}
