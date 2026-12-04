// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"testing"
)

// TestC0358TicketIntakeRequiresHTTPS proves a cleartext instance_url is
// refused before the ITSM token could be sent over it.
func TestC0358TicketIntakeRequiresHTTPS(t *testing.T) {
	for _, bad := range []string{"http://itsm.example.com", "HTTP://itsm.example.com/x", "ftp://itsm.example.com", "itsm.example.com"} {
		if ae, ok := requireHTTPSInstanceURL(bad).(*apiError); !ok || ae.status != http.StatusBadRequest {
			t.Fatalf("%q was not refused with 400", bad)
		}
	}
	if err := requireHTTPSInstanceURL("https://itsm.example.com/base"); err != nil {
		t.Fatalf("https refused: %v", err)
	}
}
