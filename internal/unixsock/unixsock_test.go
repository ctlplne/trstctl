// SPDX-License-Identifier: BUSL-1.1

package unixsock

import (
	"strings"
	"testing"
)

func TestCheckPathAcceptsTheLongestFittingPathAndRefusesOneMore(t *testing.T) {
	fits := "/" + strings.Repeat("a", MaxPathBytes()-1)
	if err := CheckPath("signer.socket", fits); err != nil {
		t.Fatalf("a path of %d bytes was refused: %v", len(fits), err)
	}
	err := CheckPath("signer.socket", fits+"a")
	if err == nil {
		t.Fatal("a path one byte too long was accepted")
	}
	for _, want := range []string{"signer.socket", "at most", "shorter path"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not say %q", err, want)
		}
	}
}
