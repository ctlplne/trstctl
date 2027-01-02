// SPDX-License-Identifier: BUSL-1.1

package javakeystore

import (
	"bytes"
	"testing"
)

func TestCloseRetiresOwnedPasswordCopy(t *testing.T) {
	input := []byte("public-fixture-password")
	c := New("unused.p12", input, "server")
	owned := c.password
	if len(owned) == 0 || &owned[0] == &input[0] {
		t.Fatal("constructor did not take its own password copy")
	}
	c.Close()
	c.Close()
	if c.password != nil || !bytes.Equal(owned, make([]byte, len(owned))) {
		t.Fatal("Close did not zero and release the owned password copy")
	}
	if !bytes.Equal(input, []byte("public-fixture-password")) {
		t.Fatal("Close changed the caller's password buffer")
	}
}
