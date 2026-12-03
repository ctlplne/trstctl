// SPDX-License-Identifier: BUSL-1.1

package dbtls

import "testing"

// C0410: an unwritten sslmode must not allow a plaintext attempt to a remote
// host; an explicit prefer still does, and loopback keeps the old default.
func TestC0410PostgresDefaultIsVerifiedTLS(t *testing.T) {
	attempts, err := Postgres("", "", "db.example.com", "", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0] == nil || attempts[0].ServerName != "db.example.com" || attempts[0].InsecureSkipVerify {
		t.Fatalf("default attempts = %+v, want one verified TLS attempt", attempts)
	}
	explicit, err := Postgres("prefer", "", "db.example.com", "", nil, false)
	if err != nil || len(explicit) != 2 || explicit[1] != nil {
		t.Fatalf("explicit prefer = %v, %v, want TLS then plaintext", explicit, err)
	}
	for _, host := range []string{"127.0.0.1", "::1", "localhost"} {
		local, err := Postgres("", "", host, "", nil, false)
		if err != nil || len(local) != 2 {
			t.Fatalf("loopback %s default = %v, %v", host, local, err)
		}
	}
}
