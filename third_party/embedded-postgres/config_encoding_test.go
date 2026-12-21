// SPDX-License-Identifier: MIT

package embeddedpostgres

import "testing"

// A cluster created without LANG used to inherit SQL_ASCII. The default now
// asks initdb for UTF-8 with byte-order collation whatever the caller's locale.
func TestDefaultConfigCreatesUTF8ClusterWhateverTheCallerLocale(t *testing.T) {
	t.Setenv("LANG", "")
	t.Setenv("LC_ALL", "")
	c := DefaultConfig()
	if c.locale != "C" || c.encoding != "UTF8" {
		t.Fatalf("default cluster locale %q encoding %q, want C and UTF8", c.locale, c.encoding)
	}
	if got := c.Encoding("SQL_ASCII"); got.encoding != "SQL_ASCII" || c.encoding != "UTF8" {
		t.Fatal("an explicit encoding must override the default without changing the original config")
	}
}
