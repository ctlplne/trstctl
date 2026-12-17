// SPDX-License-Identifier: BUSL-1.1
//go:build linux || darwin

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestStandaloneCLIRequiresExplicitScope(t *testing.T) {
	for _, args := range [][]string{{"backup"}, {"restore", "--key-file", "key", "--archive", "foo"}, {"erase"}, {"verify", "--home", "old"}, {"preflight", "--archive", "foo"}} {
		var out, diag bytes.Buffer
		err := run(t.Context(), append([]string{"standalone"}, args...), func(string) string { return "" }, &out, &diag)
		if err == nil || out.Len() != 0 {
			t.Fatal("accepted ambiguous operation", args)
		}
	}
	var out bytes.Buffer
	if err := runStandalone(t.Context(), []string{"--help"}, &out, &out); err != nil || !strings.Contains(out.String(), "preflight") {
		t.Fatal(err)
	}
}
