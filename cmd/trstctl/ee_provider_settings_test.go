// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The settings of the Provider's outside systems are checked by the code that
// reads them, before the server starts and by --check-config.
func TestCheckConfigRefusesABadProviderTarget(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "trstctl.json")
	if err := os.WriteFile(conf, []byte(`{"provider":{"billing_sync":{"targets":[{"id":"psa","type":"json","endpoint":"/usage"}]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err := run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": conf}), &out, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "provider.billing_sync.targets[0].endpoint must be an absolute https URL") {
		t.Fatalf("check-config = %v", err)
	}
}
