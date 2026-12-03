// SPDX-License-Identifier: BUSL-1.1

package native_test

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/connector/native"
)

// TestN0140IISTargetValuesAreShapeChecked pins that the three tenant values
// that reach netsh argv are validated before a target is accepted.
func TestN0140IISTargetValuesAreShapeChecked(t *testing.T) {
	for _, raw := range []string{
		`{"profile":"p","binding":"*:443:","import_dir":"C:/import"}`,
		`{"profile":"p","binding":"0.0.0.0:443 certhash=00","import_dir":"C:/import"}`,
		`{"profile":"p","binding":"example.com:443","import_dir":"C:/import"}`,
		`{"profile":"p","binding":"0.0.0.0:70000","import_dir":"C:/import"}`,
		`{"profile":"p","binding":"0.0.0.0:443","app_id":"{x} extra","import_dir":"C:/import"}`,
		`{"profile":"p","binding":"0.0.0.0:443","store":"Root","import_dir":"C:/import"}`,
	} {
		if _, err := native.DecodeTarget("iis", json.RawMessage(raw)); err == nil {
			t.Errorf("DecodeTarget accepted %s", raw)
		}
	}
	for _, raw := range []string{
		`{"profile":"p","binding":"0.0.0.0:443","import_dir":"C:/import"}`,
		`{"profile":"p","binding":"[::]:8443","app_id":"{4dc3e181-e14b-4a21-b022-59fc669b0914}","store":"WebHosting","import_dir":"C:/import"}`,
	} {
		if _, err := native.DecodeTarget("iis", json.RawMessage(raw)); err != nil {
			t.Errorf("DecodeTarget refused %s: %v", raw, err)
		}
	}
}
