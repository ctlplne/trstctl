// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/store"
)

// A permission for a software key is for one object. Every setting that names
// the object a delivery changes is part of the destination's address.
func TestAPermissionEndsWhenTheSettingNamesAnotherObject(t *testing.T) {
	for _, family := range connector.KeyStorageFamilies() {
		for _, setting := range connector.RouteConfigKeys() {
			address := func(object string) string {
				config, err := json.Marshal(map[string]string{"endpoint": "https://device.example.test", setting: object})
				if err != nil {
					t.Fatal(err)
				}
				return store.TargetKeyAddress(store.DeploymentTarget{Type: family, Name: "edge", Config: config})
			}
			if address("lab-certkey") == address("payroll-certkey") {
				t.Errorf("%s: %q names another object and the address is the same", family, setting)
			}
		}
	}
}
