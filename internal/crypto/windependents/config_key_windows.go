// SPDX-License-Identifier: BUSL-1.1
//go:build windows

package windependents

import "golang.org/x/sys/windows/registry"

// hostIdentity reads the machine GUID Windows generates at install time.
func hostIdentity() ([]byte, bool) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return nil, false
	}
	defer k.Close()
	guid, _, err := k.GetStringValue("MachineGuid")
	if err != nil || guid == "" {
		return nil, false
	}
	return []byte(guid), true
}
