// SPDX-License-Identifier: BUSL-1.1

//go:build unix && !linux

package fileaccess

import "os"

func mayChown() bool                   { return os.Geteuid() == 0 }
func readACL(*os.File) ([]byte, error) { return nil, nil }
func writeACL(*os.File, []byte) error  { return nil }
