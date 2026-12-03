// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package main

// withPrivateUmask runs fn; Windows has no umask, and file access follows the ACL of
// the containing directory.
func withPrivateUmask(fn func()) { fn() }
