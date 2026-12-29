// SPDX-License-Identifier: BUSL-1.1

//go:build !linux

package perf

var flushSetupWrites = func() {}
