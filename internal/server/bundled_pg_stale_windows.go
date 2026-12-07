// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package server

import "errors"

// The bundled PostgreSQL runtime is pinned for Linux and macOS only, so no
// previous postmaster is ever recovered here.
func processAlive(int) bool { return false }

func interruptProcess(int) error { return errors.New("unsupported on windows") }
