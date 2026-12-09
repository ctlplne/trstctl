// SPDX-License-Identifier: BUSL-1.1

//go:build !linux && !darwin

package hostadmin

import (
	"context"
	"errors"
	"net"
)

func Path(string) (string, error) { return "", nil }
func Listen(_ context.Context, path string, _ Handler) (func(), error) {
	if path != "" {
		return nil, errors.New("host admin peer identity is unavailable on this platform")
	}
	return func() {}, nil
}
func checkSocket(string) error {
	return errors.New("host admin peer identity is unavailable on this platform")
}
func sameUser(net.Conn) bool { return false }

func stoppedAfterRefusal(string, error) bool { return false }
