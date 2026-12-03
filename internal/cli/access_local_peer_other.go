// SPDX-License-Identifier: BUSL-1.1

//go:build !linux && !darwin

package cli

import "net"

// loopbackPeerUID reports that this platform has no supported way to learn
// which user owns the other end of a loopback connection.
func loopbackPeerUID(_, _ *net.TCPAddr) (int, error) { return 0, errLocalPeerUnknown }
