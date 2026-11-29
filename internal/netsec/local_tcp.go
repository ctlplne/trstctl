// SPDX-License-Identifier: BUSL-1.1

package netsec

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// CanonicalLocalTCPAddress validates a plaintext local service address and
// returns a literal loopback dial target. localhost is pinned to 127.0.0.1 so
// the eventual connection does not depend on DNS or hosts-file resolution.
func CanonicalLocalTCPAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	host = strings.TrimSpace(host)
	if err != nil || !IsLoopbackHost(host) {
		return "", fmt.Errorf("netsec: TCP helper must name a loopback host and port")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", fmt.Errorf("netsec: TCP helper must name a valid port")
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(number)), nil
}
