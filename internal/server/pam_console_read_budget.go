// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"net"
	"sync"
)

var errPAMConsoleReadBudget = errors.New("console reply exceeds byte budget")

type pamConsoleReadBudget struct {
	net.Conn
	mu        sync.Mutex
	remaining int
}

func newPAMConsoleReadBudget(conn net.Conn, limit int) *pamConsoleReadBudget {
	return &pamConsoleReadBudget{Conn: conn, remaining: limit}
}

func (c *pamConsoleReadBudget) reset(limit int) {
	c.mu.Lock()
	c.remaining = limit
	c.mu.Unlock()
}

func (c *pamConsoleReadBudget) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.remaining <= 0 {
		return 0, errPAMConsoleReadBudget
	}
	if len(p) > c.remaining {
		p = p[:c.remaining]
	}
	n, err := c.Conn.Read(p)
	c.remaining -= n
	return n, err
}
