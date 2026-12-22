// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net"
	"os"
	"sync"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/leader"
)

// replicaRole is this process among the replicas of its deployment. It is set when
// the background workers start, after the API that reports it was assembled.
type replicaRole struct {
	mu      sync.Mutex
	name    string
	elector *leader.Elector // nil on a deployment that elects no leader
}

func (r *replicaRole) set(name string, elector *leader.Elector) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.name, r.elector = name, elector
}

// replicaName tells replicas apart, also two on one host: the host name, which is
// the pod's name on Kubernetes, and the listener's port.
func replicaName(addr string) string {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "control-plane"
	}
	if _, port, err := net.SplitHostPort(addr); err == nil && port != "" {
		return host + ":" + port
	}
	return host
}

func (s *Server) replicaReadout(ctx context.Context) *api.SystemReplica {
	s.replica.mu.Lock()
	name, elector := s.replica.name, s.replica.elector
	s.replica.mu.Unlock()
	if name == "" {
		return nil
	}
	if elector == nil {
		return &api.SystemReplica{Name: name, Leads: true, Leader: name}
	}
	readout := &api.SystemReplica{Name: name, Leads: elector.Leads(), LeaderElection: true}
	if current, found, err := s.store.CurrentLeader(ctx); err == nil && found {
		readout.Leader, readout.LeaderSince = current.Name, &current.Since
	}
	if readout.Leads {
		readout.Leader = name // in full; the database keeps only the start of a long name
	}
	return readout
}
