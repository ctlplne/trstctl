// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/api"
)

// OperationsHealth measures the deployment for the operations dashboard
// (A246): every readiness probe's verdict, the event log's head and the read
// model's applied and failed positions — the same reads /readyz makes.
func (s *Server) OperationsHealth(ctx context.Context) (api.OperationsHealth, error) {
	var out api.OperationsHealth
	if s.readiness != nil {
		_, dependencies := s.readinessDependencies(ctx)
		markRegionOfOthers(dependencies, s.regionPeers(ctx))
		if dependency, configured := s.approvalDependency(ctx); configured {
			dependencies = append(dependencies, dependency)
		}
		for _, d := range dependencies {
			out.Dependencies = append(out.Dependencies, api.OperationsDependency{Name: d.Name, Healthy: d.Ready,
				Detail: d.Error, Shared: d.Shared, OthersOnly: d.OthersOnly})
		}
		slices.SortFunc(out.Dependencies, func(a, b api.OperationsDependency) int { return strings.Compare(a.Name, b.Name) })
	}
	if s.log != nil {
		head, err := s.log.LastSequence(ctx)
		if err != nil {
			return api.OperationsHealth{}, err
		}
		out.EventHead = head
	}
	if s.store != nil {
		tail, err := s.store.ProjectionTailHealth(ctx)
		if err != nil {
			return api.OperationsHealth{}, err
		}
		out.ProjectionApplied, out.ProjectionFailed = tail.AppliedSequence, tail.FailedSequence
	}
	return out, nil
}
