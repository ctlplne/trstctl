// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"slices"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/observ"
)

// readinessDependencies is the answer of GET /readyz, check by check, in the words
// of the guide table. ready is nil when no answer could be had in time.
func (s *Server) readinessDependencies(ctx context.Context) (ready *bool, dependencies []api.SystemDependency) {
	allOK, states, public, available := s.readiness.Report(ctx)
	if !available {
		return nil, nil
	}
	dependencies = make([]api.SystemDependency, 0, len(states))
	for _, state := range states {
		since := state.Since
		dependency := api.SystemDependency{Name: state.Name, Ready: state.State == observ.StateOK, State: state.State,
			Error: state.Detail, Since: &since, InReadiness: true}
		if state.Name == "organizations" {
			// Degraded with a count means that organizations are stopped. The reader
			// is served, or the request would not have arrived, so they are others.
			dependency.OthersOnly = public[ReadyStoppedOrganizations] != nil
		}
		dependencies = append(dependencies, describeDependency(dependency))
	}
	slices.SortStableFunc(dependencies, func(a, b api.SystemDependency) int { return guideRank(a.Name) - guideRank(b.Name) })
	return &allOK, dependencies
}

func guideRank(name string) int {
	rank := slices.IndexFunc(readinessGuides, func(guide readinessGuide) bool { return guide.name == name })
	if rank < 0 {
		return len(readinessGuides)
	}
	return rank
}

func describeDependency(dependency api.SystemDependency) api.SystemDependency {
	if rank := guideRank(dependency.Name); rank < len(readinessGuides) {
		guide := readinessGuides[rank]
		dependency.Title, dependency.Stops, dependency.Advice = guide.title, guide.stops, guide.advice
		dependency.Guide, dependency.Shared = readinessGuideURL+guide.anchor, guide.shared
	}
	return dependency
}

// approvalDependency is shown beside the readiness checks and is not one of them.
func (s *Server) approvalDependency(ctx context.Context) (api.SystemDependency, bool) {
	problem, configured := s.approvalAuthorityHealth(ctx)
	if !configured {
		return api.SystemDependency{}, false
	}
	dependency := api.SystemDependency{Name: approvalAuthorityDependency, Ready: problem == "", State: observ.StateOK, Error: problem}
	if problem != "" {
		dependency.State = observ.StateDegraded
	}
	return describeDependency(dependency), true
}
