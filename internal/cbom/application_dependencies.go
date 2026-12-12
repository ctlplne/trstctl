// SPDX-License-Identifier: BUSL-1.1

package cbom

// A consumer stays open if any upstream service is missing or open. Walk
// the reverse edges once, including cycles. Keep the direct edges so the
// operator can follow the reason without enumerating every possible path.
func (c ApplicationCatalog) applyDependencies(out *CatalogComparison) {
	index := map[ServiceRef]int{}
	consumers := make([][]int, len(c.Services))
	for i, s := range c.Services {
		index[s.ref()] = i
	}
	var queue []int
	markOpen := func(i int) {
		r := &out.Services[i]
		if r.State != "open" {
			out.Covered--
			r.State = "open"
			if r.Trace != nil {
				r.Trace.State = "open"
			}
			queue = append(queue, i)
		}
	}
	for i, s := range c.Services {
		if out.Services[i].State == "open" {
			queue = append(queue, i)
		}
		for _, ref := range s.DependsOn {
			if dep, ok := index[ref]; ok {
				consumers[dep] = append(consumers[dep], i)
			} else {
				markOpen(i)
			}
		}
	}
	for head := 0; head < len(queue); head++ {
		for _, consumer := range consumers[queue[head]] {
			markOpen(consumer)
		}
	}
	for i, s := range c.Services {
		r := &out.Services[i]
		for _, ref := range s.DependsOn {
			d := DependencyCheck{ServiceRef: ref, State: "missing"}
			if dep, ok := index[ref]; ok {
				d.State = out.Services[dep].State
				d.OwnerID = out.Services[dep].OwnerID
			}
			if d.State == "missing" || d.State == "open" {
				out.Gaps = append(out.Gaps, CatalogGap{Service: s.Service, Environment: s.Environment, Dependency: &d.ServiceRef, Reason: "dependency_" + d.State})
			}
			r.Dependencies = append(r.Dependencies, d)
		}
		ch := r.Change
		if ch == nil || ch.Action == "refresh" {
			continue
		}
		// These are reconciliation suggestions, never instructions for a
		// deployment worker. A stale catalog cannot establish that a case is done.
		switch {
		case out.Expected == nil:
			ch.Action = "refresh"
		case ch.Plan.Report.Status == "closed" && r.State == "open":
			ch.Action = "reopen"
		case r.State == "open": // keep reassign or review
		case ch.Plan.Report.Status == "open":
			ch.Action = "confirm"
		default:
			ch.Action = "none"
		}
	}
}
