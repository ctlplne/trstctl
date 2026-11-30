// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"syscall"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Switching imports (A265), on the leader. An apply command records an
// import's rows; this worker records each mapped row's certificate and owner
// in bounded batches, so a 50,000-row export never holds one request or one
// transaction open, and a restart resumes at the first row not applied yet.
// It also runs the endpoint watch: each round reads what every imported
// certificate's endpoints serve — from the control plane, under its egress
// rules, private ranges only through the CIDRs the operator granted — and
// records matched, serves_other, unreachable or no_endpoint for every row. A
// row in a live renewal wave is matched while its endpoint still serves the
// imported certificate, serves_trstctl once it serves one trstctl issued for
// the row's identity, and renewed_by_other_product when it serves neither:
// both products renewed it. A watched import is checked again every day.

const (
	defaultSwitchingImportInterval = 2 * time.Second
	switchingImportBatch           = 500
	// switchingImportBatchesPerTick bounds one tick's work per import.
	switchingImportBatchesPerTick = 20
	switchingImportsPerTenant     = 10
	switchingWatchEvery           = 24 * time.Hour
	switchingWatchBatch           = 200
	switchingWatchConcurrency     = 8
	switchingWatchTimeout         = 5 * time.Second
	switchingWatchDetailLimit     = 300
)

// RunSwitchingImports applies and watches switching imports, on the leader.
func (s *Server) RunSwitchingImports(ctx context.Context) {
	ticker := time.NewTicker(defaultSwitchingImportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.ApplySwitchingImportsOnce(ctx); err != nil && s.logger != nil {
				s.logger.Warn("switching import could not apply or watch every pending row", slog.String("error", err.Error()))
			}
		}
	}
}

// ApplySwitchingImportsOnce applies, and watches, a bounded share of every
// tenant's switching imports and reports how many rows it handled.
func (s *Server) ApplySwitchingImportsOnce(ctx context.Context) (int, error) {
	return s.applySwitchingImportsAt(ctx, time.Now().UTC())
}

func (s *Server) applySwitchingImportsAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.orch == nil {
		return 0, nil
	}
	due := now.Add(-switchingWatchEvery)
	tenants, err := s.store.TenantsWithSwitchingWork(ctx, due)
	if err != nil {
		return 0, err
	}
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	handled := 0
	for _, tenantID := range tenants {
		imports, err := s.store.RecordingSwitchingImports(ctx, tenantID, switchingImportsPerTenant)
		note(err)
		for _, imp := range imports {
			for range switchingImportBatchesPerTick {
				n, done, err := s.orch.ApplySwitchingImportRows(ctx, tenantID, imp, switchingImportBatch)
				handled += n
				note(err)
				if err != nil || done || n == 0 || ctx.Err() != nil {
					break
				}
			}
		}
		watched, err := s.store.SwitchingImportsWithWatchWork(ctx, tenantID, due, switchingImportsPerTenant)
		note(err)
		for _, imp := range watched {
			if imp.WatchPending == 0 {
				// Recheck the author of the private grant before reusing it. A
				// revoked token, removed role, or old unattributed grant narrows
				// the new round to public endpoints.
				allowPrivate := imp.WatchAllowPrivate
				if allowPrivate {
					allowPrivate, err = s.switchingWatchGrantActive(ctx, tenantID, imp.WatchGrantBy, now)
					if err != nil {
						note(err)
						continue
					}
				}
				cidrs := imp.WatchPrivateCIDRs
				if !allowPrivate {
					cidrs = nil
				}
				note(s.orch.RequestSwitchingWatch(ctx, tenantID, projections.SwitchingWatchRequested{ImportID: imp.ID,
					Round: imp.WatchRound + 1, AllowPrivateEndpoint: allowPrivate, PrivateEgressCIDRs: cidrs,
					RequestedBy: "scheduler"}))
				continue
			}
			n, err := s.watchSwitchingImport(ctx, tenantID, imp)
			handled += n
			note(err)
		}
	}
	return handled, firstErr
}

// watchSwitchingImport observes one bounded batch of a watch round.
func (s *Server) watchSwitchingImport(ctx context.Context, tenantID string, imp store.SwitchingImport) (int, error) {
	if imp.WatchAllowPrivate {
		active, err := s.switchingWatchGrantActive(ctx, tenantID, imp.WatchGrantBy, time.Now().UTC())
		if err != nil {
			return 0, err
		}
		if !active {
			// A permission can disappear after a round is queued. Supersede
			// that round with a public-only event before any network call.
			return 0, s.orch.RequestSwitchingWatch(ctx, tenantID, projections.SwitchingWatchRequested{
				ImportID: imp.ID, Round: imp.WatchRound + 1, RequestedBy: "scheduler",
			})
		}
	}
	rows, err := s.store.PendingSwitchingWatchRows(ctx, tenantID, imp.ID, imp.WatchRound, switchingWatchBatch)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	control := netsec.SafeDialControl
	if imp.WatchAllowPrivate {
		opts, err := tenantPrivateEgressSafeClientOptions(imp.WatchPrivateCIDRs, s.tenantPrivateEgressCeiling)
		if err != nil {
			return 0, err
		}
		control = netsec.SafeDialControlWithOptions(opts)
	}
	live, err := s.store.LiveSwitchingWaveRows(ctx, tenantID, imp.ID)
	if err != nil {
		return 0, err
	}
	identities := make([]string, 0, len(live))
	for _, w := range live {
		identities = append(identities, w.IdentityID)
	}
	issued, err := s.store.TrstctlFingerprintsForIdentities(ctx, tenantID, identities)
	if err != nil {
		return 0, err
	}
	results := make([]store.SwitchingWatchResult, len(rows))
	sem := make(chan struct{}, switchingWatchConcurrency)
	var wg sync.WaitGroup
	for i, row := range rows {
		var trstctl map[string]bool
		if w, inWave := live[row.Row]; inWave {
			trstctl = map[string]bool{}
			for _, fp := range issued[w.IdentityID] {
				trstctl[fp] = true
			}
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, row store.SwitchingImportRow, trstctl map[string]bool) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = observeSwitchingRow(ctx, row, trstctl, control)
		}(i, row, trstctl)
	}
	wg.Wait()
	return len(rows), s.orch.RecordSwitchingWatch(ctx, tenantID, imp.ID, imp.WatchRound, results)
}

// switchingWatchGrantActive recomputes the grant from current member roles and
// live token scopes. The subject is recorded by the event that started a
// manual private round; a scheduler event cannot invent a grant author.
func (s *Server) switchingWatchGrantActive(ctx context.Context, tenantID, subject string, at time.Time) (bool, error) {
	if subject == "" || subject == "scheduler" {
		return false, nil
	}
	held, err := s.store.GetSubjectStandingAuthority(ctx, tenantID, subject, at)
	if err != nil {
		return false, err
	}
	for _, scope := range held.TokenScopes {
		if (authz.Role{Permissions: []authz.Permission{authz.Permission(scope)}}).Allows(authz.PrivateEgress) {
			return true, nil
		}
	}
	builtin := authz.BuiltinRoles()
	var custom []string
	for _, name := range held.MemberRoles {
		if role, ok := builtin[name]; ok {
			if role.Allows(authz.PrivateEgress) {
				return true, nil
			}
		} else if name != "" {
			custom = append(custom, name)
		}
	}
	if len(custom) == 0 {
		return false, nil
	}
	roles, err := s.store.ListTenantCustomRoles(ctx, tenantID, custom...)
	if err != nil {
		return false, err
	}
	for _, role := range roles {
		for _, permission := range role.Permissions {
			if (authz.Role{Permissions: []authz.Permission{authz.Permission(permission)}}).Allows(authz.PrivateEgress) {
				return true, nil
			}
		}
	}
	return false, nil
}

// observeSwitchingRow reads what each of a row's endpoints serves. One
// endpoint serving another certificate makes the row serves_other (for a row
// in a live wave: renewed_by_other_product, unless trstctl issued it, which is
// serves_trstctl); failing that, one unreachable endpoint makes it
// unreachable. trstctl is nil for a row in no live wave.
func observeSwitchingRow(ctx context.Context, row store.SwitchingImportRow, trstctl map[string]bool,
	control func(network, address string, c syscall.RawConn) error) store.SwitchingWatchResult {
	out := store.SwitchingWatchResult{Row: row.Row}
	if len(row.Endpoints) == 0 {
		out.Status, out.Detail = store.SwitchingWatchNoEndpoint, "the export names no endpoint for this certificate"
		return out
	}
	var other, unreachable, ours []string
	var otherFingerprint, oursFingerprint, unreachableReason string
	for _, endpoint := range row.Endpoints {
		res, err := tlsprobe.Probe(ctx, endpoint, tlsprobe.WithDialControl(control), tlsprobe.WithTimeout(switchingWatchTimeout))
		if err != nil {
			unreachable = append(unreachable, endpoint)
			if unreachableReason == "" {
				// A dial error may contain an internal address, a service banner,
				// or transport implementation detail. The watch result is read by
				// certs:read principals, so publish only an action they can take.
				unreachableReason = "check endpoint reachability and its TLS service"
			}
			continue
		}
		served := crypto.SHA256Hex(res.PeerCertificates[0])
		switch {
		case served == row.Fingerprint:
		case trstctl[served]:
			ours = append(ours, endpoint)
			if oursFingerprint == "" {
				oursFingerprint = served
			}
		default:
			other = append(other, endpoint)
			if otherFingerprint == "" {
				otherFingerprint = served
			}
		}
	}
	switch {
	case len(other) > 0 && trstctl != nil:
		out.Status, out.Endpoint, out.ServedFingerprint = store.SwitchingWatchRenewedByOtherProduct, other[0], otherFingerprint
		out.Detail = fmt.Sprintf("%d of %d endpoints serve a certificate neither the export nor trstctl issued: the other product "+
			"renewed a certificate trstctl now renews", len(other), len(row.Endpoints))
	case len(other) > 0:
		out.Status, out.Endpoint, out.ServedFingerprint = store.SwitchingWatchServesOther, other[0], otherFingerprint
		out.Detail = fmt.Sprintf("%d of %d endpoints serve another certificate", len(other), len(row.Endpoints))
	case len(ours) > 0 && len(unreachable) == 0:
		out.Status, out.Endpoint, out.ServedFingerprint = store.SwitchingWatchServesTrstctl, ours[0], oursFingerprint
		out.Detail = fmt.Sprintf("%d of %d endpoints serve the certificate trstctl issued", len(ours), len(row.Endpoints))
	case len(unreachable) > 0:
		out.Status, out.Endpoint = store.SwitchingWatchUnreachable, unreachable[0]
		out.Detail = fmt.Sprintf("%d of %d endpoints unreachable: %s", len(unreachable), len(row.Endpoints), unreachableReason)
	default:
		out.Status, out.Endpoint = store.SwitchingWatchMatched, row.Endpoints[0]
		out.Detail = fmt.Sprintf("%d of %d endpoints serve this certificate", len(row.Endpoints), len(row.Endpoints))
	}
	if len(out.Detail) > switchingWatchDetailLimit {
		out.Detail = out.Detail[:switchingWatchDetailLimit]
	}
	return out
}
