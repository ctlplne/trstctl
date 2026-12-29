// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantseal"
)

// Service does the work of the feature, on both sides.
type Service struct {
	Store   *store.Store
	Log     *events.Log
	Outbox  *orchestrator.Outbox
	Crypto  tenantseal.Access
	Signer  Signer
	Ceiling []string
	// Mode answers the license at the moment of each act.
	Mode   func() license.Mode
	Logger *slog.Logger
	Now    func() time.Time
	// Client reaches one center. Tests replace it; without it the outbound guard
	// and the registered authority apply.
	Client func(Center) (*http.Client, error)

	mu  sync.Mutex
	api *api.API
}

// Attach hands the service the API whose change sets it plans and applies.
func (s *Service) Attach(a *api.API) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.api = a
}

func (s *Service) changes() *api.API {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.api
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return utc(s.Now())
	}
	return utc(time.Now())
}

func (s *Service) licensed() bool { return s.Mode == nil || s.Mode() == license.ModeEnabled }

const lapsed = "The Enterprise license is not in force now. You can read, export, finish what was started, take a release back and end taking part; renew the license to start something new."

// writable refuses anything new once the license lapsed.
func (s *Service) writable() error {
	if !s.licensed() {
		return refuseAs(http.StatusForbidden, "%s", lapsed)
	}
	return nil
}

func (s *Service) signerKeys(_ context.Context) ([]byte, error) {
	if s.Signer == nil {
		return nil, refuse("This installation has no signing key for documents. Start it with its signer and try again.")
	}
	return s.Signer.PublicJWKS()
}
