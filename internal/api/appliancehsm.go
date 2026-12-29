// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/store"
)

// Renewal with keys made in the HSM of a BIG-IP is an Enterprise feature. Core
// keeps the routes, their contract and the refusal; the work is attached from
// outside and stays nil without a license. Refusing to replace a key that is in
// an HSM with a software key is free and needs nothing here.

// ApplianceHSMUnlicensed is what every way into the feature answers when no
// license attached it.
const ApplianceHSMUnlicensed = "Keys in an appliance's HSM need an Enterprise license. The free product never replaces a key that is in an HSM with a software key."

// ApplianceHSMService answers the routes of the feature and checks the
// destinations that use it. op is the route's operation ID.
type ApplianceHSMService interface {
	ServeApplianceHSM(a *API, op string, w http.ResponseWriter, r *http.Request)
	// ValidateDestination refuses settings that F5's documents do not cover.
	ValidateDestination(connectorName string, config []byte) error
	// DestinationSaved records who decided the set-up.
	DestinationSaved(ctx context.Context, tenantID, targetID, actor string, config []byte) error
}

// WithApplianceHSM attaches the licensed service.
func WithApplianceHSM(svc ApplianceHSMService) Option {
	return func(c *config) { c.applianceHSM = svc }
}

// checkApplianceHSM refuses to save a destination whose keys would be made in
// an HSM where that is not licensed, or in a way that is not offered.
func (a *API) checkApplianceHSM(connectorName string, config json.RawMessage) error {
	if !connector.KeysInHSM(config) {
		return nil
	}
	if connectorName != "f5" {
		return errStatus(http.StatusUnprocessableEntity, "only an f5 destination can keep its keys in an HSM; remove \"key_storage\"")
	}
	if a.applianceHSM == nil {
		return errStatus(http.StatusForbidden, ApplianceHSMUnlicensed)
	}
	if err := a.applianceHSM.ValidateDestination(connectorName, config); err != nil {
		return errStatusFrom(http.StatusUnprocessableEntity, err)
	}
	return nil
}

// applianceHSMSaved records the set-up of a saved destination.
func (a *API) applianceHSMSaved(ctx context.Context, tenantID string, target store.DeploymentTarget) error {
	if a.applianceHSM == nil || !connector.KeysInHSM(target.Config) {
		return nil
	}
	actor, err := requestPrincipalSubject(ctx)
	if err != nil {
		return err
	}
	return a.applianceHSM.DestinationSaved(ctx, tenantID, target.ID, actor, target.Config)
}

func (a *API) applianceHSMHandler(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.applianceHSM == nil {
			a.writeProblem(w, problem.New(http.StatusForbidden, ApplianceHSMUnlicensed))
			return
		}
		a.applianceHSM.ServeApplianceHSM(a, op, w, r)
	}
}

func (a *API) applianceHSMRoutes() []route {
	const base = "/api/v1/appliance-hsm"
	read := func(path, op, summary, res string) route {
		return route{method: "GET", path: base + path, opID: op, summary: summary, handler: a.applianceHSMHandler(op),
			resSchema: res, successCode: "200", perm: authz.ConnectorsRead}
	}
	return []route{
		read("/support", "listApplianceHSMSupport", "List which HSMs, single devices, pairs and key types are offered for keys made in a BIG-IP's HSM, with F5's page", "ApplianceHSMSupportList"),
		read("/keys", "listApplianceHSMKeys", "List the keys that trstctl had made in BIG-IP HSMs: where each is, what serves it, until when it is kept and what remains in a network HSM", "ApplianceHSMKeyList"),
		{method: "POST", path: base + "/keys/mark-removed", opID: "markApplianceHSMKeyRemoved",
			summary: "Record that the administrator of a network HSM removed a key that remained there", handler: a.applianceHSMHandler("markApplianceHSMKeyRemoved"),
			reqSchema: "ApplianceHSMKeyRemovedRequest", resSchema: "ApplianceHSMKey", successCode: "200", mutation: true, perm: authz.ConnectorsWrite},
	}
}
