// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/mcpserver"
)

// Native tools do not have a single backing REST operation. List every
// mandatory permission explicitly. Optional sources still enforce their own
// permissions and report partial coverage when unavailable.
func mcpNativePermissions(name string) []authz.Permission {
	switch name {
	case "query_credentials":
		return []authz.Permission{authz.IdentitiesRead}
	case "get_blast_radius":
		// The graph holds who has which token, session and lease: access:read data.
		return []authz.Permission{authz.GraphRead, authz.AccessRead}
	case "explain_incident":
		return []authz.Permission{authz.GraphRead, authz.AccessRead, authz.AuditRead}
	case "compliance_status":
		return []authz.Permission{authz.GraphRead}
	case "posture_findings":
		return []authz.Permission{authz.NHIRead}
	case "weak_key_exposure", "distrust_exposure", "assurance_record", "revocation_status":
		return []authz.Permission{authz.CertsRead}
	case "crypto_inventory":
		return []authz.Permission{authz.RiskRead, authz.DiscoveryRead}
	case "issue_certificate", "rotate_certificate":
		return []authz.Permission{authz.CertsIssue, authz.IdentitiesWrite}
	default:
		return nil
	}
}

// mcpTransitionReview is the review of an identity's lifecycle transition, the route that
// the certificate write tools enter.
func (a *API) mcpTransitionReview(p authz.Principal) (*mcpReview, error) {
	for _, tool := range mcpRESTTools(a.routes()) {
		if tool.OperationID == "transitionIdentity" {
			return &mcpReview{route: tool, subject: p.Subject, tenant: p.TenantID}, nil
		}
	}
	return nil, errStatus(http.StatusServiceUnavailable, "independent review is unavailable")
}

// mcpVisibleTools filters the catalog at the current caller's scope. Descriptions
// and the read-only indicator must describe the same subset. A listing never
// authorizes execution. The target route checks the actual resource again.
func (a *API) mcpVisibleTools(r *http.Request, p authz.Principal, srv *mcpserver.Server, served []route) ([]string, bool, error) {
	routes := make(map[string]*route, len(served))
	for i := range served {
		routes[served[i].opID] = &served[i]
	}
	names := srv.Tools()
	visible := make([]string, 0, len(names))
	readOnly := true
	// The listing has one actor, resource and request. Evaluate each distinct
	// tenant-wide permission at most once, even for large REST catalogs.
	decisions := make(map[authz.Permission]bool)
	allowed := func(perm authz.Permission) (bool, error) {
		if ok, seen := decisions[perm]; seen {
			return ok, nil
		}
		scope := authz.Scope{TenantID: p.TenantID}
		ok := p.Can(perm, scope)
		if ok && !authz.IsComputed(perm) {
			if err := a.checkABAC(r.Context(), r, p, perm, scope); err != nil {
				var e *apiError
				if !errors.As(err, &e) || e.status != http.StatusForbidden {
					return false, err
				}
				ok = false
			}
		}
		decisions[perm] = ok
		return ok, nil
	}
	for _, name := range names {
		write := srv.IsWriteTool(name)
		if write && p.Delegated && p.RunID == "" {
			continue
		}
		if name == "crypto_inventory" && a.cbom == nil {
			continue
		}
		perms := mcpNativePermissions(name)
		scoped := false
		if tool, ok := srv.RESTTool(name); ok {
			rt, found := routes[tool.OperationID]
			if !found || rt.unavailableReason != "" {
				continue
			}
			if enabled, _ := a.runtimeRouteAvailability(*rt, p.TenantID); !enabled {
				continue
			}
			switch capabilityOperationAccess(p, *rt) {
			case "allowed":
				perms = []authz.Permission{rt.perm}
			case "scoped":
				scoped = true
			default:
				continue
			}
			for _, extra := range rt.alsoRequires {
				if extra.tenantRequired {
					perms = append(perms, extra.Permission)
				}
			}
		}
		show := scoped || len(perms) > 0
		for _, permission := range perms {
			ok, err := allowed(permission)
			if err != nil {
				return nil, false, err
			}
			if !ok {
				show = false
				break
			}
		}
		if show {
			visible = append(visible, name)
			readOnly = readOnly && !write
		}
	}
	return visible, readOnly, nil
}

// requireMCPNativeAccess protects direct calls even when no listing preceded
// them. In particular, every graph tool must pass graph:read and its attribute
// policy before the graph pipeline can run.
func (a *API) requireMCPNativeAccess(w http.ResponseWriter, r *http.Request, p authz.Principal, name string) bool {
	perms := mcpNativePermissions(name)
	if len(perms) == 0 {
		a.writeError(w, errStatus(http.StatusNotFound, "unknown or non-read-only tool"))
		return false
	}
	target := authz.Scope{TenantID: p.TenantID}
	for _, perm := range perms {
		if !p.Can(perm, target) {
			w.Header().Set("X-Trstctl-Audit-Status", a.denialAudit.record(r, p, perm))
			if a.auditMCPDenial(w, r, p, name, "forbidden") {
				a.writeProblem(w, deniedRoutePermission(perm))
			}
			return false
		}
		if err := a.checkABAC(r.Context(), r, p, perm, target); err != nil {
			if a.auditMCPDenial(w, r, p, name, "policy") {
				a.writeError(w, err)
			}
			return false
		}
	}
	return true
}

func (a *API) mcpToolOptions(routes []route) []mcpserver.Option {
	opts := []mcpserver.Option{mcpserver.WithRESTTools(mcpRESTTools(routes), a.ai.be.MCPWriteTools), mcpserver.WithEvidenceTools(mcpEvidenceTools())}
	if a.ai.be.MCPWriteTools {
		opts = append(opts, mcpserver.WithWriteTools())
	}

	return opts
}

// RegisteredMCPRESTTools returns the full registration manifest for in-process
// coverage tooling. No caller identity, access grant or tenant is created.
// The operator-facing catalog always goes through mcpVisibleTools.
func (a *API) RegisteredMCPRESTTools() []mcpserver.RESTTool {
	if a.ai == nil {
		return nil
	}
	srv := mcpserver.New("", nil, nil, nil, nil, "", a.mcpToolOptions(a.routes())...)
	var registered []mcpserver.RESTTool
	for _, name := range srv.Tools() {
		if tool, ok := srv.RESTTool(name); ok {
			registered = append(registered, tool)
		}
	}
	return registered
}
