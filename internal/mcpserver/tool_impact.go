// SPDX-License-Identifier: BUSL-1.1

package mcpserver

// Impact tells clients which actions only read, which change state, and which
// need an independent decision because they may replace or remove existing
// data, change access, or act on a connected system.
type Impact string

const (
	Read        Impact = "read"
	Change      Impact = "change"
	Destructive Impact = "destructive"
)

// Impact classifies only registered tools. A disabled write tool has no entry.
func (s *Server) Impact(name string) (Impact, bool) {
	if route, ok := s.RESTTool(name); ok {
		return route.Impact(), true
	}
	if _, ok := s.tools[name]; ok || s.IsEvidenceTool(name) {
		return Read, true
	}
	if !s.IsWriteTool(name) {
		return "", false
	}
	switch name {
	case "issue_certificate", "rotate_certificate":
		// These tools use the dedicated lifecycle and dual-control policy.
		return Change, true
	default:
		return Destructive, true
	}
}

// A new mutation requires review until its exact operation, method and path
// have been classified. Matching all three prevents a route rename or method
// change from silently inheriting a less restrictive decision.
func (r RESTTool) Impact() Impact {
	if r.Method == "DELETE" {
		return Destructive
	}
	if !r.Mutation {
		return Read
	}
	if r.Method == "POST" && r.isAdditiveOperation() {
		return Change
	}
	return Destructive
}

// These routes add records or open a review. None can revoke, replace,
// deploy, retire, delete or directly grant existing access. Updates, even
// at the same path, keep the default independent review.
func (r RESTTool) isAdditiveOperation() bool {
	switch r.OperationID {
	case "createOwner":
		return r.Path == "/api/v1/owners"
	case "createAccessChangeRequest":
		return r.Path == "/api/v1/access/requests"
	case "requestPAMCheckout":
		return r.Path == "/api/v1/access/checkouts"
	case "createIdentity":
		return r.Path == "/api/v1/identities"
	case "createPolicyVersion":
		return r.Path == "/api/v1/policy/versions"
	case "createSecretProject":
		return r.Path == "/api/v1/secrets/projects"
	case "createConnectorTarget":
		return r.Path == "/api/v1/connectors/targets"
	case "createSecret":
		return r.Path == "/api/v1/secrets/store"
	case "saveRehearsalScenario":
		return r.Path == "/api/v1/rehearsals/scenarios"
	default:
		return false
	}
}
