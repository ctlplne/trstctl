// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"strings"
	"time"
)

// bodyMode says where a command's request body comes from.
type bodyMode int

const (
	bodyNone               bodyMode = iota // no request body
	bodyFile                               // JSON body from -f <file> (or -f - for stdin)
	bodyOptionalFile                       // optional JSON body from -f <file> (or -f - for stdin)
	bodyCypher                             // positional argument(s) wrapped as {"query": ...}
	bodyIntentDigest                       // one positional digest wrapped as {"intent_digest": ...}
	bodyIntentDigestReason                 // digest + denial reason wrapped as an immutable decision
	bodyApprovalFile                       // exact legacy approval JSON from -f, including request ID + digest
	bodyCertificateFile                    // PEM certificate or JSON ingest body from -f
	bodyChangeSetFile                      // a change set written as YAML or JSON, from -f (A248)
	bodyChangeSetApply                     // that change set plus one positional plan digest, wrapped for apply
	bodyEnabledFlag                        // --enabled=true|false wrapped as {"enabled": bool}
	bodyUncertainRelease                   // --reason, --acknowledge and --approval-request-id wrapped as an uncertain-delivery release
)

// Command maps a CLI invocation to one API operation, so the command set is
// data-driven and provably at parity with the API route table.
type Command struct {
	Name          []string // command words, e.g. ["certificates","list"]
	Method        string   // HTTP method
	Path          string   // API path template, with {param} placeholders
	Query         []string // accepted query-parameter flag names
	RequiredQuery []string // query flags required before any request is sent
	Body          bodyMode
	ContentType   string // request body media type; empty means application/json
	ExampleFile   string // shown for -f in help; empty means request.json
	ReadOnly      bool   // true for POST-shaped reads that accept a structured body
	RawResponse   bool   // preserve exact signed/downloaded bytes; do not pretty-print JSON
	Action        string // fixed action validated for bodyApprovalFile commands
	Summary       string
	// RequestTimeout raises the default HTTP deadline for a command whose
	// synchronous, recoverable server operation can legitimately take longer.
	// Zero keeps the ordinary 30-second CLI bound.
	RequestTimeout time.Duration
}

// Destructive reports whether the command can remove, revoke, erase, zeroize,
// offboard, or otherwise run irreversible/destructive work and therefore needs
// an explicit --force acknowledgment in the CLI.
func (c Command) Destructive() bool {
	if c.Method == "GET" {
		return false
	}
	if c.Method == "DELETE" {
		return true
	}
	name := strings.Join(c.Name, " ")
	if strings.HasPrefix(name, "identities approve ") {
		return false
	}
	if name == "secrets deleted restore" {
		// A236-L4: restoring a deleted secret brings it back and removes
		// nothing; its group name only contains the "delete" marker.
		return false
	}
	if name == "connector target contain" || name == "identities compromise" || name == "identities compromise-retry" ||
		name == "discovery findings remove-distrusted-root" ||
		name == "discovery findings revoke-oauth-grant" || name == "discovery findings block-oauth-app" ||
		name == "discovery findings unblock-oauth-app" || name == "discovery findings replace-cloud-key" {
		return true
	}
	for _, marker := range []string{
		"bulk-revoke",
		"decommission",
		"delete",
		"erase",
		"managed-keys rotate",
		"offboard",
		"pqc campaigns close",
		"recover",
		"remediation playbooks run",
		"retire",
		"retention run",
		"revoke",
		"zeroize",
	} {
		if marker == "retire" {
			for _, part := range c.Name {
				if part == "retire" {
					return true
				}
			}
			continue
		}
		if strings.Contains(name, marker) {
			return true
		}
	}
	return false
}

// commandTable is the dispatchable command set. It is
// one command per core API operation (S3.3 surface), plus the thin-client
// entries for routes attached outside the static API table.
// Those attach-seam entries live in their own file so that
// PACKAGING-007's proprietary-algorithm placement rule keeps covering every
// line of this one.
var commandTable = buildCommandTable()

func buildCommandTable() []Command {
	out := make([]Command, 0, len(coreCommandTable)+len(licensedRouteCommands))
	out = append(out, coreCommandTable...)
	out = append(out, licensedRouteCommands...)
	return out
}

var coreCommandTable = []Command{
	{Name: []string{"capabilities", "list"}, Method: "GET", Path: "/api/v1/capabilities", Summary: "List this caller's product capability, runtime, and RBAC posture without QA internals"},
	{Name: []string{"owners", "create"}, Method: "POST", Path: "/api/v1/owners", Body: bodyFile, Summary: "Create an owner"},
	{Name: []string{"owners", "list"}, Method: "GET", Path: "/api/v1/owners", Query: []string{"limit", "cursor"}, Summary: "List owners"},
	{Name: []string{"owners", "get"}, Method: "GET", Path: "/api/v1/owners/{id}", Summary: "Get an owner"},
	{Name: []string{"owners", "update"}, Method: "PUT", Path: "/api/v1/owners/{id}", Body: bodyFile, Summary: "Replace an owner"},
	{Name: []string{"owners", "delete"}, Method: "DELETE", Path: "/api/v1/owners/{id}", Summary: "Delete an owner"},
	{Name: []string{"owners", "attest"}, Method: "POST", Path: "/api/v1/owners/{id}/attest", Body: bodyOptionalFile, Summary: "Attest the current owner application and environment"},
	{Name: []string{"owners", "assign"}, Method: "POST", Path: "/api/v1/ownership/assignments", Body: bodyFile, Summary: "Assign one accountable owner to 1-100 NHI inventory records with an attributed reason"},
	{Name: []string{"owners", "exceptions", "list"}, Method: "GET", Path: "/api/v1/identities/{id}/ownership-exceptions", Summary: "List temporary ownership-readiness exceptions for an identity"},
	{Name: []string{"owners", "exceptions", "grant"}, Method: "POST", Path: "/api/v1/identities/{id}/ownership-exceptions", Body: bodyFile, Summary: "Grant a reasoned, attributed, expiring ownership-readiness exception"},
	{Name: []string{"owners", "exceptions", "revoke"}, Method: "POST", Path: "/api/v1/identities/{id}/ownership-exceptions/{exception_id}/revoke", Body: bodyFile, Summary: "Revoke an ownership-readiness exception"},

	{Name: []string{"issuers", "create"}, Method: "POST", Path: "/api/v1/issuers", Body: bodyFile, Summary: "Create an issuer"},
	{Name: []string{"issuers", "list"}, Method: "GET", Path: "/api/v1/issuers", Query: []string{"limit", "cursor"}, Summary: "List issuers"},
	{Name: []string{"issuers", "capabilities"}, Method: "GET", Path: "/api/v1/issuers/capabilities", Summary: "Show what each issuer kind can do: discover, issue, renew, revoke, key handling, validation"},
	{Name: []string{"issuers", "get"}, Method: "GET", Path: "/api/v1/issuers/{id}", Summary: "Get an issuer"},

	{Name: []string{"ca", "ceremonies", "preview"}, Method: "POST", Path: "/api/v1/ca/ceremonies/preview", Body: bodyFile, Summary: "Review an exact CA key ceremony without writing state or creating a key"},
	{Name: []string{"ca", "ceremonies", "start"}, Method: "POST", Path: "/api/v1/ca/ceremonies", Body: bodyFile, Summary: "Start an m-of-n CA key ceremony"},
	{Name: []string{"ca", "ceremonies", "get"}, Method: "GET", Path: "/api/v1/ca/ceremonies/{id}", Summary: "Get a CA key ceremony"},
	{Name: []string{"ca", "ceremonies", "approve"}, Method: "POST", Path: "/api/v1/ca/ceremonies/{id}/approvals", Body: bodyNone, Summary: "Approve a CA key ceremony"},
	{Name: []string{"ca", "ceremonies", "cancel"}, Method: "POST", Path: "/api/v1/ca/ceremonies/{id}/cancel", Body: bodyFile, Summary: "Cancel a pending CA key ceremony with an audit reason"},
	{Name: []string{"ca", "discovery", "list"}, Method: "GET", Path: "/api/v1/ca/discovery", Summary: "List public and private CA discovery inventory"},
	{Name: []string{"ca", "authorities", "list"}, Method: "GET", Path: "/api/v1/ca/authorities", Summary: "List private CA authorities"},
	{Name: []string{"ca", "authorities", "create-root"}, Method: "POST", Path: "/api/v1/ca/authorities/roots", Body: bodyFile, Summary: "Create a signer-backed root CA after ceremony quorum"},
	{Name: []string{"ca", "authorities", "import-offline-root"}, Method: "POST", Path: "/api/v1/ca/authorities/offline-roots", Body: bodyFile, Summary: "Import an offline root CA certificate after ceremony quorum"},
	{Name: []string{"ca", "authorities", "import-existing"}, Method: "POST", Path: "/api/v1/ca/authorities/imported", Body: bodyFile, Summary: "Import an existing signer-backed CA certificate chain after ceremony quorum"},
	{Name: []string{"ca", "authorities", "prepare-import-csr"}, Method: "POST", Path: "/api/v1/ca/authorities/imported/csr", Body: bodyFile, Summary: "Reserve a tenant-bound signer key and public CSR for external CA signing"},
	{Name: []string{"ca", "authorities", "get-import-csr"}, Method: "GET", Path: "/api/v1/ca/authorities/imported/csr/{ceremony_id}", Summary: "Read a completed external-CA import CSR by ceremony"},
	{Name: []string{"ca", "authorities", "key-offer"}, Method: "POST", Path: "/api/v1/ca/authorities/imported/key-offer", Body: bodyFile, Summary: "Offer the signer's one-time import key for an approved import_ca_key ceremony"},
	{Name: []string{"ca", "authorities", "wrap-key"}, Summary: "Seal a CA's existing private key to a key offer on this machine; the key itself is never sent"},
	{Name: []string{"ca", "authorities", "import-key"}, Method: "POST", Path: "/api/v1/ca/authorities/imported/key", Body: bodyFile, Summary: "Take a sealed CA private key into signer custody and bind its approved chain"},
	{Name: []string{"ca", "authorities", "create-intermediate"}, Method: "POST", Path: "/api/v1/ca/authorities/intermediates", Body: bodyFile, Summary: "Create a signer-backed intermediate CA after ceremony quorum"},
	{Name: []string{"ca", "authorities", "offline-intermediate-csr"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/offline-intermediates/csr", Body: bodyFile, Summary: "Create a signer-backed intermediate CSR for an offline root"},
	{Name: []string{"ca", "authorities", "import-offline-intermediate"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/offline-intermediates", Body: bodyFile, Summary: "Import an offline-root-signed intermediate CA certificate"},
	{Name: []string{"ca", "authorities", "issue-intermediate-csr"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/intermediates/csr", Body: bodyFile, Summary: "Sign an external intermediate CA CSR from a private CA authority"},
	{Name: []string{"ca", "authorities", "standing-approvals", "list"}, Method: "GET", Path: "/api/v1/ca/authorities/{id}/upstream-standing-approvals", Summary: "List an authority's standing approvals for SPIRE upstream CA requests"},
	{Name: []string{"ca", "authorities", "standing-approvals", "grant"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/upstream-standing-approvals", Body: bodyFile, Summary: "Grant a SPIRE server's standing approval after its ceremony reached quorum"},
	{Name: []string{"ca", "authorities", "standing-approvals", "revoke"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/upstream-standing-approvals/{approval_id}/revoke", Body: bodyFile, Summary: "Revoke a standing approval at once; the next CA CSR needs a ceremony again"},
	{Name: []string{"ca", "authorities", "rotate-preview"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/rotate/preview", Body: bodyFile, Summary: "Review an exact zero-downtime CA rotation without changing authority state"},
	{Name: []string{"ca", "authorities", "rotate"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/rotate", Body: bodyFile, Summary: "Activate zero-downtime CA rotation to a signer-backed successor"},
	{Name: []string{"ca", "authorities", "rekey"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/rekey", Body: bodyFile, Summary: "Re-key a signer-backed private CA authority after ceremony quorum"},
	{Name: []string{"ca", "authorities", "revoke"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/revoke", Body: bodyFile, Summary: "Revoke a signer-backed CA authority's key after ceremony quorum"},
	{Name: []string{"ca", "authorities", "cross-sign"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/cross-sign", Body: bodyFile, Summary: "Cross-sign a CA certificate with a signer-backed authority"},
	{Name: []string{"ca", "cross-signs", "get"}, Method: "GET", Path: "/api/v1/ca/cross-signs/{id}", Summary: "Read a durable CA cross-certificate by ceremony ID"},
	{Name: []string{"ca", "authorities", "import-offline-cross-sign"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/offline-cross-signs", Body: bodyFile, Summary: "Verify and import an offline-root cross-certificate"},
	{Name: []string{"ca", "authorities", "rekey-offline-root"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/offline-rekey", Body: bodyFile, Summary: "Activate an offline-root successor with bidirectional cross-signatures"},
	{Name: []string{"ca", "offline-rekeys", "get"}, Method: "GET", Path: "/api/v1/ca/offline-rekeys/{id}", Summary: "Recover an offline-root successor and both public cross-certificates by ceremony ID"},
	{Name: []string{"ca", "authorities", "issue"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/issue", Body: bodyFile, Summary: "Issue a leaf certificate from a private CA authority"},
	{Name: []string{"ca", "authorities", "evaluate-leaf"}, Method: "POST", Path: "/api/v1/ca/authorities/{id}/issue/evaluate", Body: bodyFile, Summary: "Decide whether a CA authority would issue a leaf request, without signing"},
	{Name: []string{"acme", "dns-01", "providers"}, Method: "GET", Path: "/api/v1/acme/dns-01/providers", Summary: "List served ACME DNS-01 provider coverage"},
	{Name: []string{"acme", "dns-01", "provider-configs", "create"}, Method: "POST", Path: "/api/v1/acme/dns-01/provider-configs", Body: bodyFile, Summary: "Create a DNS-01 provider config using secret references"},
	{Name: []string{"acme", "dns-01", "provider-configs", "list"}, Method: "GET", Path: "/api/v1/acme/dns-01/provider-configs", Summary: "List DNS-01 provider configs"},
	{Name: []string{"acme", "dns-01", "provider-configs", "get"}, Method: "GET", Path: "/api/v1/acme/dns-01/provider-configs/{id}", Summary: "Get a DNS-01 provider config"},
	{Name: []string{"acme", "dns-01", "provider-configs", "update"}, Method: "PUT", Path: "/api/v1/acme/dns-01/provider-configs/{id}", Body: bodyFile, Summary: "Replace a DNS-01 provider config using secret references"},
	{Name: []string{"acme", "dns-01", "provider-configs", "delete"}, Method: "DELETE", Path: "/api/v1/acme/dns-01/provider-configs/{id}", Summary: "Delete a DNS-01 provider config"},
	{Name: []string{"acme", "dns-01", "provider-configs", "qualification", "preview"}, Method: "POST", Path: "/api/v1/acme/dns-01/provider-configs/{id}/qualification/preview", Body: bodyFile, ReadOnly: true, Summary: "Review the exact DNS-01 provider probe without publishing a record"},
	{Name: []string{"acme", "dns-01", "provider-configs", "qualification", "run"}, Method: "POST", Path: "/api/v1/acme/dns-01/provider-configs/{id}/qualification-runs", Body: bodyFile, Summary: "Publish, verify, and clean up a server-generated DNS-01 probe"},
	{Name: []string{"acme", "dns-01", "provider-configs", "qualification", "history"}, Method: "GET", Path: "/api/v1/acme/dns-01/provider-configs/{id}/qualification-runs", Summary: "List sanitized DNS-01 provider qualification history"},
	{Name: []string{"acme", "dns-01", "qualification", "retry-cleanup"}, Method: "POST", Path: "/api/v1/acme/dns-01/qualification-runs/{run_id}/retry-cleanup", Body: bodyNone, Summary: "Retry cleanup for one failed DNS-01 provider qualification"},
	{Name: []string{"operations", "renewal-slo"}, Method: "GET", Path: "/api/v1/operations/renewal-slo", Summary: "Show renewal success SLO and error-budget burn over the measurement window"},
	{Name: []string{"endpoints", "verifications"}, Method: "GET", Path: "/api/v1/endpoints/verifications", Summary: "List observed endpoint identity: what each listener is actually serving, per vantage"},
	{Name: []string{"endpoints", "verifications", "get"}, Method: "GET", Path: "/api/v1/endpoints/verifications/{id}", Summary: "Get one signed relay verification result"},
	{Name: []string{"observers", "register"}, Method: "POST", Path: "/api/v1/observers", Body: bodyFile, Summary: "Register an external observer that reports what endpoints serve and receives rotation and rollback events"},
	{Name: []string{"observers", "list"}, Method: "GET", Path: "/api/v1/observers", Summary: "List the tenant's external observers"},
	{Name: []string{"observers", "update"}, Method: "PUT", Path: "/api/v1/observers/{id}", Body: bodyFile, Summary: "Replace an external observer's configuration"},
	{Name: []string{"observations", "record"}, Method: "POST", Path: "/api/v1/observations", Body: bodyFile, Summary: "Report what an observer saw at an endpoint; trstctl compares it with the certificate deployed there"},
	{Name: []string{"observations", "list"}, Method: "GET", Path: "/api/v1/observations", Query: []string{"observer_id", "endpoint", "fingerprint", "limit"}, Summary: "List external observations and their verdicts"},
	{Name: []string{"spiffe", "upstream-jwt-keys", "publish"}, Method: "POST", Path: "/api/v1/spiffe/upstream-jwt-keys", Body: bodyFile, Summary: "Publish a SPIRE server's JWT signing key under its upstream standing approval and get the unexpired keys of that trust domain"},
	{Name: []string{"spiffe", "upstream-jwt-keys", "revoke"}, Method: "POST", Path: "/api/v1/spiffe/upstream-jwt-keys/revoke", Body: bodyFile, Summary: "Revoke a published SPIRE JWT signing key so no SPIRE server is served it again"},
	{Name: []string{"compliance", "report-runs", "legal-hold"}, Method: "POST", Path: "/api/v1/compliance/report-runs/{id}/legal-hold", Body: bodyFile, Summary: "Hold a completed report run's signed report so the report retention leaves it"},
	{Name: []string{"compliance", "report-runs", "release-hold"}, Method: "DELETE", Path: "/api/v1/compliance/report-runs/{id}/legal-hold", Summary: "Release a report run's legal hold back to the report retention"},
	{Name: []string{"archives", "legal-holds", "place"}, Method: "POST", Path: "/api/v1/archives/legal-holds", Body: bodyFile, Summary: "Hold one archive object in the bucket with an S3 legal hold"},
	{Name: []string{"archives", "legal-holds", "release"}, Method: "DELETE", Path: "/api/v1/archives/legal-holds/{id}", Summary: "Release an archive object's S3 legal hold"},
	{Name: []string{"archives", "legal-holds", "list"}, Method: "GET", Path: "/api/v1/archives/legal-holds", Summary: "List archive legal holds and what the bucket read back"},
	{Name: []string{"spiffe", "upstream-jwt-keys", "list"}, Method: "GET", Path: "/api/v1/spiffe/upstream-jwt-keys", Query: []string{"ca_authority_id"}, Summary: "List the unexpired JWT signing keys of the caller's trust domain (every trust domain for an operator holding no standing approval)"},
	{Name: []string{"endpoints", "key-custody"}, Method: "GET", Path: "/api/v1/endpoints/key-custody", Summary: "List where each deployment target's private key is generated: host agent or control plane"},
	{Name: []string{"enrollment", "diagnostics"}, Method: "GET", Path: "/api/v1/enrollment/diagnostics", Summary: "List recent enrollment refusals with the failing step, cause and remediation"},
	{Name: []string{"enrollment", "diagnostics", "support-addendum"}, Method: "GET", Path: "/api/v1/enrollment/diagnostics/support-addendum", Summary: "Get the authorized aggregate-only support-bundle addendum"},
	{Name: []string{"enrollment", "diagnostics", "prove-fixed"}, Method: "POST", Path: "/api/v1/enrollment/diagnostics/{id}/prove-fixed", Body: bodyNone, Summary: "Queue a signed network verification for one exact failed enrollment"},
	{Name: []string{"protocols", "cmp", "qualify"}, Method: "POST", Path: "/api/v1/protocols/cmp/qualification", Body: bodyNone, ReadOnly: true, Summary: "Check CMP tenant, trust, RA, signer, profile, and capacity gates without sending a PKIMessage or writing state"},
	{Name: []string{"protocols", "spiffe", "qualify"}, Method: "POST", Path: "/api/v1/protocols/spiffe/qualification", Body: bodyNone, ReadOnly: true, Summary: "Check SPIFFE tenant, trust domain, Unix socket, registration, signer, and capacity gates without requesting an SVID or writing state"},
	{Name: []string{"protocols", "tsa", "qualify"}, Method: "POST", Path: "/api/v1/protocols/tsa/qualification", Body: bodyNone, ReadOnly: true, Summary: "Check timestamp endpoint, tenant, certificate, isolated signer, audit, and capacity gates without issuing a timestamp or writing state"},
	{Name: []string{"protocols", "tsa", "certificates", "list"}, Method: "GET", Path: "/api/v1/protocols/tsa/certificates", Summary: "List the timestamp authority's certificates and where relying parties check their status"},
	{Name: []string{"protocols", "tsa", "certificates", "rotate"}, Method: "POST", Path: "/api/v1/protocols/tsa/certificates/rotate", Body: bodyOptionalFile, Summary: "Move the timestamp authority onto a fresh signer-held key and certificate, optionally revoking the outgoing one"},
	{Name: []string{"protocols", "tsa", "certificates", "revoke"}, Method: "POST", Path: "/api/v1/protocols/tsa/certificates/{serial}/revoke", Body: bodyFile, Summary: "Revoke a timestamp authority certificate the authority no longer signs under"},
	{Name: []string{"platform", "dr-posture"}, Method: "GET", Path: "/api/v1/platform/dr-posture", Summary: "Report when this deployment's backup was last verified by re-hashing its artifacts"},
	{Name: []string{"platform", "upgrade-preflight"}, Method: "GET", Path: "/api/v1/platform/upgrade-preflight", Summary: "Check an upgrade of the database to the running binary: what it applies, what blocks it, how it is rolled back"},
	{Name: []string{"acme", "dns-01", "upstream-authorizations"}, Method: "GET", Path: "/api/v1/acme/dns-01/upstream-authorizations", Summary: "List upstream authorization freshness: when each identifier last actually validated vs last rode a reuse"},
	{Name: []string{"acme", "dns-01", "preflight"}, Method: "POST", Path: "/api/v1/acme/dns-01/preflight", Body: bodyFile, Summary: "Run DNS-01 propagation, CNAME, CAA, method, and wildcard policy preflight"},
	{Name: []string{"acme", "accounts", "list"}, Method: "GET", Path: "/api/v1/acme/accounts", Summary: "List the served ACME server's accounts with status, binding credential and order counts"},
	{Name: []string{"acme", "accounts", "orders"}, Method: "GET", Path: "/api/v1/acme/accounts/{id}/orders", Summary: "List one ACME account's orders with authorizations, challenges and the issued certificate record"},
	{Name: []string{"acme", "accounts", "deactivate"}, Method: "POST", Path: "/api/v1/acme/accounts/{id}/deactivate", Body: bodyNone, Summary: "Deactivate an ACME account and cancel its pending orders"},
	{Name: []string{"acme", "readiness"}, Method: "GET", Path: "/api/v1/acme/operator-plan", Summary: "Show whether this tenant's ACME server is ready, the one safe next step, and recovery guidance"},
	{Name: []string{"acme", "ari", "posture"}, Method: "GET", Path: "/api/v1/acme/ari/posture", Query: []string{"limit", "cursor"}, Summary: "Show ARI publication and lifecycle scheduler-consumption posture"},
	{Name: []string{"mdm", "scep", "status"}, Method: "GET", Path: "/api/v1/mdm/scep/status", Summary: "Show MDM SCEP policy and challenge telemetry status"},
	{Name: []string{"mdm", "scep", "policies", "preview-create"}, Method: "POST", Path: "/api/v1/mdm/scep/policies/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact MDM SCEP policy without writing state or contacting the MDM"},
	{Name: []string{"mdm", "scep", "policies", "create"}, Method: "POST", Path: "/api/v1/mdm/scep/policies", Body: bodyFile, Summary: "Create an MDM SCEP enrollment policy"},
	{Name: []string{"mdm", "scep", "policies", "list"}, Method: "GET", Path: "/api/v1/mdm/scep/policies", Summary: "List MDM SCEP enrollment policies"},
	{Name: []string{"mdm", "scep", "policies", "get"}, Method: "GET", Path: "/api/v1/mdm/scep/policies/{id}", Summary: "Get an MDM SCEP enrollment policy"},
	{Name: []string{"mdm", "scep", "policies", "preview-update"}, Method: "POST", Path: "/api/v1/mdm/scep/policies/{id}/preview", Body: bodyFile, ReadOnly: true, Summary: "Review replacing an exact MDM SCEP policy without writing state or contacting the MDM"},
	{Name: []string{"mdm", "scep", "policies", "update"}, Method: "PUT", Path: "/api/v1/mdm/scep/policies/{id}", Body: bodyFile, Summary: "Replace an MDM SCEP enrollment policy"},
	{Name: []string{"mdm", "scep", "policies", "delete"}, Method: "DELETE", Path: "/api/v1/mdm/scep/policies/{id}", Summary: "Delete an MDM SCEP enrollment policy"},
	{Name: []string{"mdm", "scep", "policies", "rotate-challenge"}, Method: "POST", Path: "/api/v1/mdm/scep/policies/{id}/rotate-challenge", Body: bodyNone, Summary: "Record MDM SCEP challenge rotation evidence"},
	{Name: []string{"mdm", "scep", "policies", "preview-rotation"}, Method: "POST", Path: "/api/v1/mdm/scep/policies/{id}/rotate-challenge/preview", Body: bodyNone, ReadOnly: true, Summary: "Review challenge rotation without writing state or generating challenge material"},
	{Name: []string{"external-cas", "list"}, Method: "GET", Path: "/api/v1/external-cas", Summary: "List configured upstream CA integrations"},
	{Name: []string{"external-cas", "issue"}, Method: "POST", Path: "/api/v1/external-cas/{id}/issue", Body: bodyFile, Summary: "Issue a certificate through an upstream CA integration"},
	{Name: []string{"external-cas", "adcs-requests", "ask"}, Method: "POST", Path: "/api/v1/external-cas/{id}/adcs-requests/{request_id}/approval-requests", Body: bodyFile, Summary: "Ask reviewers to approve approving or denying one held AD CS request"},
	{Name: []string{"external-cas", "adcs-requests", "decide"}, Method: "POST", Path: "/api/v1/external-cas/{id}/adcs-requests/{request_id}/decisions", Body: bodyFile, Summary: "Execute an approved decision: the issuer's relay approves or denies the request at the CA"},
	{Name: []string{"external-cas", "adcs-requests"}, Method: "GET", Path: "/api/v1/external-cas/{id}/adcs-requests", Summary: "List the requests an AD CS issuer's CA holds for a manager's approval, from the relay's latest read of its database"},
	{Name: []string{"external-cas", "adcs-decisions"}, Method: "GET", Path: "/api/v1/external-cas/{id}/adcs-decisions", Summary: "List an AD CS issuer's decisions: queued, decided with the CA's disposition, or failed"},
	{Name: []string{"external-cas", "held-issues"}, Method: "GET", Path: "/api/v1/external-cas/{id}/held-issues", Summary: "List issuances an issuer's CA holds for a manager's approval, with each CA request id"},
	{Name: []string{"external-cas", "held-issues", "resume"}, Method: "POST", Path: "/api/v1/external-cas/{id}/held-issues/{request_id}/resume", Summary: "Read a held request back from the CA and finish its issuance once a manager approved it"},
	{Name: []string{"kubernetes", "csr"}, Method: "GET", Path: "/api/v1/kubernetes/certificate-signing-requests", Summary: "Show native Kubernetes CertificateSigningRequest support"},
	{Name: []string{"kubernetes", "cert-manager-requests"}, Method: "GET", Path: "/api/v1/kubernetes/cert-manager-certificate-requests", Summary: "Show authenticated cert-manager CertificateRequest observations"},
	{Name: []string{"kubernetes", "trust-bundles"}, Method: "GET", Path: "/api/v1/kubernetes/trust-bundles", Summary: "Show Kubernetes trust-bundle distribution support"},
	{Name: []string{"kubernetes", "trust-rollouts", "start"}, Method: "POST", Path: "/api/v1/kubernetes/trust-rollouts", Body: bodyFile, Summary: "Roll a TrustBundle out to reported clusters, canary first"},
	{Name: []string{"kubernetes", "trust-rollouts", "list"}, Method: "GET", Path: "/api/v1/kubernetes/trust-rollouts", Summary: "List multi-cluster TrustBundle rollouts"},
	{Name: []string{"kubernetes", "trust-rollouts", "get"}, Method: "GET", Path: "/api/v1/kubernetes/trust-rollouts/{id}", Summary: "Show a TrustBundle rollout and each cluster's verified state"},
	{Name: []string{"kubernetes", "trust-rollouts", "pause"}, Method: "POST", Path: "/api/v1/kubernetes/trust-rollouts/{id}/pause", Summary: "Pause a TrustBundle rollout before its canary gate"},
	{Name: []string{"kubernetes", "trust-rollouts", "resume"}, Method: "POST", Path: "/api/v1/kubernetes/trust-rollouts/{id}/resume", Summary: "Resume a paused TrustBundle rollout"},
	{Name: []string{"setup", "protocols", "status"}, Method: "GET", Path: "/api/v1/setup/protocols", Summary: "Show the tenant-bound eval protocol profile status"},
	{Name: []string{"setup", "protocols", "activate"}, Method: "POST", Path: "/api/v1/setup/protocols/activate", Body: bodyNone, Summary: "Activate the tenant-bound eval protocol profile"},

	{Name: []string{"approval-requests", "list"}, Method: "GET", Path: "/api/v1/approval-requests", Query: []string{"status", "limit", "cursor"}, Summary: "List a paginated queue of genuine immutable operation approval requests"},
	{Name: []string{"approval-requests", "approve"}, Method: "POST", Path: "/api/v1/approval-requests/{id}/approvals", Body: bodyIntentDigest, Summary: "Approve an exact immutable request ID and intent digest"},
	{Name: []string{"approval-requests", "deny"}, Method: "POST", Path: "/api/v1/approval-requests/{id}/denials", Body: bodyIntentDigestReason, Summary: "Deny an exact immutable request with its digest and a review reason"},
	{Name: []string{"integrations", "slack", "status"}, Method: "GET", Path: "/api/v1/integrations/slack", Summary: "Show this tenant's Slack app install and approval channel"},
	{Name: []string{"integrations", "slack", "install"}, Method: "POST", Path: "/api/v1/integrations/slack/install", Summary: "Start installing the Slack app: prints Slack's consent URL, valid for ten minutes and once"},
	{Name: []string{"integrations", "slack", "channels"}, Method: "GET", Path: "/api/v1/integrations/slack/channels", Summary: "List the workspace channels the Slack app can see"},
	{Name: []string{"integrations", "slack", "approval-channel"}, Method: "PUT", Path: "/api/v1/integrations/slack/approval-channel", Body: bodyFile, Summary: "Pick the channel approval requests are posted to with Approve and Deny buttons"},
	{Name: []string{"integrations", "slack", "link-code"}, Method: "POST", Path: "/api/v1/integrations/slack/link-codes", Summary: "Get a one-time code that links your Slack user to you: type /trstctl link <code> in Slack"},
	{Name: []string{"integrations", "slack", "links"}, Method: "GET", Path: "/api/v1/integrations/slack/links", Summary: "List the Slack users linked to you; with connectors:write, every link in this tenant"},
	{Name: []string{"integrations", "slack", "unlink"}, Method: "DELETE", Path: "/api/v1/integrations/slack/links/{slack_user_id}", Summary: "End one Slack user's link, so its button presses no longer count as the member's"},
	{Name: []string{"integrations", "slack", "uninstall"}, Method: "DELETE", Path: "/api/v1/integrations/slack", Summary: "Remove this tenant's Slack app install, its user links and its approval messages"},

	{Name: []string{"identities", "create"}, Method: "POST", Path: "/api/v1/identities", Body: bodyFile, Summary: "Create an identity"},
	{Name: []string{"identities", "list"}, Method: "GET", Path: "/api/v1/identities", Query: []string{"limit", "cursor", "q", "kind", "include_summary"}, Summary: "List identities with optional search and complete status summary"},
	{Name: []string{"identities", "get"}, Method: "GET", Path: "/api/v1/identities/{id}", Summary: "Get an identity"},
	{Name: []string{"identities", "issuance-result"}, Method: "GET", Path: "/api/v1/identities/{id}/issuance-result", Query: []string{"request_key"}, Summary: "Read the public certificate result using the original issuance Idempotency-Key"},
	{Name: []string{"identities", "issuance-retry"}, Method: "POST", Path: "/api/v1/identities/{id}/issuance-retry", Body: bodyFile, Summary: "Grant one audited retry of the original failed issuance using its request_key and a reason"},
	{Name: []string{"identities", "deployment-evidence"}, Method: "GET", Path: "/api/v1/identities/{id}/deployment-evidence", Summary: "Read the certificate and historical receipt of the last completed deployment or restore"},
	{Name: []string{"operations", "dashboard"}, Method: "GET", Path: "/api/v1/operations/dashboard", Summary: "Show backup freshness, restore proof, queue lag, signer readiness, data freshness and dependency health"},
	{Name: []string{"operations", "ledger", "get"}, Method: "GET", Path: "/api/v1/operations/ledger/{id}", Summary: "Show one operation's causal chain and the retry and rollback that apply to exactly it"},
	{Name: []string{"operations", "ledger"}, Method: "GET", Path: "/api/v1/operations/ledger", Query: []string{"limit", "cursor", "state", "credential_type"}, Summary: "List rotations, deliveries, secret rotations and approvals in one normalized state, newest first (verified only on consumer evidence)"},
	{Name: []string{"identities", "revocation-report"}, Method: "GET", Path: "/api/v1/identities/{id}/revocation-report", Summary: "Report, per revoked certificate, the CA status, deployed material, new-connection rejection and existing-session termination"},
	{Name: []string{"identities", "application"}, Method: "GET", Path: "/api/v1/identities/{id}/application", Summary: "Show one certificate's application view: owner, profile, exact issuer, destination, what was seen and from where, approvals, next automated action, alerts and actions"},
	{Name: []string{"identities", "application", "approvals"}, Method: "GET", Path: "/api/v1/identities/{id}/application/approvals", Summary: "Show the certificate's pending approval decisions and exact intent digests"},
	{Name: []string{"identities", "application", "alerts"}, Method: "GET", Path: "/api/v1/identities/{id}/application/alerts", Summary: "Show the certificate's active alerts and suggested next steps"},
	{Name: []string{"identities", "transition-preview"}, Method: "POST", Path: "/api/v1/identities/{id}/transitions/preview", Body: bodyFile, ReadOnly: true, Summary: "Review the exact lifecycle transition plan without changing state"},
	{Name: []string{"identities", "transition"}, Method: "POST", Path: "/api/v1/identities/{id}/transitions", Body: bodyFile, Summary: "Apply a lifecycle transition"},
	{Name: []string{"identities", "renewal-resume"}, Method: "POST", Path: "/api/v1/identities/{id}/renewal/resume", Body: bodyFile, Summary: "Lift an operator rollback's renewal pause on one target; the resume is audited"},
	{Name: []string{"identities", "compromise-preview"}, Method: "POST", Path: "/api/v1/identities/{id}/compromise/preview", Body: bodyFile, ReadOnly: true, Summary: "Review exact issuing CAs and the deployed host leaf before key-compromise response"},
	{Name: []string{"identities", "compromise"}, Method: "POST", Path: "/api/v1/identities/{id}/compromise", Body: bodyFile, Summary: "Queue one reviewed CA revocation and exact host containment command"},
	{Name: []string{"identities", "compromise-status"}, Method: "GET", Path: "/api/v1/identities/{id}/compromise", Query: []string{"request_key"}, Summary: "Read independent CA and host results using the original compromise request key"},
	{Name: []string{"identities", "compromise-retry"}, Method: "POST", Path: "/api/v1/identities/{id}/compromise/retry", Body: bodyFile, Summary: "Re-queue the failed host containment or dead-lettered CA publication of one retained compromise command"},
	{Name: []string{"identities", "approve"}, Method: "POST", Path: "/api/v1/identities/{id}/approvals", Body: bodyApprovalFile, Summary: "Approve an identity action using its exact request ID and intent digest"},
	{Name: []string{"identities", "approve", "issue"}, Method: "POST", Path: "/api/v1/identities/{id}/approvals", Body: bodyApprovalFile, Action: "issue", Summary: "Approve an exact immutable identity issuance request"},
	{Name: []string{"identities", "approve", "rotate"}, Method: "POST", Path: "/api/v1/identities/{id}/approvals", Body: bodyApprovalFile, Action: "rotate", Summary: "Approve an exact immutable identity rotation request"},
	{Name: []string{"identities", "approve", "revoke"}, Method: "POST", Path: "/api/v1/identities/{id}/approvals", Body: bodyApprovalFile, Action: "revoke", Summary: "Approve an exact immutable identity revocation request"},
	{Name: []string{"identities", "bulk-revoke"}, Method: "POST", Path: "/api/v1/identities/bulk-revoke", Body: bodyFile, Summary: "Bulk revoke identities by id or criteria"},

	{Name: []string{"nhi", "inventory"}, Method: "GET", Path: "/api/v1/nhi/inventory", Summary: "List unified NHI inventory across certificates, keys, tokens, secrets, roles, webhooks, and workload identities"},
	{Name: []string{"nhi", "posture", "shadow"}, Method: "GET", Path: "/api/v1/nhi/posture/shadow", Summary: "List shadow, unmanaged, and unregistered NHI posture findings"},
	{Name: []string{"nhi", "policy", "compliance"}, Method: "GET", Path: "/api/v1/nhi/policy/compliance", Summary: "List NHI policy compliance violations for rotation, scope, geography, expiry, and business purpose"},
	{Name: []string{"nhi", "posture", "overprivilege"}, Method: "GET", Path: "/api/v1/nhi/posture/overprivilege", Summary: "List over-privileged NHIs with least-privilege recommendations"},
	{Name: []string{"nhi", "posture", "stale"}, Method: "GET", Path: "/api/v1/nhi/posture/stale", Query: []string{"unused_days"}, Summary: "List stale, unused, orphaned, and dormant NHI posture findings"},
	{Name: []string{"nhi", "posture", "static-credentials"}, Method: "GET", Path: "/api/v1/nhi/posture/static-credentials", Summary: "List long-lived and static NHI credential posture findings"},
	{Name: []string{"nhi", "posture", "automation"}, Method: "GET", Path: "/api/v1/nhi/posture/automation", Summary: "Show the automatic actions the tenant's nhi_posture rules ask for and the last automatic run of each"},
	{Name: []string{"nhi", "posture", "exposure", "probe"}, Method: "POST", Path: "/api/v1/nhi/posture/exposure/probe", Body: bodyFile, ExampleFile: "nhi-exposure-probe.json", Summary: "Probe exposed NHI endpoints for live reachability from a network relay"},
	{Name: []string{"discovery", "findings", "revoke-oauth-grant"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/oauth-grant/revoke", Body: bodyFile, Summary: "Revoke at the identity or SaaS provider the OAuth grant a discovery finding names"},
	{Name: []string{"discovery", "findings", "annotate"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/annotate", Body: bodyFile, Summary: "Write a leaked-secret finding back at the provider where the credential was seen"},
	{Name: []string{"discovery", "findings", "block-oauth-app"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/oauth-grant/block", Body: bodyFile, Summary: "Block at the identity or SaaS provider the application a discovery finding's OAuth grant names"},
	{Name: []string{"discovery", "findings", "unblock-oauth-app"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/oauth-grant/unblock", Body: bodyFile, Summary: "Unblock at the identity or SaaS provider the application a discovery finding's OAuth grant names"},
	{Name: []string{"discovery", "findings", "replace-cloud-key"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/cloud-key/replace", Body: bodyFile, ExampleFile: "cloud-key-replace.json", Summary: "Replace a discovered AWS IAM user key with a dynamic-secret role's short-lived credentials, and set the key Inactive"},
	{Name: []string{"nhi", "posture", "exposure", "attack-paths"}, Method: "POST", Path: "/api/v1/nhi/posture/exposure/attack-paths", Body: bodyFile, ExampleFile: "nhi-attack-paths.json", Summary: "Validate exposed NHI endpoints against the cloud account's own routes, network ACLs and security groups"},
	{Name: []string{"nhi", "posture", "stale", "handoff"}, Method: "POST", Path: "/api/v1/nhi/posture/stale/handoff", Body: bodyFile, ExampleFile: "nhi-handoff.json", Summary: "Hand stale NHIs to a new accountable owner and notify them"},
	{Name: []string{"nhi", "posture", "exposure"}, Method: "GET", Path: "/api/v1/nhi/posture/exposure", Summary: "List internet-exposed and insecure-deployment NHI posture findings"},
	{Name: []string{"nhi", "decommission"}, Method: "POST", Path: "/api/v1/nhi/decommission", Body: bodyFile, Summary: "Decommission NHIs from departure, vendor-term, or inactivity signals"},
	{Name: []string{"owners", "attribution"}, Method: "GET", Path: "/api/v1/ownership/attribution", Summary: "List NHI ownership attribution across human, team, vendor, and orphaned records"},
	{Name: []string{"policy", "versions", "create"}, Method: "POST", Path: "/api/v1/policy/versions", Body: bodyFile, Summary: "Author a lifecycle policy module version"},
	{Name: []string{"policy", "versions", "list"}, Method: "GET", Path: "/api/v1/policy/versions", Summary: "List authored and active lifecycle policy versions"},
	{Name: []string{"policy", "versions", "activate"}, Method: "POST", Path: "/api/v1/policy/versions/{id}/activate", Body: bodyFile, Summary: "Activate a lifecycle policy version"},
	{Name: []string{"policy", "versions", "rollback"}, Method: "POST", Path: "/api/v1/policy/versions/{id}/rollback", Body: bodyFile, Summary: "Rollback the active lifecycle policy version"},
	{Name: []string{"policy", "dry-run"}, Method: "POST", Path: "/api/v1/policy/dry-run", Body: bodyFile, Summary: "Validate and dry-run a candidate policy module with a bounded decision trace"},

	{Name: []string{"certificates", "ingest"}, Method: "POST", Path: "/api/v1/certificates", Body: bodyCertificateFile, Summary: "Ingest a PEM certificate or JSON import request"},
	{Name: []string{"certificates", "list"}, Method: "GET", Path: "/api/v1/certificates", Query: []string{"limit", "cursor", "expiring_before"}, Summary: "Query the certificate inventory"},
	{Name: []string{"certificates", "health"}, Method: "GET", Path: "/api/v1/certificates/health", Summary: "Show estate-wide certificate expiry and source health"},
	{Name: []string{"certificates", "validity-readiness"}, Method: "GET", Path: "/api/v1/certificates/validity-readiness", Summary: "Report whether each certificate keeps renewing, and which public TLS profiles request too long a validity, under the CA/Browser Forum's dated maximum validity"},
	{Name: []string{"certificates", "validity-readiness", "export"}, Method: "GET", Path: "/api/v1/certificates/validity-readiness/export", Summary: "Export the validity-readiness report as CSV naming its Baseline Requirements version"},
	{Name: []string{"revocation", "crls"}, Method: "GET", Path: "/api/v1/revocation/crls", Summary: "List published full, sharded, and delta CRL distribution artifacts"},
	{Name: []string{"revocation", "caches"}, Method: "GET", Path: "/api/v1/revocation/caches", Summary: "List signed segment-local CRL and OCSP cache freshness evidence"},
	{Name: []string{"revocation", "health"}, Method: "GET", Path: "/api/v1/revocation/health", Summary: "List signed network-relay CRL and OCSP endpoint health evidence"},
	{Name: []string{"revocation", "health", "probe"}, Method: "POST", Path: "/api/v1/revocation/health/probe", Summary: "Probe this tenant's CRL and OCSP endpoints now instead of at the next hourly sweep"},
	{Name: []string{"revocation", "relay-waits"}, Method: "GET", Path: "/api/v1/revocation/relay-waits", Summary: "List revocations waiting on an AD CS issuer's relay, naming the relay and why"},
	{Name: []string{"revocation", "rogue-certificates"}, Method: "GET", Path: "/api/v1/revocation/rogue-certificates", Summary: "List rogue and non-compliant certificate detection findings"},
	{Name: []string{"revocation", "rogue-certificates", "revoke"}, Method: "POST", Path: "/api/v1/revocation/rogue-certificates/revoke", Body: bodyFile, Summary: "Revoke a rogue certificate found in Certificate Transparency at the external CA that issued it"},
	{Name: []string{"revocation", "rogue-certificates", "takedown"}, Method: "POST", Path: "/api/v1/revocation/rogue-certificates/takedown", Body: bodyFile, Summary: "Queue removal of a rogue certificate from the connector target where trstctl installed it"},
	{Name: []string{"revocation", "ct-submit"}, Method: "POST", Path: "/api/v1/revocation/ct-submissions", Body: bodyFile, Summary: "Queue precertificate and certificate submission to Certificate Transparency logs"},
	{Name: []string{"certificates", "get"}, Method: "GET", Path: "/api/v1/certificates/{id}", Summary: "Get an inventoried certificate"},
	{Name: []string{"certificates", "key-vault-disable"}, Method: "POST", Path: "/api/v1/certificates/{id}/key-vault-disable", Body: bodyFile, Summary: "Disable the Key Vault certificate version this row was found as (not a revocation)"},
	{Name: []string{"certificates", "key-vault-disables"}, Method: "GET", Path: "/api/v1/certificates/{id}/key-vault-disables", Summary: "List a certificate's Key Vault disables; none is a revocation"},
	{Name: []string{"certificates", "key-attestation"}, Method: "GET", Path: "/api/v1/certificates/{id}/key-attestation", Summary: "Print a certificate's device-bound custody evidence for offline re-verification"},
	{Name: []string{"certificates", "new-request"}, Summary: "Create a post-quantum key (composite ML-DSA by default) and its certificate request on this machine; the key never leaves it"},
	{Name: []string{"certificates", "verify-key-attestation"}, Summary: "Re-check a certificate's device-bound custody claim on this machine against TPM roots you choose"},
	{Name: []string{"certificates", "assurance-record"}, Method: "GET", Path: "/api/v1/certificates/{id}/assurance-record", Summary: "Get a certificate's signed lifecycle assurance record: every stage with its evidence, and which stages were independently observed"},
	{Name: []string{"certificates", "verify-assurance-record"}, Summary: "Verify a saved assurance record offline against an audit JWK set you pinned"},
	{Name: []string{"certificates", "inventory-pki-secret"}, Method: "POST", Path: "/api/v1/certificates/pki-secret-recoveries", Body: bodyFile, ContentType: "application/x-pem-file", ExampleFile: "leaf.pem", Summary: "Give a historical PKI-secret leaf its inventory row from its public certificate"},
	{Name: []string{"certificates", "inventory-managed-ca"}, Method: "POST", Path: "/api/v1/certificates/managed-ca-recoveries", Body: bodyFile, ContentType: "application/x-pem-file", ExampleFile: "leaf.pem", Summary: "Give a serial-only managed CA leaf its inventory row from its public certificate"},
	{Name: []string{"certificates", "recover-der"}, Method: "POST", Path: "/api/v1/certificates/{id}/der-recovery", Body: bodyFile, Summary: "Recover an inventory row's certificate bytes from the tenant's CA mint or the endpoint it records"},
	{Name: []string{"certificates", "bulk-revoke"}, Method: "POST", Path: "/api/v1/certificates/bulk-revoke", Body: bodyFile, Summary: "Revoke exact certificates or explicitly selected lifecycle identities"},

	{Name: []string{"workloads", "attestation-challenge"}, Method: "POST", Path: "/api/v1/workloads/attestation-challenges", Body: bodyFile, ReadOnly: true, Summary: "Get a short-lived challenge for a TPM quote, for attested SVID, agent identity and SSH user certificate requests"},
	{Name: []string{"ephemeral", "attestation-challenge"}, Method: "POST", Path: "/api/v1/ephemeral/attestation-challenges", Body: bodyFile, ReadOnly: true, Summary: "Get a short-lived challenge for a TPM quote, for ephemeral credential requests"},
	{Name: []string{"access", "attestation-challenge"}, Method: "POST", Path: "/api/v1/access/attestation-challenges", Body: bodyFile, ReadOnly: true, Summary: "Get a short-lived challenge for a TPM quote, for privileged session requests"},
	{Name: []string{"workloads", "attester-trust-sources", "create"}, Method: "POST", Path: "/api/v1/workloads/attester-trust-sources", Body: bodyFile, Summary: "Create a tenant workload attester trust source"},
	{Name: []string{"workloads", "attester-trust-sources", "list"}, Method: "GET", Path: "/api/v1/workloads/attester-trust-sources", Summary: "List tenant workload attester trust sources"},
	{Name: []string{"workloads", "oidc-issuer"}, Method: "GET", Path: "/api/v1/workloads/oidc-issuer", Summary: "Show this tenant's published OpenID issuer, which a cloud registers to trust exchanged workload tokens"},
	{Name: []string{"workloads", "tokens", "introspect"}, Method: "POST", Path: "/api/v1/workloads/tokens/introspect", Body: bodyFile, ContentType: "application/x-www-form-urlencoded", ExampleFile: "introspect.form", Summary: "Introspect an opaque access token the token exchange issued (RFC 7662): -f names a form file holding token=<the token>"},
	{Name: []string{"workloads", "jwt-keys", "list"}, Method: "GET", Path: "/api/v1/workloads/jwt-keys", Summary: "List the workload JWT signing key's generations: active, next (published ahead), retiring or retired"},
	{Name: []string{"workloads", "jwt-keys", "rotate"}, Method: "POST", Path: "/api/v1/workloads/jwt-keys/rotate", Body: bodyFile, Summary: "Rotate the workload JWT signing key, publishing the next key ahead of signing and keeping the current one for a retain window"},
	{Name: []string{"workloads", "attester-trust-sources", "get"}, Method: "GET", Path: "/api/v1/workloads/attester-trust-sources/{id}", Summary: "Get a tenant workload attester trust source"},
	{Name: []string{"workloads", "attester-trust-sources", "update"}, Method: "PUT", Path: "/api/v1/workloads/attester-trust-sources/{id}", Body: bodyFile, Summary: "Replace a tenant workload attester trust source"},
	{Name: []string{"workloads", "attester-trust-sources", "rotate"}, Method: "POST", Path: "/api/v1/workloads/attester-trust-sources/{id}/rotate", Body: bodyFile, Summary: "Rotate workload attester trust material"},
	{Name: []string{"workloads", "attester-trust-sources", "revoke"}, Method: "POST", Path: "/api/v1/workloads/attester-trust-sources/{id}/revoke", Body: bodyFile, Summary: "Revoke a workload attester trust source"},
	{Name: []string{"workloads", "attester-trust-sources", "delete"}, Method: "DELETE", Path: "/api/v1/workloads/attester-trust-sources/{id}", Summary: "Delete a workload attester trust source"},
	{Name: []string{"workloads", "attested-issuance"}, Method: "POST", Path: "/api/v1/workloads/attested-issuance", Body: bodyFile, Summary: "Issue an attested X.509-SVID"},
	{Name: []string{"workloads", "attested-issuance", "preview"}, Method: "POST", Path: "/api/v1/workloads/attested-issuance/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact attested workload certificate request without side effects"},
	{Name: []string{"ssh", "status"}, Method: "GET", Path: "/api/v1/ssh/status", Summary: "Show SSH CA, KRL, and attestation workflow status"},
	{Name: []string{"ssh", "trust-fleet", "preview"}, Method: "POST", Path: "/api/v1/ssh/trust-fleet/preview", Body: bodyFile, ReadOnly: true, Summary: "Review the exact public CA and opted-in or skipped hosts without writing"},
	{Name: []string{"ssh", "trust-fleet", "request-approval"}, Method: "POST", Path: "/api/v1/ssh/trust-fleet/approvals", Body: bodyFile, Summary: "Request approval for the reviewed SSH trust plan and host roster"},
	{Name: []string{"ssh", "trust-fleet", "start"}, Method: "POST", Path: "/api/v1/ssh/trust-fleet/rollouts", Body: bodyFile, Summary: "Consume exact approval and queue the opted-in hosts' additive trust jobs"},
	{Name: []string{"ssh", "trust-fleet", "list"}, Method: "GET", Path: "/api/v1/ssh/trust-fleet/rollouts", Query: []string{"limit", "cursor"}, Summary: "List SSH fleet rollouts and their signed host results"},
	{Name: []string{"ssh", "trust-fleet", "show"}, Method: "GET", Path: "/api/v1/ssh/trust-fleet/rollouts/{id}", Summary: "Show pending, skipped, failed and verified host effects for one rollout"},
	{Name: []string{"ssh", "trust-rollout"}, Method: "POST", Path: "/api/v1/ssh/trust-rollouts", Body: bodyFile, Summary: "Record SSH trust rollout status from the agent-safe workflow"},
	{Name: []string{"ssh", "preview"}, Method: "POST", Path: "/api/v1/ssh/certificates/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact SSH host or user certificate request without side effects"},
	{Name: []string{"ssh", "issue"}, Method: "POST", Path: "/api/v1/ssh/certificates", Body: bodyFile, Summary: "Issue a reviewed SSH host or user certificate"},
	{Name: []string{"ssh", "preview-attested-user"}, Method: "POST", Path: "/api/v1/ssh/attested-user-certs/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact attestation-gated SSH user certificate request without side effects"},
	{Name: []string{"ssh", "issue-attested-user"}, Method: "POST", Path: "/api/v1/ssh/attested-user-certs", Body: bodyFile, Summary: "Issue an attestation-gated SSH user certificate"},
	{Name: []string{"ssh", "revoke"}, Method: "POST", Path: "/api/v1/ssh/certificates/revoke", Body: bodyFile, Summary: "Revoke an SSH certificate and publish KRL status"},
	{Name: []string{"ssh", "krl", "adopt"}, Method: "POST", Path: "/api/v1/ssh/krl/adoptions", Query: []string{"approval_request_id", "confirm_sha256"}, Body: bodyFile, ContentType: "application/octet-stream", ExampleFile: "predecessor.krl", Summary: "Carry a predecessor control plane's binary KRL into this one so hosts can move to its list"},
	{Name: []string{"ssh", "krl", "adoptions"}, Method: "GET", Path: "/api/v1/ssh/krl/adoptions", Summary: "List the predecessor KRLs this tenant adopted and whether each was reset"},
	{Name: []string{"ssh", "krl", "adoption"}, Method: "GET", Path: "/api/v1/ssh/krl/adoptions/{id}", Summary: "Read one adopted KRL with its release list, the exact revocations a signed reset would let hosts drop"},
	{Name: []string{"ssh", "krl", "reset"}, Method: "POST", Path: "/api/v1/ssh/krl/adoptions/{id}/reset", Body: bodyFile, Summary: "Take one adopted KRL out of the served list under a reset signed offline by a key hosts pin"},
	{Name: []string{"ssh", "krl", "receipts"}, Method: "GET", Path: "/api/v1/ssh/krl/receipts", Summary: "Compare the served KRL with the signed KRL receipt each enrolled host agent reports"},
	{Name: []string{"ssh", "retire-host"}, Method: "POST", Path: "/api/v1/ssh/hosts/retire", Body: bodyFile, Summary: "Record SSH host retirement evidence"},
	{Name: []string{"broker", "agent-identities", "preview"}, Method: "POST", Path: "/api/v1/broker/agent-identities/preview", Body: bodyFile, ReadOnly: true, Summary: "Review exact agent scopes and lifetime without verifying proof or issuing"},
	{Name: []string{"broker", "agent-identities", "list"}, Method: "GET", Path: "/api/v1/broker/agent-identities", Query: []string{"limit", "cursor", "q", "method", "state"}, Summary: "Read durable broker certificate history with server-owned expiry and lifecycle states"},
	{Name: []string{"broker", "agent-identities", "get"}, Method: "GET", Path: "/api/v1/broker/agent-identities/{id}", Summary: "Read original issuance facts and current lifecycle state for one broker certificate"},
	{Name: []string{"broker", "agent-identities", "issue"}, Method: "POST", Path: "/api/v1/broker/agent-identities", Body: bodyFile, Summary: "Issue a policy-gated AI/MCP agent identity"},
	{Name: []string{"broker", "agent-identities", "revoke"}, Method: "POST", Path: "/api/v1/broker/agent-identities/{id}/revoke", Body: bodyFile, Summary: "Revoke one agent identity in one call; relying parties refuse its next use"},
	{Name: []string{"ephemeral", "preview"}, Method: "POST", Path: "/api/v1/ephemeral/preview", Body: bodyFile, ReadOnly: true, Summary: "Preview an exact approval-gated JIT credential request without side effects"},
	{Name: []string{"ephemeral", "issue"}, Method: "POST", Path: "/api/v1/ephemeral", Body: bodyFile, Summary: "Open or complete an approval-gated JIT credential request"},
	{Name: []string{"ephemeral", "api-keys", "preview"}, Method: "POST", Path: "/api/v1/ephemeral/api-keys/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact short-TTL API key without minting a bearer"},
	{Name: []string{"ephemeral", "api-keys", "issue"}, Method: "POST", Path: "/api/v1/ephemeral/api-keys", Body: bodyFile, Summary: "Mint a reviewed short-TTL API key"},
	{Name: []string{"ephemeral", "approve"}, Method: "POST", Path: "/api/v1/ephemeral/{id}/approvals", Body: bodyApprovalFile, Action: "issue", Summary: "Approve an exact immutable ephemeral JIT request"},

	{Name: []string{"access", "cloud", "changes", "propose"}, Method: "POST", Path: "/api/v1/cloud-entitlements/changes", Body: bodyFile, Summary: "Propose an exact cloud machine key or restrictive policy change for human approval"},
	{Name: []string{"access", "cloud", "changes", "list"}, Method: "GET", Path: "/api/v1/cloud-entitlements/changes", Query: []string{"limit", "cursor", "finding_id"}, Summary: "List immutable cloud machine intents and native readback results"},
	{Name: []string{"access", "cloud", "changes", "get"}, Method: "GET", Path: "/api/v1/cloud-entitlements/changes/{id}", Summary: "Read a cloud machine change and approval binding"},
	{Name: []string{"access", "cloud", "changes", "execute"}, Method: "POST", Path: "/api/v1/cloud-entitlements/changes/{id}/execute", Body: bodyNone, Summary: "Consume exact human approval and queue a cloud machine change"},

	{Name: []string{"discovery", "sources", "create"}, Method: "POST", Path: "/api/v1/discovery/sources", Body: bodyFile, Summary: "Create a discovery source"},
	{Name: []string{"discovery", "capabilities"}, Method: "GET", Path: "/api/v1/discovery/capabilities", Summary: "List typed discovery source capabilities, prerequisites, and configuration fields"},
	{Name: []string{"discovery", "plans", "preview"}, Method: "POST", Path: "/api/v1/discovery/plans/preview", Body: bodyFile, Summary: "Validate and normalize a discovery plan without saving or scanning"},
	{Name: []string{"discovery", "segments", "create"}, Method: "POST", Path: "/api/v1/discovery/segments", Body: bodyFile, Summary: "Declare or update a discovery segment before creating a network or SSH source"},
	{Name: []string{"discovery", "sources", "list"}, Method: "GET", Path: "/api/v1/discovery/sources", Query: []string{"limit", "cursor"}, Summary: "List discovery sources"},
	{Name: []string{"discovery", "sources", "preflight"}, Method: "GET", Path: "/api/v1/discovery/sources/{id}/preflight", Summary: "Check whether a saved discovery source can run now and show exact blockers"},
	{Name: []string{"discovery", "schedules", "create"}, Method: "POST", Path: "/api/v1/discovery/schedules", Body: bodyFile, Summary: "Create a discovery schedule"},
	{Name: []string{"discovery", "schedules", "list"}, Method: "GET", Path: "/api/v1/discovery/schedules", Query: []string{"limit", "cursor"}, Summary: "List discovery schedules"},
	{Name: []string{"discovery", "schedules", "get"}, Method: "GET", Path: "/api/v1/discovery/schedules/{id}", Summary: "Get a discovery schedule"},
	{Name: []string{"discovery", "schedules", "pause"}, Method: "POST", Path: "/api/v1/discovery/schedules/{id}/pause", Summary: "Pause future discovery runs"},
	{Name: []string{"discovery", "schedules", "resume"}, Method: "POST", Path: "/api/v1/discovery/schedules/{id}/resume", Summary: "Resume a paused discovery schedule"},
	{Name: []string{"discovery", "schedules", "retire"}, Method: "POST", Path: "/api/v1/discovery/schedules/{id}/retire", Summary: "Permanently retire a discovery schedule"},
	{Name: []string{"discovery", "runs", "start"}, Method: "POST", Path: "/api/v1/discovery/runs", Body: bodyFile, Summary: "Start a discovery run"},
	{Name: []string{"discovery", "runs", "list"}, Method: "GET", Path: "/api/v1/discovery/runs", Query: []string{"limit", "cursor", "order"}, Summary: "List discovery runs by legacy ID or newest-first order"},
	{Name: []string{"discovery", "runs", "get"}, Method: "GET", Path: "/api/v1/discovery/runs/{id}", Summary: "Get a discovery run"},
	{Name: []string{"discovery", "runs", "retry"}, Method: "POST", Path: "/api/v1/discovery/runs/{id}/retry", Body: bodyNone, Summary: "Retry one terminal unsuccessful discovery run as a separate replacement"},
	{Name: []string{"discovery", "weak-key-audit", "run"}, Method: "POST", Path: "/api/v1/discovery/weak-key-audit/runs", Body: bodyNone, Summary: "Run the weak-key audit now, or show the one already queued or running"},
	{Name: []string{"discovery", "ct-monitoring", "get"}, Method: "GET", Path: "/api/v1/discovery/ct-monitoring", Query: []string{"limit", "cursor", "triage_status"}, Summary: "Get Certificate Transparency monitoring watchlist and finding status"},
	{Name: []string{"discovery", "ct-monitoring", "update"}, Method: "PUT", Path: "/api/v1/discovery/ct-monitoring", Body: bodyFile, Summary: "Create or replace Certificate Transparency monitoring watchlist"},
	{Name: []string{"discovery", "drift-remediation"}, Method: "GET", Path: "/api/v1/discovery/drift-remediation", Query: []string{"limit", "cursor", "triage_status"}, Summary: "Get drift remediation dashboard and operator decision evidence"},
	{Name: []string{"discovery", "drift-remediation", "decide"}, Method: "POST", Path: "/api/v1/discovery/drift-remediation/{id}/decision", Body: bodyFile, Summary: "Record an operator decision for a drift finding"},
	{Name: []string{"discovery", "monitoring"}, Method: "GET", Path: "/api/v1/discovery/monitoring", Summary: "Get continuous monitoring and inventory posture"},
	{Name: []string{"discovery", "coverage"}, Method: "GET", Path: "/api/v1/discovery/coverage", Query: []string{"class", "source_kind"}, Summary: "Get discovery coverage: observed, observable-unobserved, and structurally unobservable asset classes"},
	{Name: []string{"discovery", "coverage", "candidates"}, Method: "GET", Path: "/api/v1/discovery/coverage/candidates", Summary: "List addresses seen outside every declared segment, as candidates to declare"},
	{Name: []string{"discovery", "findings", "list"}, Method: "GET", Path: "/api/v1/discovery/findings", Query: []string{"limit", "cursor", "run_id", "source_kind", "kind", "triage_status", "distrust_entry", "key_strength", "fingerprint"}, Summary: "List discovery findings"},
	{Name: []string{"discovery", "findings", "claim"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/claim", Body: bodyFile, Summary: "Claim a discovery finding as managed"},
	{Name: []string{"discovery", "findings", "dismiss"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/dismiss", Body: bodyFile, Summary: "Dismiss a discovery finding"},
	{Name: []string{"discovery", "findings", "resolve"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/resolution", Body: bodyFile, Summary: "Investigate, record remediated, accept the risk until a time, or reopen a discovery finding"},
	{Name: []string{"discovery", "findings", "remove-distrusted-root"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/remove-distrusted-root", Body: bodyFile, Summary: "Queue removal of a distrusted root from the host trust store an agent found it in"},

	{Name: []string{"connectors", "catalog"}, Method: "GET", Path: "/api/v1/connectors/catalog", Summary: "List connector kinds"},
	{Name: []string{"connectors", "outbox-circuits"}, Method: "GET", Path: "/api/v1/connectors/outbox-circuits", Summary: "List outbox destination circuit breaker state"},
	{Name: []string{"connector", "target", "create"}, Method: "POST", Path: "/api/v1/connectors/targets", Body: bodyFile, Summary: "Create a deployment connector target"},
	{Name: []string{"connector", "target", "list"}, Method: "GET", Path: "/api/v1/connectors/targets", Summary: "List deployment connector targets"},
	{Name: []string{"connector", "target", "get"}, Method: "GET", Path: "/api/v1/connectors/targets/{id}", Summary: "Get a deployment connector target"},
	{Name: []string{"connector", "target", "update"}, Method: "PUT", Path: "/api/v1/connectors/targets/{id}", Body: bodyFile, Summary: "Replace a deployment connector target"},
	{Name: []string{"connector", "target", "impact"}, Method: "GET", Path: "/api/v1/connectors/targets/{id}/impact", Summary: "Show the certificates that deploy to a target and the open approvals a change to it supersedes"},
	{Name: []string{"connector", "target", "delete"}, Method: "DELETE", Path: "/api/v1/connectors/targets/{id}", Summary: "Delete a deployment connector target"},
	{Name: []string{"connector", "target", "bind"}, Method: "POST", Path: "/api/v1/identities/{id}/connector-target", Body: bodyFile, Summary: "Bind an identity to a deployment connector target"},
	{Name: []string{"connector", "target", "test"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/test", Body: bodyNone, Summary: "Preview connector target changes without writing"},
	{Name: []string{"connector", "target", "deploy"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/deploy", Body: bodyFile, Summary: "Deploy an identity through a connector target"},
	{Name: []string{"connector", "target", "rollback"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/rollback", Body: bodyFile, Summary: "Queue restoration of a proven connector predecessor"},
	{Name: []string{"connector", "target", "contain-preview"}, Method: "GET", Path: "/api/v1/connectors/targets/{id}/contain/preview", Summary: "Review exact host, agent and compromised leaf before containment"},
	{Name: []string{"connector", "target", "contain"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/contain", Body: bodyFile, Summary: "Queue the reviewed exact-fingerprint host stop"},
	{Name: []string{"connector", "target", "cancel"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/cancel", Body: bodyFile, Summary: "Withdraw queued and recall leased connector work on a target"},
	{Name: []string{"connector", "target", "purge-preview"}, Method: "GET", Path: "/api/v1/connectors/targets/{id}/purge/preview", Summary: "Review exact host, agent and compromised leaf before removing installed material"},
	{Name: []string{"connector", "target", "purge"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/purge", Body: bodyFile, Summary: "Queue the reviewed exact-fingerprint removal of installed certificate and key material"},
	{Name: []string{"connector", "target", "recovery-check"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/recovery-check", Body: bodyFile, Summary: "Ask a contained target's enrolled host whether it can bring the listener back"},
	{Name: []string{"connector", "target", "recovery-status"}, Method: "GET", Path: "/api/v1/connectors/targets/{id}/recovery-check", Summary: "Read the latest recovery check of a contained target"},
	{Name: []string{"connector", "target", "verification-suggestions"}, Method: "GET", Path: "/api/v1/connectors/targets/{id}/verification-suggestions", Summary: "List addresses where discovery saw a certificate delivered to a target, with the findings"},
	{Name: []string{"connector", "target", "confirm-verification-address"}, Method: "POST", Path: "/api/v1/connectors/targets/{id}/verification-address", Body: bodyFile, Summary: "Confirm a suggested address as a target's verification address"},
	{Name: []string{"notifications", "channels"}, Method: "GET", Path: "/api/v1/notification-channels", Summary: "List supported and configured notification channel families"},
	{Name: []string{"notifications", "channels", "create"}, Method: "POST", Path: "/api/v1/notification-channels", Body: bodyFile, Summary: "Create a tenant-authored notification channel using secret references"},
	{Name: []string{"notifications", "channels", "get"}, Method: "GET", Path: "/api/v1/notification-channels/{id}", Summary: "Get a tenant-authored notification channel"},
	{Name: []string{"notifications", "channels", "update"}, Method: "PUT", Path: "/api/v1/notification-channels/{id}", Body: bodyFile, Summary: "Replace a tenant-authored notification channel using secret references"},
	{Name: []string{"notifications", "channels", "delete"}, Method: "DELETE", Path: "/api/v1/notification-channels/{id}", Summary: "Delete a tenant-authored notification channel"},
	{Name: []string{"notifications", "channels", "test"}, Method: "POST", Path: "/api/v1/notification-channels/{id}/test", Body: bodyFile, Summary: "Queue a redacted notification channel test through the outbox"},
	{Name: []string{"notifications", "routing-policies", "create"}, Method: "POST", Path: "/api/v1/notification-routing-policies", Body: bodyFile, Summary: "Create a notification severity-to-channel routing policy"},
	{Name: []string{"notifications", "routing-policies", "preview"}, Method: "POST", Path: "/api/v1/notification-routing-policies/preview", Body: bodyFile, ReadOnly: true, Summary: "Review and fingerprint an exact routing-policy draft without saving or sending"},
	{Name: []string{"notifications", "routing-policies", "list"}, Method: "GET", Path: "/api/v1/notification-routing-policies", Summary: "List notification routing policies"},
	{Name: []string{"notifications", "routing-preview"}, Method: "GET", Path: "/api/v1/notification-routing-preview", Query: []string{"workspace", "owner_ref", "asset_ref", "severity"}, Summary: "Preview the effective asset-to-channel route without sending"},
	{Name: []string{"notifications", "routing-policies", "get"}, Method: "GET", Path: "/api/v1/notification-routing-policies/{id}", Summary: "Get a notification routing policy"},
	{Name: []string{"notifications", "routing-policies", "update"}, Method: "PUT", Path: "/api/v1/notification-routing-policies/{id}", Body: bodyFile, Summary: "Replace a notification routing policy"},
	{Name: []string{"notifications", "routing-policies", "delete"}, Method: "DELETE", Path: "/api/v1/notification-routing-policies/{id}", Summary: "Delete a notification routing policy"},
	{Name: []string{"notifications", "list"}, Method: "GET", Path: "/api/v1/notifications", Query: []string{"limit", "cursor", "status"}, Summary: "List notification inbox and dead-letter rows"},
	{Name: []string{"notifications", "get"}, Method: "GET", Path: "/api/v1/notifications/{id}", Summary: "Get a notification inbox row"},
	{Name: []string{"notifications", "read"}, Method: "POST", Path: "/api/v1/notifications/{id}/read", Summary: "Mark a notification as read"},
	{Name: []string{"notifications", "requeue"}, Method: "POST", Path: "/api/v1/notifications/{id}/requeue", Summary: "Requeue a dead-lettered notification dispatch"},
	{Name: []string{"connectors", "deliveries", "list"}, Method: "GET", Path: "/api/v1/connectors/deliveries", Query: []string{"limit", "cursor", "identity_id"}, Summary: "List connector delivery receipts"},
	{Name: []string{"connectors", "deliveries", "get"}, Method: "GET", Path: "/api/v1/connectors/deliveries/{id}", Summary: "Get a connector delivery receipt"},
	{Name: []string{"lifecycle", "endpoint-bindings", "preview"}, Method: "POST", Path: "/api/v1/lifecycle/endpoint-bindings/preview", Body: bodyFile, ReadOnly: true, Summary: "Review the exact issuer, custody, destination, and effects without changing state"},
	{Name: []string{"lifecycle", "endpoint-bindings", "create"}, Method: "POST", Path: "/api/v1/lifecycle/endpoint-bindings", Body: bodyFile, Summary: "Execute an endpoint binding using its exact preview fingerprint"},
	{Name: []string{"lifecycle", "automation-plan"}, Method: "GET", Path: "/api/v1/lifecycle/automation-plan", Summary: "Preview lifecycle scheduler timing, due work, safe controls, and recovery evidence without effects"},
	{Name: []string{"lifecycle", "rotation-runs", "list"}, Method: "GET", Path: "/api/v1/lifecycle/rotation-runs", Query: []string{"limit", "cursor", "identity_id"}, Summary: "List lifecycle rotation runs"},
	{Name: []string{"lifecycle", "rotation-runs", "get"}, Method: "GET", Path: "/api/v1/lifecycle/rotation-runs/{id}", Summary: "Get a lifecycle rotation run"},

	{Name: []string{"incidents", "executions", "execute"}, Method: "POST", Path: "/api/v1/incidents/executions", Body: bodyFile, Summary: "Refuse retired direct remediation and return H2 fleet-planning guidance"},
	{Name: []string{"incidents", "executions", "list"}, Method: "GET", Path: "/api/v1/incidents/executions", Query: []string{"limit", "cursor", "identity_id"}, Summary: "List incident execution evidence packs"},
	{Name: []string{"incidents", "executions", "get"}, Method: "GET", Path: "/api/v1/incidents/executions/{id}", Summary: "Get an incident execution evidence pack"},
	{Name: []string{"incidents", "executions", "close"}, Method: "POST", Path: "/api/v1/incidents/executions/{id}/close", Body: bodyFile, Summary: "Close an incident; naming the approved ServiceNow binding also resolves its ServiceNow incident"},
	{Name: []string{"incidents", "executions", "closure"}, Method: "GET", Path: "/api/v1/incidents/executions/{id}/closure", Summary: "Show an incident's closure and the state of its ServiceNow resolution"},
	{Name: []string{"incidents", "outbox-reconciliation-conflicts", "list"}, Method: "GET", Path: "/api/v1/incidents/outbox-reconciliation-conflicts", Summary: "List quarantined historical receiver-command conflicts without executable payloads"},
	{Name: []string{"incidents", "response-integrations", "dispatch"}, Method: "POST", Path: "/api/v1/incidents/response-integrations/dispatch", Body: bodyFile, Summary: "Dispatch an incident response packet to SIEM, SOAR, chat, and ITSM integrations"},
	{Name: []string{"incidents", "fleet-reissuance", "start"}, Method: "POST", Path: "/api/v1/incidents/fleet-reissuance-runs", Body: bodyFile, Summary: "Start exact-H1, signed-gate H2 compromise cohorts"},
	{Name: []string{"incidents", "fleet-reissuance", "preview"}, Method: "POST", Path: "/api/v1/incidents/fleet-reissuance-runs/preview", Body: bodyFile, ReadOnly: true, Summary: "Review the exact fleet plan and blockers without effects"},
	{Name: []string{"incidents", "fleet-reissuance", "list"}, Method: "GET", Path: "/api/v1/incidents/fleet-reissuance-runs", Query: []string{"limit", "cursor", "issuer_id"}, Summary: "List compromised-issuer fleet reissuance runs"},
	{Name: []string{"incidents", "fleet-reissuance", "get"}, Method: "GET", Path: "/api/v1/incidents/fleet-reissuance-runs/{id}", Summary: "Get a fleet reissuance evidence pack"},
	{Name: []string{"incidents", "fleet-reissuance", "pause"}, Method: "POST", Path: "/api/v1/incidents/fleet-reissuance-runs/{id}/pause", Body: bodyFile, Summary: "Pause H2 incident advancement without recalling leased work"},
	{Name: []string{"incidents", "fleet-reissuance", "resume"}, Method: "POST", Path: "/api/v1/incidents/fleet-reissuance-runs/{id}/resume", Body: bodyFile, Summary: "Resume at the retained signed H2 gate"},
	{Name: []string{"incidents", "fleet-reissuance", "rollback"}, Method: "POST", Path: "/api/v1/incidents/fleet-reissuance-runs/{id}/rollback", Body: bodyFile, Summary: "Roll back the current unrevoked incident cohort"},
	{Name: []string{"incidents", "fleet-reissuance", "evidence"}, Method: "GET", Path: "/api/v1/incidents/fleet-reissuance-runs/{id}/evidence", Summary: "Export fleet reissuance evidence"},
	{Name: []string{"changes", "plan"}, Method: "POST", Path: "/api/v1/changes/plan", Body: bodyChangeSetFile, ExampleFile: "change-set.yaml", ReadOnly: true, Summary: "Plan a reviewed change set (YAML or JSON): validate it, check every object's permission, and list exactly what applying it would do, with the plan digest to apply"},
	{Name: []string{"changes", "draft"}, Method: "POST", Path: "/api/v1/changes/draft", Body: bodyFile, ExampleFile: "draft-request.json", ReadOnly: true, Summary: "Draft a change set from a request with the configured AI model; it is planned like any other and never applied here"},
	{Name: []string{"changes", "apply"}, Method: "POST", Path: "/api/v1/changes/apply", Body: bodyChangeSetApply, ExampleFile: "change-set.yaml", Summary: "Apply a change set as it was planned; the plan digest you reviewed is required and a plan the tenant has moved past is refused"},
	{Name: []string{"rehearsals", "scenarios", "save"}, Method: "POST", Path: "/api/v1/rehearsals/scenarios", Body: bodyFile, Summary: "Save a failure scenario to rehearse: its kind, candidate, data set and the effect each step should have"},
	{Name: []string{"rehearsals", "scenarios", "list"}, Method: "GET", Path: "/api/v1/rehearsals/scenarios", Summary: "List the saved failure scenarios"},
	{Name: []string{"rehearsals", "scenarios", "show"}, Method: "GET", Path: "/api/v1/rehearsals/scenarios/{id}", Summary: "Show one saved failure scenario"},
	{Name: []string{"rehearsals", "scenarios", "revise"}, Method: "PUT", Path: "/api/v1/rehearsals/scenarios/{id}", Body: bodyFile, Summary: "Revise a saved failure scenario; its runs keep the revision they replayed"},
	{Name: []string{"rehearsals", "run"}, Method: "POST", Path: "/api/v1/rehearsals/scenarios/{id}/runs", Body: bodyFile, Summary: "Replay a scenario in one mode and record what it expected and observed; a mocked success is labeled mocked, never live"},
	{Name: []string{"rehearsals", "runs", "list"}, Method: "GET", Path: "/api/v1/rehearsals/scenarios/{id}/runs", Summary: "List a scenario's runs, newest first, with their labels"},
	{Name: []string{"rehearsals", "runs", "show"}, Method: "GET", Path: "/api/v1/rehearsals/runs/{id}", Summary: "Show one rehearsal run: versions, candidate, data set digest, expected effects and observations"},
	{Name: []string{"remediation", "playbooks"}, Method: "GET", Path: "/api/v1/remediation/playbooks", Summary: "List automated remediation playbooks"},
	{Name: []string{"remediation", "playbooks", "run"}, Method: "POST", Path: "/api/v1/remediation/playbooks/{id}/runs", Body: bodyFile, Summary: "Run an automated remediation playbook"},
	{Name: []string{"remediation", "playbook-runs", "list"}, Method: "GET", Path: "/api/v1/remediation/playbook-runs", Query: []string{"limit", "cursor", "playbook_id"}, Summary: "List remediation playbook run evidence"},
	{Name: []string{"remediation", "playbook-runs", "get"}, Method: "GET", Path: "/api/v1/remediation/playbook-runs/{id}", Summary: "Get a remediation playbook run evidence pack"},
	{Name: []string{"remediation", "owner-actions", "list"}, Method: "GET", Path: "/api/v1/remediation/owner-actions", Query: []string{"owner_id"}, Summary: "List owner-driven self-remediation actions"},
	{Name: []string{"remediation", "owner-actions", "accept"}, Method: "POST", Path: "/api/v1/remediation/owner-actions/{id}/accept", Body: bodyFile, Summary: "Accept an owner-driven self-remediation action"},
	{Name: []string{"itsm", "servicenow", "tickets", "create"}, Method: "POST", Path: "/api/v1/itsm/servicenow/tickets", Body: bodyFile, Summary: "Queue a ServiceNow ITSM ticket through the outbox"},
	{Name: []string{"breakglass", "issue-preview"}, Method: "POST", Path: "/api/v1/breakglass/issue-ceremonies/preview", Body: bodyFile, ReadOnly: true, Summary: "Review emergency request and deployment quorum readiness without effects"},
	{Name: []string{"breakglass", "issue-ceremony"}, Method: "POST", Path: "/api/v1/breakglass/issue-ceremonies", Body: bodyFile, Summary: "Start an exact-request-bound online break-glass ceremony"},
	{Name: []string{"breakglass", "issue"}, Method: "POST", Path: "/api/v1/breakglass/issue", Body: bodyFile, Summary: "Issue and audit a ceremony-approved online break-glass certificate"},
	{Name: []string{"breakglass", "issues", "list"}, Method: "GET", Path: "/api/v1/breakglass/issues", Query: []string{"limit", "cursor"}, Summary: "List recent online emergency certificate receipts without bundles"},
	{Name: []string{"breakglass", "issues", "get"}, Method: "GET", Path: "/api/v1/breakglass/issues/{id}", Summary: "Recover the signed online emergency bundle by ceremony ID"},
	{Name: []string{"breakglass", "rotation-ceremony"}, Method: "POST", Path: "/api/v1/breakglass/rotation-ceremonies", Body: bodyFile, Summary: "Start an exact break-glass CA rotation ceremony"},
	{Name: []string{"breakglass", "rotate"}, Method: "POST", Path: "/api/v1/breakglass/rotate", Body: bodyFile, Summary: "Rotate and bidirectionally cross-sign the break-glass CA"},
	{Name: []string{"breakglass", "cross-sign-ceremony"}, Method: "POST", Path: "/api/v1/breakglass/cross-sign-ceremonies", Body: bodyFile, Summary: "Start an exact target-bound break-glass cross-sign ceremony"},
	{Name: []string{"breakglass", "cross-sign"}, Method: "POST", Path: "/api/v1/breakglass/cross-sign", Body: bodyFile, Summary: "Cross-sign a CA with the active break-glass signer"},
	{Name: []string{"breakglass", "authority-receipts", "list"}, Method: "GET", Path: "/api/v1/breakglass/authority-receipts", Query: []string{"limit", "cursor"}, Summary: "List bounded emergency CA rotation and cross-sign receipts"},
	{Name: []string{"breakglass", "authority-receipts", "get"}, Method: "GET", Path: "/api/v1/breakglass/authority-receipts/{id}", Summary: "Recover an exact public emergency CA result by ceremony ID"},
	{Name: []string{"breakglass", "reconcile"}, Method: "POST", Path: "/api/v1/breakglass/reconcile", Body: bodyFile, Summary: "Reconcile signed offline break-glass bundles into audit"},

	{Name: []string{"editions", "status"}, Method: "GET", Path: "/api/v1/editions", Summary: "Show edition, license, and FIPS posture"},
	{Name: []string{"platform", "distribution"}, Method: "GET", Path: "/api/v1/platform/distribution", Summary: "Show self-hostable run-anywhere distribution posture"},
	{Name: []string{"platform", "tenant-key-domain", "status"}, Method: "GET", Path: "/api/v1/platform/tenant-key-domain", Summary: "Show this tenant's cryptographic custody and lifecycle status"},
	{Name: []string{"platform", "tenant-key-domain", "migrate"}, Method: "POST", Path: "/api/v1/platform/tenant-key-domain/migrate", Body: bodyFile, Summary: "Migrate this tenant to an independently wrapped cryptographic domain"},
	{Name: []string{"platform", "tenant-key-domain", "seal"}, Method: "POST", Path: "/api/v1/platform/tenant-key-domain/seal", Body: bodyNone, Summary: "Queue a bounded-worker seal for this tenant's cryptographic domain"},
	{Name: []string{"platform", "tenant-key-domain", "unseal"}, Method: "POST", Path: "/api/v1/platform/tenant-key-domain/unseal", Body: bodyNone, Summary: "Unseal this tenant through its configured operator wrapper"},
	{Name: []string{"platform", "tenant-key-domain", "rotate"}, Method: "POST", Path: "/api/v1/platform/tenant-key-domain/rotate", Body: bodyOptionalFile, Summary: "Rotate this tenant's domain key to a new generation (optional body names another wrapper)"},
	{Name: []string{"platform", "deployment-kek", "status"}, Method: "GET", Path: "/api/v1/platform/deployment-kek", Summary: "Show the deployment KEK's custody, generation and latest rotation"},
	{Name: []string{"platform", "deployment-kek", "rotate"}, Method: "POST", Path: "/api/v1/platform/deployment-kek/rotate", Body: bodyFile, Summary: "Rotate the deployment KEK under a configured wrapper (the operator tenant only)"},
	{Name: []string{"support", "enterprise"}, Method: "GET", Path: "/api/v1/support/enterprise", Summary: "Show enterprise support, SLA, and services posture"},
	{Name: []string{"managed-offering", "status"}, Method: "GET", Path: "/api/v1/managed-offering/status", Summary: "Show managed offering and provider-plane posture"},
	{Name: []string{"managed-offering", "tenants", "provision"}, Method: "POST", Path: "/api/v1/managed-offering/tenants", Body: bodyFile, Summary: "Provision a hosted tenant in the managed offering"},
	{Name: []string{"scale", "orchestration"}, Method: "GET", Path: "/api/v1/scale/orchestration", Summary: "Show high-volume orchestration posture for 100k-1M+ credentials"},
	{Name: []string{"scale", "ha-issuance"}, Method: "GET", Path: "/api/v1/scale/ha-issuance", Summary: "Show multi-region HA issuance posture"},

	{Name: []string{"access", "roles"}, Method: "GET", Path: "/api/v1/access/roles", Summary: "List access roles and scopes"},
	{Name: []string{"access", "roles", "define"}, Method: "PUT", Path: "/api/v1/access/roles/{name}", Body: bodyFile, Summary: "Define or redefine a tenant custom role from permissions you hold"},
	{Name: []string{"access", "roles", "delete"}, Method: "DELETE", Path: "/api/v1/access/roles/{name}", Summary: "Delete a tenant custom role no member holds"},
	{Name: []string{"access", "oidc-mapping"}, Method: "GET", Path: "/api/v1/access/oidc-mapping", Summary: "Show OIDC tenant and group mapping status"},
	{Name: []string{"access", "members", "list"}, Method: "GET", Path: "/api/v1/access/members", Query: []string{"limit", "cursor", "include_offboarded"}, Summary: "List tenant members"},
	{Name: []string{"access", "members", "upsert"}, Method: "PUT", Path: "/api/v1/access/members/{subject}", Body: bodyFile, Summary: "Onboard or update a tenant member"},
	{Name: []string{"access", "members", "offboard"}, Method: "POST", Path: "/api/v1/access/members/{subject}/offboard", Body: bodyFile, Summary: "Offboard a tenant member and revoke their API tokens"},
	{Name: []string{"access", "tokens", "list"}, Method: "GET", Path: "/api/v1/access/api-tokens", Query: []string{"limit", "cursor", "subject", "include_revoked"}, Summary: "List API token metadata"},
	{Name: []string{"access", "tokens", "create"}, Method: "POST", Path: "/api/v1/access/api-tokens", Body: bodyFile, Summary: "Mint a member API token"},
	{Name: []string{"access", "tokens", "revoke"}, Method: "DELETE", Path: "/api/v1/access/api-tokens/{id}", Summary: "Revoke an API token"},
	{Name: []string{"access", "bundles", "list"}, Method: "GET", Path: "/api/v1/access/bundles", Summary: "List access bundles with live grant and active run counts"},
	{Name: []string{"access", "bundles", "create"}, Method: "POST", Path: "/api/v1/access/bundles", Body: bodyFile, Summary: "Create an access bundle for custom agents, CI jobs or MCP servers"},
	{Name: []string{"access", "bundles", "get"}, Method: "GET", Path: "/api/v1/access/bundles/{id}", Summary: "Show an access bundle with its grants and recent runs"},
	{Name: []string{"access", "bundles", "update"}, Method: "PUT", Path: "/api/v1/access/bundles/{id}", Body: bodyFile, Summary: "Replace an access bundle at the revision you read"},
	{Name: []string{"access", "bundles", "delete"}, Method: "DELETE", Path: "/api/v1/access/bundles/{id}", Summary: "Delete an access bundle; its grants and runs stop at once"},
	{Name: []string{"access", "bundles", "grant"}, Method: "POST", Path: "/api/v1/access/bundles/{id}/grants", Body: bodyFile, Summary: "Give an access bundle to a user or a machine"},
	{Name: []string{"access", "bundles", "ungrant"}, Method: "DELETE", Path: "/api/v1/access/bundles/{id}/grants/{grant_id}", Query: []string{"reason"}, Summary: "Remove one grant of an access bundle"},
	{Name: []string{"access", "bundles", "standing-approvals", "list"}, Method: "GET", Path: "/api/v1/access/bundles/{id}/standing-approvals", Summary: "List a bundle's standing approvals for its delegated accounts"},
	{Name: []string{"access", "bundles", "standing-approvals", "grant"}, Method: "POST", Path: "/api/v1/access/bundles/{id}/standing-approvals", Body: bodyFile, Summary: "Approve in advance a bundle's runs' sessions to one delegated account as one role until a time"},
	{Name: []string{"access", "bundles", "standing-approvals", "revoke"}, Method: "POST", Path: "/api/v1/access/bundles/{id}/standing-approvals/{approval_id}/revoke", Body: bodyFile, Summary: "Revoke a standing approval and end the live sessions it approved"},
	{Name: []string{"access", "authority"}, Method: "GET", Path: "/api/v1/access/authority", Query: []string{"principal"}, RequiredQuery: []string{"principal"}, Summary: "Show a principal's effective authority through access bundles"},
	{Name: []string{"switching", "imports", "list"}, Method: "GET", Path: "/api/v1/switching/imports", Query: []string{"limit"}, Summary: "List switching imports with their counts and progress"},
	{Name: []string{"switching", "imports", "get"}, Method: "GET", Path: "/api/v1/switching/imports/{id}", Summary: "Show one switching import: counts, gaps and progress"},
	{Name: []string{"switching", "imports", "rows"}, Method: "GET", Path: "/api/v1/switching/imports/{id}/rows", Query: []string{"outcome", "watch_status", "after", "limit"}, Summary: "Page an import's rows: each row's outcome, reason, gaps, what it became and what its endpoints serve"},
	{Name: []string{"switching", "imports", "watch"}, Method: "POST", Path: "/api/v1/switching/imports/{id}/watch", Body: bodyOptionalFile, Summary: "Start a watch round: match every imported certificate to what its endpoints serve, or flag it"},
	{Name: []string{"switching", "waves", "preview"}, Method: "POST", Path: "/api/v1/switching/imports/{id}/waves/preview", Body: bodyFile, Summary: "Plan a renewal wave: the rows it moves to trstctl, the rows it leaves out and why, and what the other product must stop renewing"},
	{Name: []string{"switching", "waves", "cut-over"}, Method: "POST", Path: "/api/v1/switching/imports/{id}/waves", Body: bodyFile, Summary: "Cut over a previewed renewal wave: trstctl issues and renews its certificates from now on"},
	{Name: []string{"switching", "waves", "list"}, Method: "GET", Path: "/api/v1/switching/imports/{id}/waves", Summary: "List an import's renewal waves"},
	{Name: []string{"switching", "waves", "get"}, Method: "GET", Path: "/api/v1/switching/waves/{id}", Summary: "Show a renewal wave: each row's identity, what trstctl issued and what its endpoint serves"},
	{Name: []string{"switching", "waves", "rollback"}, Method: "POST", Path: "/api/v1/switching/waves/{id}/rollback", Body: bodyFile, Summary: "Roll a renewal wave back: withdraw queued deploys, pause trstctl's renewals, return the rows to watch-only"},
	{Name: []string{"access", "runs", "create"}, Method: "POST", Path: "/api/v1/access/runs", Body: bodyFile, Summary: "Mint a run's short-lived credential under live bundle grants"},
	{Name: []string{"access", "runs", "list"}, Method: "GET", Path: "/api/v1/access/runs", Query: []string{"principal", "bundle", "limit"}, Summary: "List runs with what each may do now"},
	{Name: []string{"access", "runs", "revoke"}, Method: "POST", Path: "/api/v1/access/runs/{id}/revoke", Summary: "Revoke a run's credential"},
	{Name: []string{"access", "activity"}, Method: "GET", Path: "/api/v1/access/activity", Query: []string{"bundle", "principal", "q", "limit", "cursor"}, Summary: "Search access bundle activity (metadata only)"},
	{Name: []string{"access", "activity", "export"}, Method: "GET", Path: "/api/v1/access/activity/export", Query: []string{"bundle", "principal", "q"}, Summary: "Export matching access bundle activity as one JSON document"},
	{Name: []string{"access", "sessions", "list"}, Method: "GET", Path: "/api/v1/access/sessions", Query: []string{"limit", "cursor"}, Summary: "List just-in-time privileged access sessions"},
	{Name: []string{"access", "targets", "list"}, Method: "GET", Path: "/api/v1/access/targets", Summary: "List privileged access targets"},
	{Name: []string{"access", "targets", "register"}, Method: "POST", Path: "/api/v1/access/targets", Body: bodyFile, Summary: "Register a tenant privileged access target"},
	{Name: []string{"access", "targets", "get"}, Method: "GET", Path: "/api/v1/access/targets/{target_type}/{id}", Summary: "Get a privileged access target"},
	{Name: []string{"access", "targets", "disable"}, Method: "POST", Path: "/api/v1/access/targets/{target_type}/{id}/disable", Body: bodyFile, Summary: "Disable a tenant privileged access target"},

	{Name: []string{"access", "auto-approval-rules", "list"}, Method: "GET", Path: "/api/v1/access/auto-approval-rules", Summary: "List automatic access review rules in ID order"},
	{Name: []string{"access", "auto-approval-rules", "save"}, Method: "PUT", Path: "/api/v1/access/auto-approval-rules/{id}", Body: bodyFile, Summary: "Save a scoped automatic review rule at its read revision"},
	{Name: []string{"access", "auto-approval-rules", "delete"}, Method: "DELETE", Query: []string{"revision"}, RequiredQuery: []string{"revision"}, Path: "/api/v1/access/auto-approval-rules/{id}", Summary: "Delete an automatic review rule at its read revision"},
	{Name: []string{"access", "folders", "list"}, Method: "GET", Path: "/api/v1/access/folders", Summary: "List account folders and their access templates"},
	{Name: []string{"access", "folders", "save"}, Method: "PUT", Path: "/api/v1/access/folders/{name}", Body: bodyFile, Summary: "Save an account folder at its read revision"},
	{Name: []string{"access", "folders", "delete"}, Method: "DELETE", Query: []string{"revision"}, RequiredQuery: []string{"revision"}, Path: "/api/v1/access/folders/{name}", Summary: "Delete an empty account folder at its read revision"},
	{Name: []string{"access", "gateway-pools", "list"}, Method: "GET", Path: "/api/v1/access/gateway-pools", Summary: "List gateway pools with each gateway's health and live sessions"},
	{Name: []string{"access", "gateway-pools", "save"}, Method: "PUT", Path: "/api/v1/access/gateway-pools/{name}", Body: bodyFile, Summary: "Save a gateway pool (members, draining) at its read revision"},
	{Name: []string{"access", "gateway-pools", "delete"}, Method: "DELETE", Query: []string{"revision"}, RequiredQuery: []string{"revision"}, Path: "/api/v1/access/gateway-pools/{name}", Summary: "Delete a gateway pool at its read revision"},
	{Name: []string{"access", "targets", "folder"}, Method: "POST", Path: "/api/v1/access/targets/{target_type}/{id}/folder", Body: bodyFile, Summary: "Move an account target into or out of a folder"},
	{Name: []string{"access", "templates", "list"}, Method: "GET", Path: "/api/v1/access/templates", Summary: "List access templates"},
	{Name: []string{"access", "templates", "create"}, Method: "POST", Path: "/api/v1/access/templates", Body: bodyFile, Summary: "Create an access template: a reason, the approvals a request needs and the longest session"},
	{Name: []string{"access", "templates", "get"}, Method: "GET", Path: "/api/v1/access/templates/{id}", Summary: "Get an access template"},
	{Name: []string{"access", "templates", "update"}, Method: "PUT", Path: "/api/v1/access/templates/{id}", Body: bodyFile, Summary: "Replace an access template at the revision you read"},
	{Name: []string{"access", "templates", "delete"}, Method: "DELETE", Path: "/api/v1/access/templates/{id}", Summary: "Delete an access template"},
	{Name: []string{"access", "emergency", "responders"}, Method: "GET", Path: "/api/v1/access/emergency/responders", Summary: "List the named responders who may open emergency access"},
	{Name: []string{"access", "emergency", "set-responders"}, Method: "PUT", Path: "/api/v1/access/emergency/responders", Body: bodyFile, Summary: "Replace the named emergency responders"},
	{Name: []string{"access", "emergency", "open"}, Method: "POST", Path: "/api/v1/access/emergency-sessions", Body: bodyFile, Summary: "Open emergency access at once as a named responder; every approver is notified and a post-incident review is required"},
	{Name: []string{"access", "emergency", "checkout"}, Method: "POST", Path: "/api/v1/access/emergency-checkouts", Body: bodyFile, Summary: "Release a break-glass account's credential once as a named responder; every approver is notified, check-in rotates it, and a post-incident review is required"},
	{Name: []string{"access", "emergency", "list"}, Method: "GET", Path: "/api/v1/access/emergency-sessions", Summary: "List emergency access grants with their post-incident reviews"},
	{Name: []string{"access", "reviews", "result"}, Method: "GET", Path: "/api/v1/access/reviews/{id}/result", Summary: "Get a completed access review's result, signed with the audit key"},
	{Name: []string{"access", "account-flags", "list"}, Method: "GET", Path: "/api/v1/access/account-flags", Query: []string{"status"}, Summary: "List brokered accounts flagged orphaned or unused, with what an approved action did"},
	{Name: []string{"access", "account-flags", "scan"}, Method: "POST", Path: "/api/v1/access/account-flags/scan", Summary: "Flag the tenant's orphaned and unused brokered accounts now"},
	{Name: []string{"access", "account-flags", "propose"}, Method: "POST", Path: "/api/v1/access/account-flags/{target_type}/{id}/actions", Body: bodyFile, Summary: "Propose reassign or rotate_disable for a flagged account, for approval"},
	{Name: []string{"access", "account-flags", "apply"}, Method: "POST", Path: "/api/v1/access/account-flags/{target_type}/{id}/actions/apply", Body: bodyFile, Summary: "Apply an approved action on a flagged account once"},
	{Name: []string{"access", "recordings", "search"}, Method: "GET", Path: "/api/v1/access/recordings/search", Query: []string{"q", "since", "until", "target_type", "target_id", "sessions", "limit"}, Summary: "Search session recordings: commands and output, SQL statements and results, desktop indexes (masked; every search is recorded)"},
	{Name: []string{"access", "signins", "list"}, Method: "GET", Path: "/api/v1/access/signins", Query: []string{"provider_id", "unexplained", "limit"}, Summary: "List the sign-ins bypass detection read for managed accounts, with what explained each"},
	{Name: []string{"access", "emergency", "review"}, Method: "POST", Path: "/api/v1/access/emergency-sessions/{id}/review", Body: bodyFile, Summary: "Record an emergency grant's post-incident review"},
	{Name: []string{"access", "discovery", "sources", "list"}, Method: "GET", Path: "/api/v1/access/discovery/sources", Summary: "List the providers whose targets privileged account discovery scans, with each one's last run"},
	{Name: []string{"access", "discovery", "sources", "save"}, Method: "PUT", Path: "/api/v1/access/discovery/sources/{provider_id}", Body: bodyFile, Summary: "Scan a provider's target for privileged accounts on demand (interval_seconds 0) or every interval; read-only"},
	{Name: []string{"access", "discovery", "sources", "delete"}, Method: "DELETE", Path: "/api/v1/access/discovery/sources/{provider_id}", Summary: "Stop scanning a provider's target; its runs and staged accounts stay"},
	{Name: []string{"access", "discovery", "scan"}, Method: "POST", Path: "/api/v1/access/discovery/sources/{provider_id}/runs", Body: bodyNone, Summary: "Scan a source's target now, read-only, and stage the privileged accounts it finds", RequestTimeout: 3 * time.Minute},
	{Name: []string{"access", "discovery", "runs", "list"}, Method: "GET", Path: "/api/v1/access/discovery/runs", Query: []string{"provider_id", "limit"}, Summary: "List discovery runs, newest first"},
	{Name: []string{"access", "discovery", "runs", "get"}, Method: "GET", Path: "/api/v1/access/discovery/runs/{id}", Summary: "Get a discovery run with the accounts it found added, removed or changed"},
	{Name: []string{"access", "discovery", "windows-local", "hosts"}, Method: "GET", Path: "/api/v1/access/discovery/windows-hosts", Query: []string{"after", "limit"}, Summary: "Page eligible enrolled hosts using Access read permission"},
	{Name: []string{"access", "discovery", "windows-local", "scan"}, Method: "POST", Path: "/api/v1/access/discovery/windows-hosts/{agent_id}/local-administrators/runs", Body: bodyNone, Summary: "Queue read-only local administrator inventory on an exact enrolled Windows host"},
	{Name: []string{"access", "discovery", "windows-local", "runs"}, Method: "GET", Path: "/api/v1/access/discovery/windows-hosts/{agent_id}/local-administrators/runs", Query: []string{"after", "limit"}, Summary: "Page retained Windows local administrator scans without full report bodies"},
	{Name: []string{"access", "discovery", "windows-local", "run"}, Method: "GET", Path: "/api/v1/access/discovery/windows-hosts/{agent_id}/local-administrators/runs/{id}", Summary: "Read a signed local administrator scan and exact delivery state"},
	{Name: []string{"access", "discovery", "hosts", "list"}, Method: "GET", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents", Query: []string{"after", "limit"}, Summary: "Page selected enrolled Windows hosts and their latest signed dependent inventory"},
	{Name: []string{"access", "discovery", "hosts", "save"}, Method: "PUT", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents/{agent_id}", Body: bodyFile, Summary: "Enable or disable read-only dependent inventory for an exact enrolled host"},
	{Name: []string{"access", "discovery", "hosts", "scan"}, Method: "POST", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents/{agent_id}/runs", Body: bodyNone, Summary: "Queue a read-only inventory of the AD account's service, task and IIS references on one host"},
	{Name: []string{"access", "discovery", "hosts", "run"}, Method: "GET", Path: "/api/v1/access/discovery/dependent-runs/{id}", Summary: "Read a retained signed native dependent inventory with per-family coverage and delivery state"},
	{Name: []string{"access", "discovery", "rotation", "preview"}, Method: "POST", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents/rotations/preview", Body: bodyFile, Summary: "Review a complete AD dependent rotation with explicit native restart order and local useful-work probes"},
	{Name: []string{"access", "discovery", "rotation", "pending"}, Method: "GET", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents/rotations/reviews/{id}", Query: []string{"approval_request_id"}, Summary: "Resume your exact reconciliation review and read its current approval"},
	{Name: []string{"access", "discovery", "rotation", "approval"}, Method: "POST", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents/rotations/approval", Body: bodyFile, Summary: "Request independent review of an exact designated AD reconciliation"},
	{Name: []string{"access", "discovery", "rotation", "review"}, Method: "GET", Path: "/api/v1/access/discovery/reconciliation-reviews/{id}", Summary: "Open the complete frozen reconciliation manifest before approval"},
	{Name: []string{"access", "discovery", "rotation", "queue"}, Method: "POST", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents/rotations", Body: bodyFile, Summary: "Queue the exact reviewed dependent rotation with single-phase acknowledgement"},
	{Name: []string{"access", "discovery", "rotation", "recovery-preview"}, Method: "GET", Path: "/api/v1/access/discovery/dependent-rotations/{id}/recoveries/preview", Query: []string{"step_id"}, Summary: "Review the exact next failed, uncertain or expired inverse effect without replacing its evidence"},
	{Name: []string{"access", "discovery", "rotation", "recovery-queue"}, Method: "POST", Path: "/api/v1/access/discovery/dependent-rotations/{id}/recoveries", Body: bodyFile, Summary: "Explicitly queue a fresh inverse lease for the exact reviewed retained effect"},
	{Name: []string{"access", "discovery", "rotation", "get"}, Method: "GET", Path: "/api/v1/access/discovery/dependent-rotations/{id}", Summary: "Read retained AD and native dependent rotation or inverse progress"},
	{Name: []string{"access", "discovery", "rotation", "steps"}, Method: "GET", Path: "/api/v1/access/discovery/dependent-rotations/{id}/steps", Query: []string{"after", "limit"}, Summary: "Page signed native step evidence, uncertainty and separate delivery state"},
	{Name: []string{"access", "discovery", "reviews", "open"}, Method: "POST", Path: "/api/v1/access/discovery/accounts/{account_id}/dependents/reviews", Body: bodyFile, Summary: "Open an exact native account review assembled from bounded pages, without resetting a password"},
	{Name: []string{"access", "discovery", "reviews", "get"}, Method: "GET", Path: "/api/v1/access/discovery/dependent-reviews/{id}", Summary: "Read complete native review coverage and its whole-account seal"},
	{Name: []string{"access", "discovery", "reviews", "approval-page"}, Method: "GET", Path: "/api/v1/access/discovery/reconciliation-reviews/{id}/pages/{page}", Summary: "Read one frozen native page using independent reconciliation approval permission"},
	{Name: []string{"access", "discovery", "reviews", "page"}, Method: "GET", Path: "/api/v1/access/discovery/dependent-reviews/{id}/pages/{page}", Summary: "Read one bounded native host/dependent review page"},
	{Name: []string{"access", "discovery", "reviews", "append"}, Method: "PUT", Path: "/api/v1/access/discovery/dependent-reviews/{id}/pages/{page}", Body: bodyFile, Summary: "Record the exact next immutable native review page in restart order"},
	{Name: []string{"access", "discovery", "reviews", "seal"}, Method: "POST", Path: "/api/v1/access/discovery/dependent-reviews/{id}/seal", Body: bodyFile, Summary: "Seal every selected host and dependent under one digest; no directory reset"},
	{Name: []string{"access", "discovery", "accounts"}, Method: "GET", Path: "/api/v1/access/discovery/accounts", Query: []string{"provider_id", "status", "include_removed"}, Summary: "List the privileged accounts discovery has staged"},
	{Name: []string{"access", "discovery", "import", "request"}, Method: "POST", Path: "/api/v1/access/discovery/imports", Body: bodyFile, Summary: "Request independent review of importing staged accounts into a folder; importing grants nothing"},
	{Name: []string{"access", "discovery", "import", "apply"}, Method: "POST", Path: "/api/v1/access/discovery/imports/{request_id}/apply", Body: bodyFile, Summary: "Apply an approved import with the approval's exact request ID and intent digest"},
	{Name: []string{"access", "discovery", "dismiss"}, Method: "POST", Path: "/api/v1/access/discovery/accounts/{id}/dismiss", Body: bodyFile, Summary: "Set a staged account aside with the reason; a scan that finds it changed stages it again"},
	{Name: []string{"access", "accounts"}, Method: "GET", Path: "/api/v1/access/accounts", Query: []string{"folder", "provider_id"}, Summary: "List the privileged accounts imported into folders"},
	{Name: []string{"access", "checkouts", "request"}, Method: "POST", Path: "/api/v1/access/checkouts", Body: bodyFile, Summary: "Request independent review of checking out a vaulted account's credential"},
	{Name: []string{"access", "checkouts", "reveal"}, Method: "POST", Path: "/api/v1/access/checkouts/{request_id}/reveal", Body: bodyFile, Summary: "Reveal an approved check-out's credential once, with the approval's exact ID and intent digest"},
	{Name: []string{"access", "checkouts", "checkin"}, Method: "POST", Path: "/api/v1/access/checkouts/{request_id}/checkin", Body: bodyNone, Summary: "Check a check-out in: the account is rotated so the revealed credential stops working"},
	{Name: []string{"access", "checkouts", "list"}, Method: "GET", Path: "/api/v1/access/checkouts", Summary: "List check-outs of vaulted accounts, newest first"},
	{Name: []string{"access", "checkouts", "get"}, Method: "GET", Path: "/api/v1/access/checkouts/{request_id}", Summary: "Get a check-out"},
	{Name: []string{"access", "targets", "health-check"}, Method: "POST", Path: "/api/v1/access/targets/{target_type}/{id}/health-check", Body: bodyNone, Summary: "Sign in once now with the credential a provider-backed target's provider holds, read-only, and show its health"},
	{Name: []string{"access", "sessions", "request"}, Method: "POST", Path: "/api/v1/access/session-requests", Body: bodyFile, Summary: "Request independent review for one privileged access session"},
	{Name: []string{"access", "sessions", "request-status"}, Method: "GET", Path: "/api/v1/access/session-requests/{id}", Summary: "Read the current approval progress of your privileged access request"},
	{Name: []string{"access", "sessions", "open"}, Method: "POST", Path: "/api/v1/access/sessions", Body: bodyFile, Summary: "Activate one approved privileged access session"},
	{Name: []string{"access", "sessions", "get"}, Method: "GET", Path: "/api/v1/access/sessions/{id}", Summary: "Get a privileged access session"},
	{Name: []string{"access", "sessions", "actions"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/actions", Query: []string{"limit", "cursor"}, Summary: "List command-rule decisions and exact human-review links without statement text or bound values"},
	{Name: []string{"access", "sessions", "revoke"}, Method: "POST", Path: "/api/v1/access/sessions/{id}/revoke", Body: bodyFile, Summary: "Request early revocation of a privileged access session"},
	{Name: []string{"access", "sessions", "terminate"}, Method: "POST", Path: "/api/v1/access/sessions/{id}/terminate", Body: bodyFile, Summary: "End another principal's live gateway session"},
	{Name: []string{"access", "sessions", "recording"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/recording", Summary: "Get a gateway session's recording index"},
	{Name: []string{"access", "sessions", "recording-verify"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/recording/verify", Summary: "Verify a sealed gateway session recording against its signed manifest"},
	{Name: []string{"access", "sessions", "recording-frames"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/recording/frames", Query: []string{"from", "limit", "wait"}, Summary: "Read a gateway session recording's frames by pages"},
	{Name: []string{"access", "sessions", "recording-index"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/recording/index", Query: []string{"q", "limit"}, Summary: "Search a gateway session recording's index: sign-ins, refused redirections, window titles"},
	{Name: []string{"access", "sessions", "recording-export"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/recording/export", Summary: "Export a sealed gateway session recording with its signed manifest"},
	{Name: []string{"access", "sessions", "recording-hold"}, Method: "POST", Path: "/api/v1/access/sessions/{id}/recording/legal-hold", Body: bodyFile, Summary: "Keep a gateway session recording past retention"},
	{Name: []string{"access", "sessions", "recording-release"}, Method: "DELETE", Path: "/api/v1/access/sessions/{id}/recording/legal-hold", Summary: "Release a gateway session recording's legal hold"},
	{Name: []string{"access", "sessions", "terminal-open"}, Method: "POST", Path: "/api/v1/access/sessions/{id}/terminals", Body: bodyFile, Summary: "Open a terminal on your SSH or Kubernetes session opened for the browser (a shell, or an exec in a pod); the control plane holds its ticket"},
	{Name: []string{"access", "sessions", "terminal-output"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}/output", Query: []string{"from", "wait"}, Summary: "Read a browser terminal's output from an offset, waiting up to wait seconds for more"},
	{Name: []string{"access", "sessions", "terminal-input"}, Method: "POST", Path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}/input", Body: bodyFile, Summary: "Type into a browser terminal (base64 data)"},
	{Name: []string{"access", "sessions", "terminal-resize"}, Method: "POST", Path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}/resize", Body: bodyFile, Summary: "Resize a browser terminal"},
	{Name: []string{"access", "sessions", "terminal-close"}, Method: "DELETE", Path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}", Summary: "Close a browser terminal; its session stays open"},
	{Name: []string{"access", "sessions", "pods"}, Method: "GET", Path: "/api/v1/access/sessions/{id}/pods", Query: []string{"namespace"}, Summary: "List the pods your Kubernetes session opened for the browser can see in a namespace (the provider's by default), with their containers"},
	{Name: []string{"access", "sessions", "query"}, Method: "POST", Path: "/api/v1/access/sessions/{id}/queries", Body: bodyFile, Summary: "Run SQL on your PostgreSQL or MySQL session opened for the browser, or a command on your MongoDB or Redis one (a JSON body with sql or command), through its gateway, and show the last result"},
	{Name: []string{"access", "requests", "create"}, Method: "POST", Path: "/api/v1/access/requests", Body: bodyFile, Summary: "Create an NHI access-change request with PR/change evidence"},
	{Name: []string{"access", "requests", "list"}, Method: "GET", Path: "/api/v1/access/requests", Query: []string{"limit", "cursor"}, Summary: "List NHI access-change requests"},
	{Name: []string{"access", "requests", "get"}, Method: "GET", Path: "/api/v1/access/requests/{id}", Summary: "Get an NHI access-change request"},
	{Name: []string{"access", "requests", "decide"}, Method: "POST", Path: "/api/v1/access/requests/{id}/decisions", Body: bodyFile, Summary: "Approve or deny an NHI access-change request"},
	{Name: []string{"access", "reviews", "start"}, Method: "POST", Path: "/api/v1/access/reviews", Body: bodyFile, Summary: "Start an NHI access certification campaign"},
	{Name: []string{"access", "reviews", "list"}, Method: "GET", Path: "/api/v1/access/reviews", Query: []string{"limit", "cursor"}, Summary: "List NHI access certification campaigns"},
	{Name: []string{"access", "reviews", "get"}, Method: "GET", Path: "/api/v1/access/reviews/{id}", Summary: "Get an NHI access certification campaign"},
	{Name: []string{"access", "reviews", "generate"}, Method: "POST", Path: "/api/v1/access/reviews/generate", Body: bodyFile, Summary: "Start an NHI access review built from who can reach a resource or from stale owner attestations"},
	{Name: []string{"access", "reviews", "decide"}, Method: "POST", Path: "/api/v1/access/reviews/{id}/items/{item_id}/decision", Body: bodyFile, Summary: "Record an NHI access-review item decision"},
	{Name: []string{"access", "reviews", "retry-revocation"}, Method: "POST", Path: "/api/v1/access/reviews/{id}/items/{item_id}/revocation-retry", Body: bodyFile, Summary: "Retry a revoke decision's failed revocation, with a reason"},

	{Name: []string{"profiles", "create"}, Method: "POST", Path: "/api/v1/profiles", Body: bodyFile, Summary: "Create a certificate profile version"},
	{Name: []string{"profiles", "list"}, Method: "GET", Path: "/api/v1/profiles", Summary: "List active certificate profiles"},
	{Name: []string{"profiles", "get-version"}, Method: "GET", Path: "/api/v1/profiles/{name}/versions/{version}", Summary: "Get a certificate-profile version"},
	{Name: []string{"profiles", "impact"}, Method: "GET", Path: "/api/v1/profiles/impact/{name}", Summary: "Show the certificates that use a profile and the open approvals a change to it supersedes"},
	{Name: []string{"profiles", "restore-preview"}, Method: "POST", Path: "/api/v1/profiles/{name}/versions/{version}/restore/preview", Body: bodyFile, Summary: "Review restoring a historical certificate-profile version without changing state"},
	{Name: []string{"profiles", "restore"}, Method: "POST", Path: "/api/v1/profiles/{name}/versions/{version}/restore", Body: bodyFile, Summary: "Restore a historical certificate profile as one new active version"},
	{Name: []string{"profiles", "approvals", "list"}, Method: "GET", Path: "/api/v1/profiles/approvals", Summary: "List parked profile create/edit approval requests (dual control)"},
	{Name: []string{"profiles", "approvals", "get"}, Method: "GET", Path: "/api/v1/profiles/approvals/{id}", Summary: "Get one parked profile create/edit approval request"},
	{Name: []string{"profiles", "approvals", "approve"}, Method: "POST", Path: "/api/v1/profiles/approvals/{id}/approvals", Body: bodyOptionalFile, Summary: "Approve a parked profile create/edit as a distinct reviewer; quorum applies the queued spec"},

	{Name: []string{"audit", "events"}, Method: "GET", Path: "/api/v1/audit/events", Query: []string{"tool", "feature_id", "action", "type", "since", "until", "as_of", "q", "limit", "window"}, Summary: "Query the audit log"},
	{Name: []string{"audit", "export"}, Method: "GET", Path: "/api/v1/audit/export", Query: []string{"tool", "feature_id", "action", "type", "since", "until", "as_of", "q", "limit", "window", "format", "anchor_log_from"}, Summary: "Export a signed audit bundle or record stream"},
	{Name: []string{"audit", "verification-keys"}, Method: "GET", Path: "/api/v1/audit/verification-keys", Summary: "Download and pin public keys for offline audit verification"},
	{Name: []string{"audit", "archives", "list"}, Method: "GET", Path: "/api/v1/audit/archives", Summary: "List the tenant's archived signed audit segments"},
	{Name: []string{"audit", "archives", "get"}, Method: "GET", Path: "/api/v1/audit/archives/{id}", Query: []string{"format"}, RawResponse: true, Summary: "Download one archived audit segment for offline verification (format=jws for the raw segment)"},
	{Name: []string{"audit", "anchors"}, Method: "GET", Path: "/api/v1/audit/anchors", Query: []string{"limit"}, Summary: "Show continuous audit anchoring and the tenant's recent anchors"},
	{Name: []string{"audit", "feeds", "set"}, Method: "PUT", Path: "/api/v1/audit/feeds/{id}", Body: bodyFile, Summary: "Configure a durable native Splunk HEC or Sentinel audit feed"},
	{Name: []string{"audit", "feeds", "preview"}, Method: "POST", Path: "/api/v1/audit/feeds/{id}/preview", Body: bodyFile, ReadOnly: true, Summary: "Validate and explain an exact audit feed without writing state or contacting the collector"},
	{Name: []string{"audit", "feeds", "list"}, Method: "GET", Path: "/api/v1/audit/feeds", Summary: "List audit-feed schedules, lag, retries, failures, and collector receipts"},
	{Name: []string{"compliance", "inventory-report"}, Method: "GET", Path: "/api/v1/compliance/inventory-report", Summary: "Get compliance and inventory reporting coverage"},
	{Name: []string{"compliance", "nhi-report"}, Method: "GET", Path: "/api/v1/compliance/nhi-report", Summary: "Get audit-ready NHI compliance mappings"},
	{Name: []string{"compliance", "report-schedules", "preview"}, Method: "POST", Path: "/api/v1/compliance/report-schedules/preview", Body: bodyFile, ReadOnly: true, Summary: "Review and fingerprint an exact report schedule without writing state or generating a report"},
	{Name: []string{"compliance", "report-schedules", "create"}, Method: "POST", Path: "/api/v1/compliance/report-schedules", Body: bodyFile, Summary: "Create a scheduled compliance or inventory report"},
	{Name: []string{"compliance", "report-schedules", "list"}, Method: "GET", Path: "/api/v1/compliance/report-schedules", Query: []string{"limit", "cursor"}, Summary: "List scheduled compliance and inventory reports"},
	{Name: []string{"compliance", "report-schedules", "pause"}, Method: "POST", Path: "/api/v1/compliance/report-schedules/{id}/pause", Summary: "Pause a report schedule while retaining its definition and evidence"},
	{Name: []string{"compliance", "report-schedules", "resume"}, Method: "POST", Path: "/api/v1/compliance/report-schedules/{id}/resume", Summary: "Resume a report schedule with a fresh full interval"},
	{Name: []string{"compliance", "report-schedules", "runs"}, Method: "GET", Path: "/api/v1/compliance/report-schedules/{id}/runs", Query: []string{"limit", "cursor"}, Summary: "List signed-report runs for one schedule"},
	{Name: []string{"compliance", "report-runs", "get"}, Method: "GET", Path: "/api/v1/compliance/report-runs/{id}", Summary: "Read one scheduled-report run receipt"},
	{Name: []string{"compliance", "report-runs", "download"}, Method: "GET", Path: "/api/v1/compliance/report-runs/{id}/artifact", RawResponse: true, Summary: "Write exact signed report bytes to stdout"},
	{Name: []string{"compliance", "report-runs", "requeue"}, Method: "POST", Path: "/api/v1/compliance/report-runs/{id}/requeue", Summary: "Requeue one failed report due edge"},
	{Name: []string{"compliance", "report-runs", "verify"}, Summary: "Verify a saved scheduled report run offline against the report signing key you pinned"},
	{Name: []string{"compliance", "report-signing-key"}, Method: "GET", Path: "/api/v1/compliance/report-signing-key", Summary: "Read the public key scheduled reports are signed with, to pin for offline verification"},
	{Name: []string{"compliance", "evidence-pack"}, Method: "GET", Path: "/api/v1/compliance/evidence-packs/{framework}", Summary: "Export a signed compliance evidence pack"},
	{Name: []string{"reports", "crypto-risk"}, Method: "GET", Path: "/api/v1/reports/crypto-risk", Query: []string{"limit"}, Summary: "Report every weak, distrusted or quantum-vulnerable key with its dependents, NIST IR 8547 deadline and migration plan, in priority order"},
	{Name: []string{"reports", "evidence"}, Method: "GET", Path: "/api/v1/reports/evidence/{kind}", Query: []string{"from", "through"}, Summary: "Render an evidence report (lifecycle, access, rotation, incident response or qualification) over a window, unsigned, for review before scheduling"},
	{Name: []string{"reports", "crypto-risk", "export"}, Method: "GET", Path: "/api/v1/reports/crypto-risk/export", Summary: "Export the cryptographic risk report as CSV, one row per key"},
	{Name: []string{"reports", "assurance"}, Method: "GET", Path: "/api/v1/reports/assurance", Query: []string{"days"}, Summary: "Report the tenant's credential assurance in plain language and its white-label brand, with changes since the last scheduled report"},

	{Name: []string{"privacy", "erasures", "erase"}, Method: "POST", Path: "/api/v1/privacy/subject-erasures", Body: bodyFile, Summary: "Erase direct subject personal data", RequestTimeout: 10 * time.Minute},
	{Name: []string{"privacy", "erasures", "preview"}, Method: "POST", Path: "/api/v1/privacy/subject-erasures/preview", Body: bodyFile, Summary: "Review direct subject erasure without writes"},
	{Name: []string{"privacy", "erasures", "list"}, Method: "GET", Path: "/api/v1/privacy/subject-erasures", Query: []string{"limit", "cursor"}, Summary: "List subject-erasure evidence"},
	{Name: []string{"privacy", "retention", "run"}, Method: "POST", Path: "/api/v1/privacy/retention-runs", Body: bodyNone, Summary: "Run non-audit personal-data retention", RequestTimeout: 10 * time.Minute},
	{Name: []string{"privacy", "retention", "preview"}, Method: "POST", Path: "/api/v1/privacy/retention-runs/preview", Body: bodyNone, Summary: "Review retention cutoffs and counts without writes"},
	{Name: []string{"privacy", "retention", "list"}, Method: "GET", Path: "/api/v1/privacy/retention-runs", Query: []string{"limit", "cursor"}, Summary: "List retention evidence"},
	{Name: []string{"privacy", "archives", "attest"}, Method: "POST", Path: "/api/v1/privacy/archive-erasure-attestations", Body: bodyFile, Summary: "Record backup/archive erasure evidence"},
	{Name: []string{"privacy", "archives", "list"}, Method: "GET", Path: "/api/v1/privacy/archive-erasure-attestations", Query: []string{"limit", "cursor", "subject_ref"}, Summary: "List backup/archive erasure evidence"},
	{Name: []string{"privacy", "export"}, Method: "POST", Path: "/api/v1/privacy/subject-exports", Body: bodyFile, Summary: "Export all records tied to a data subject"},
	{Name: []string{"privacy", "catalog"}, Method: "GET", Path: "/api/v1/privacy/catalog", Summary: "Get the personal-data catalog"},
	{Name: []string{"privacy", "event-protection", "status"}, Method: "GET", Path: "/api/v1/privacy/event-protection", Summary: "Read event-field protection state"},
	{Name: []string{"privacy", "event-protection", "preview"}, Method: "POST", Path: "/api/v1/privacy/event-protection/preview", Body: bodyFile, Summary: "Review opting in to event-field protection without writes"},
	{Name: []string{"privacy", "event-protection", "enable"}, Method: "POST", Path: "/api/v1/privacy/event-protection", Body: bodyFile, Summary: "Opt the tenant in to event-field protection"},

	{Name: []string{"graph", "nodes"}, Method: "GET", Path: "/api/v1/graph", Summary: "Get the credential graph"},
	{Name: []string{"graph", "reachable"}, Method: "GET", Path: "/api/v1/graph/reachable/{id}", Summary: "Nodes reachable from a node"},
	{Name: []string{"graph", "blast-radius"}, Method: "GET", Path: "/api/v1/graph/blast-radius/{id}", Summary: "Blast radius of a node"},
	{Name: []string{"graph", "who-can-reach"}, Method: "GET", Path: "/api/v1/graph/reachers/{id}", Summary: "Who can reach a node: the credentials, their holders and approvers, with evidence"},
	{Name: []string{"graph", "path"}, Method: "GET", Path: "/api/v1/graph/path", Query: []string{"from", "to"}, RequiredQuery: []string{"from", "to"}, Summary: "The shortest evidence path from one graph node to another"},
	{Name: []string{"owners", "import"}, Method: "POST", Path: "/api/v1/owners/import", Body: bodyFile, ContentType: "text/csv", ExampleFile: "ownership.csv", Summary: "Import ownership from CSV; fills in what is unrecorded and refuses to overwrite what a human attested"},
	{Name: []string{"owners", "ownership-conflicts"}, Method: "GET", Path: "/api/v1/owners/ownership-conflicts", Summary: "List unresolved ownership disagreements between recorded owners and an external source"},
	{Name: []string{"owners", "resolve-conflict"}, Method: "POST", Path: "/api/v1/owners/ownership-conflicts/{id}/resolve", Body: bodyFile, Summary: "Close an ownership disagreement with the reason it was decided"},
	{Name: []string{"cmdb", "certificate-export-bindings", "list"}, Method: "GET", Path: "/api/v1/integrations/cmdb/certificate-export-bindings", Summary: "List operator-configured certificate CI write bindings for this tenant"},
	{Name: []string{"cmdb", "certificate-exports", "create"}, Method: "POST", Path: "/api/v1/integrations/cmdb/certificate-exports", Body: bodyFile, Summary: "Queue a certificate CI export using its separate write binding"},
	{Name: []string{"cmdb", "certificate-exports", "show"}, Method: "GET", Path: "/api/v1/integrations/cmdb/certificate-exports/{id}", Summary: "Read a certificate CI export and its independently verified receipt"},
	{Name: []string{"owners", "cmdb-schedule", "set"}, Method: "PUT", Path: "/api/v1/owners/cmdb-schedule", Body: bodyFile, Summary: "Configure scheduled read-only ownership reconciliation against a ServiceNow CMDB"},
	{Name: []string{"owners", "cmdb-schedule", "show"}, Method: "GET", Path: "/api/v1/owners/cmdb-schedule", Summary: "Show the CMDB schedule, bounded-page coverage, retained cursor, terminal run, and last failure"},
	{Name: []string{"tenant", "key-generation", "show"}, Method: "GET", Path: "/api/v1/tenant/key-generation", Summary: "Show whether the control plane may generate subject private keys for this tenant, who decided and why"},
	{Name: []string{"tenant", "key-generation", "set"}, Method: "PUT", Path: "/api/v1/tenant/key-generation", Body: bodyFile, Summary: "Turn control-plane key generation on or off for this tenant, with a reason"},
	{Name: []string{"acme", "caa-policy", "show"}, Method: "GET", Path: "/api/v1/acme/caa-policy", Summary: "Show the CAA issuer this tenant's ACME server checks every order against"},
	{Name: []string{"acme", "caa-policy", "set"}, Method: "PUT", Path: "/api/v1/acme/caa-policy", Body: bodyFile, Summary: "Set or clear the CAA issuer this tenant's ACME server checks every order against"},
	{Name: []string{"uncertain-deliveries", "list"}, Method: "GET", Path: "/api/v1/uncertain-deliveries", Query: []string{"limit", "cursor"}, Summary: "List deliveries whose outcome is unknown and that block suspending, erasing or restoring this tenant"},
	{Name: []string{"uncertain-deliveries", "release"}, Method: "POST", Path: "/api/v1/uncertain-deliveries/{ref}/release", Body: bodyUncertainRelease, Summary: "Open the governed release of one uncertain delivery (--acknowledge \"the remote system may have completed this work\"), or execute the approved one with --approval-request-id"},
	{Name: []string{"tenant", "single-operator", "get"}, Method: "GET", Path: "/api/v1/tenant/single-operator", Summary: "Show whether the only operator of this tenant may approve their own requests"},
	{Name: []string{"tenant", "single-operator", "set"}, Method: "PUT", Path: "/api/v1/tenant/single-operator", Body: bodyEnabledFlag, Summary: "Allow or stop allowing the only operator of this tenant to approve their own requests"},
	{Name: []string{"tenant", "provider-permissions", "get"}, Method: "GET", Path: "/api/v1/tenant/provider-permissions", Summary: "Show what a managed-service provider may do to this tenant"},
	{Name: []string{"tenant", "provider-permissions", "set"}, Method: "PUT", Path: "/api/v1/tenant/provider-permissions", Body: bodyFile, Summary: "Allow or refuse classes of managed-service provider action on this tenant, from a JSON file"},
	{Name: []string{"provider-access", "policy", "show"}, Method: "GET", Path: "/api/v1/provider-access/policy", Summary: "Show whether this tenant's own consent is required before a Provider emergency grant may be used"},
	{Name: []string{"provider-access", "policy", "set"}, Method: "PUT", Path: "/api/v1/provider-access/policy", Body: bodyFile, Summary: "Require or stop requiring this tenant's own consent for Provider emergency access"},
	{Name: []string{"provider-access", "requests"}, Method: "GET", Path: "/api/v1/provider-access/requests", Summary: "List the Provider emergency requests this tenant can decide on"},
	{Name: []string{"provider-access", "consents"}, Method: "GET", Path: "/api/v1/provider-access/consents/{id}", Summary: "List this tenant's decisions on one Provider emergency grant"},
	{Name: []string{"provider-access", "consent"}, Method: "POST", Path: "/api/v1/provider-access/consents/{id}", Body: bodyFile, Summary: "Approve or deny one Provider emergency grant as this subject"},
	{Name: []string{"owners", "cmdb-schedule", "run"}, Method: "POST", Path: "/api/v1/owners/cmdb-schedule/run", Summary: "Start a CMDB ownership sweep now as the scheduler's own durable relay job, without waiting for the interval"},
	{Name: []string{"issuance-requests", "open"}, Method: "POST", Path: "/api/v1/issuance-requests", Body: bodyFile, Summary: "Open an issuance request with a real lifecycle"},
	{Name: []string{"issuance-requests", "preview"}, Method: "POST", Path: "/api/v1/issuance-requests/preview", Body: bodyFile, Summary: "Validate and normalize an exact request without writing state or contacting a certificate authority"},
	{Name: []string{"issuance-requests", "list"}, Method: "GET", Path: "/api/v1/issuance-requests", Summary: "List issuance requests, including the denied and expired ones an audit needs"},
	{Name: []string{"issuance-requests", "show"}, Method: "GET", Path: "/api/v1/issuance-requests/{id}", Summary: "Show one exact request, decision and issuance state even after it leaves the recent list"},
	{Name: []string{"issuance-requests", "issuers"}, Method: "GET", Path: "/api/v1/issuance-requests/issuers", Summary: "List the certificate authorities this requester can select for a new issuance request"},
	{Name: []string{"issuance-requests", "approve"}, Method: "POST", Path: "/api/v1/issuance-requests/{id}/approve", Summary: "Approve a request; the requester can never approve their own"},
	{Name: []string{"issuance-requests", "deny"}, Method: "POST", Path: "/api/v1/issuance-requests/{id}/deny", Body: bodyFile, Summary: "Deny a request with a reason the requester can act on"},
	{Name: []string{"issuance-requests", "intake-schedule", "set"}, Method: "PUT", Path: "/api/v1/issuance-requests/intake-schedule", Body: bodyFile, Summary: "Configure bounded ServiceNow or Jira ticket intake with durable relay paging"},
	{Name: []string{"issuance-requests", "intake-schedule", "show"}, Method: "GET", Path: "/api/v1/issuance-requests/intake-schedule", Query: []string{"system", "name"}, Summary: "Show one provider's durable ticket-intake cursor, coverage, terminal run, and last failure"},
	{Name: []string{"issuance-requests", "intake-schedule", "list"}, Method: "GET", Path: "/api/v1/issuance-requests/intake-schedules", Summary: "List all named ticket-intake sources and their independent cursor state"},
	{Name: []string{"issuance-requests", "intake-schedule", "delete"}, Method: "DELETE", Path: "/api/v1/issuance-requests/intake-schedule", Query: []string{"system", "name"}, Summary: "Remove one named intake after its retained sweep is complete"},
	{Name: []string{"issuance-requests", "cancel"}, Method: "POST", Path: "/api/v1/issuance-requests/{id}/cancel", Summary: "Withdraw your own request; only the requester may"},
	{Name: []string{"issuance-requests", "prepare"}, Method: "POST", Path: "/api/v1/issuance-requests/{id}/prepare", Summary: "Create or recover the exact requested identity without claiming it is issued"},
	{Name: []string{"issuance-requests", "complete"}, Method: "POST", Path: "/api/v1/issuance-requests/{id}/complete", Summary: "Close only after matching signer-backed certificate evidence exists"},
	{Name: []string{"mdm", "devices"}, Method: "GET", Path: "/api/v1/mdm/devices", Summary: "List MDM devices correlated to SCEP transactions (read-only)"},
	{Name: []string{"mdm", "trace"}, Method: "GET", Path: "/api/v1/mdm/{mdm}/devices/{id}/trace", Summary: "Show which step a device's certificate enrollment broke at"},
	{Name: []string{"mdm", "poll-schedule", "set"}, Method: "PUT", Path: "/api/v1/mdm/poll-schedule", Body: bodyFile, Summary: "Configure the per-MDM read schedule; relay execution requires a secret:// token reference"},
	{Name: []string{"mdm", "poll-schedule", "show"}, Method: "GET", Path: "/api/v1/mdm/poll-schedule", Summary: "Show the configured MDM read schedules with their last outcome"},
	{Name: []string{"mdm", "check-in", "ask"}, Method: "POST", Path: "/api/v1/mdm/{mdm}/devices/{id}/check-in/approval-requests", Body: bodyFile, Summary: "Ask reviewers to approve having one device check in with its MDM now"},
	{Name: []string{"mdm", "check-in", "run"}, Method: "POST", Path: "/api/v1/mdm/{mdm}/devices/{id}/check-ins", Body: bodyFile, Summary: "Execute an approved check-in: the MDM schedule's relay asks the MDM to have the device check in"},
	{Name: []string{"mdm", "check-ins"}, Method: "GET", Path: "/api/v1/mdm/{mdm}/check-ins", Summary: "List an MDM's device check-ins: queued, checked in with the MDM's answer, or failed"},
	{Name: []string{"mdm", "check-in-wave", "ask"}, Method: "POST", Path: "/api/v1/mdm/{mdm}/check-in-waves/approval-requests", Body: bodyFile, Summary: "Ask reviewers to approve having every device of a renewal wave check in with its MDM now"},
	{Name: []string{"mdm", "check-in-wave", "run"}, Method: "POST", Path: "/api/v1/mdm/{mdm}/check-in-waves", Body: bodyFile, Summary: "Execute an approved check-in wave: one check-in through the schedule's relay for each device it names"},
	{Name: []string{"mdm", "check-in-waves"}, Method: "GET", Path: "/api/v1/mdm/{mdm}/check-in-waves", Summary: "List an MDM's check-in waves with how many devices checked in, failed or wait"},
	{Name: []string{"edge", "segments", "list"}, Method: "GET", Path: "/api/v1/edge/segments", Summary: "List per-segment edge delegation policies (opt-in is per segment, off until set)"},
	{Name: []string{"edge", "segments", "set"}, Method: "PUT", Path: "/api/v1/edge/segments/{segmentID}", Body: bodyFile, Summary: "Opt a declared segment in or out of delegated edge CAs, pinning its attestation roots and identifiers"},
	{Name: []string{"edge", "delegations", "mint"}, Method: "POST", Path: "/api/v1/edge/delegations", Body: bodyFile, Summary: "Mint an attested, name-constrained delegated edge CA in the isolated signer"},
	{Name: []string{"edge", "delegations", "list"}, Method: "GET", Path: "/api/v1/edge/delegations", Summary: "List delegated edge CAs with their constraints and standing"},
	{Name: []string{"edge", "delegations", "show"}, Method: "GET", Path: "/api/v1/edge/delegations/{id}", Summary: "Show a delegated edge CA and its reconciled local issuances"},
	{Name: []string{"edge", "delegations", "revoke"}, Method: "POST", Path: "/api/v1/edge/delegations/{id}/revoke", Body: bodyFile, Summary: "Revoke a delegated edge CA from the brain; OCSP and the CRL carry it"},
	{Name: []string{"edge", "delegations", "reconcile"}, Method: "POST", Path: "/api/v1/edge/delegations/{id}/reconcile", Body: bodyFile, Summary: "Reconcile leaves an edge host issued while unreachable; violations are recorded, not hidden"},
	{Name: []string{"edge", "factory-batches", "create"}, Method: "POST", Path: "/api/v1/edge/factory-batches", Body: bodyFile, Summary: "Create a factory batch: a quota of device birth certificates a station issues offline under one edge delegation"},
	{Name: []string{"edge", "factory-batches", "list"}, Method: "GET", Path: "/api/v1/edge/factory-batches", Summary: "List factory batches with what their stations' journals have reconciled"},
	{Name: []string{"edge", "factory-batches", "show"}, Method: "GET", Path: "/api/v1/edge/factory-batches/{id}", Summary: "Show a factory batch with its birth certificates and each device's enrollment"},
	{Name: []string{"edge", "factory-batches", "manifest"}, Method: "GET", Path: "/api/v1/edge/factory-batches/{id}/manifest", Summary: "Write the manifest a factory station issues the batch from (trstctl-agent --factory-manifest)"},
	{Name: []string{"edge", "factory-batches", "reconcile"}, Method: "POST", Path: "/api/v1/edge/factory-batches/{id}/reconcile", Body: bodyFile, Summary: "Reconcile a factory station's batch journal; birth certificates past the quota are recorded as over-production"},
	{Name: []string{"adcs", "ca-database", "ingest"}, Method: "POST", Path: "/api/v1/adcs/ca-database/ingest", Body: bodyFile, Summary: "Ingest certutil rows a domain-joined relay collected from an AD CS CA database"},
	{Name: []string{"adcs", "ca-database", "list"}, Method: "GET", Path: "/api/v1/adcs/ca-database", Summary: "Per-CA certificate-database lifecycle visibility: issued, pending approval, revoked, denied, failed"},
	{Name: []string{"adcs", "ca-database", "collect"}, Method: "POST", Path: "/api/v1/adcs/ca-database/collect", Body: bodyFile, Summary: "Ask one domain-joined network relay to read an AD CS CA database with certutil"},
	{Name: []string{"agents", "upgrade-campaign", "show"}, Method: "GET", Path: "/api/v1/agents/upgrade-campaign", Summary: "Show the rollout's state, ring assignment, and fleet version histogram"},
	{Name: []string{"agents", "upgrade-campaign", "start"}, Method: "POST", Path: "/api/v1/agents/upgrade-campaign", Body: bodyFile, Summary: "Start a staged rollout that halts automatically when a ring fails"},
	{Name: []string{"agents", "upgrade-campaign", "pause"}, Method: "POST", Path: "/api/v1/agents/upgrade-campaign/pause", Summary: "Pause a rollout; this gates dispatch, not just the button"},
	{Name: []string{"agents", "upgrade-campaign", "resume"}, Method: "POST", Path: "/api/v1/agents/upgrade-campaign/resume", Summary: "Resume at the ring that halted, never past it"},
	{Name: []string{"agents", "upgrade-ring"}, Method: "POST", Path: "/api/v1/agents/upgrade-ring", Body: bodyFile, Summary: "Place an agent in a rollout ring; empty unassigns"},
	{Name: []string{"agents", "upgrade-rings", "auto"}, Method: "POST", Path: "/api/v1/agents/upgrade-rings/auto-assign", Body: bodyFile, Summary: "Place every unassigned agent in a rollout ring deterministically; assigned agents are never moved"},
	{Name: []string{"brand", "show"}, Method: "GET", Path: "/api/v1/brand", Summary: "Resolve the white-label brand for this host"},
	{Name: []string{"usage", "evidence"}, Method: "GET", Path: "/api/v1/provider/usage-evidence", Query: []string{"period_start", "period_end", "customer_id", "format"}, Summary: "Pull this tenancy's usage as signed invoice evidence; format=csv exports the table with the verdict on every row"},
	{Name: []string{"graph", "crypto-readiness"}, Method: "GET", Path: "/api/v1/graph/crypto-readiness", Summary: "Sequence crypto assets for migration by observed dependency, not severity alone"},
	{Name: []string{"graph", "crypto-readiness", "actions", "create"}, Method: "POST", Path: "/api/v1/graph/crypto-readiness/actions", Body: bodyFile, Summary: "Create an event-sourced owner action bound to the current crypto-readiness topology"},
	{Name: []string{"graph", "crypto-readiness", "export"}, Method: "GET", Path: "/api/v1/graph/crypto-readiness/export", Summary: "Export the canonical crypto-readiness dataset as signed JSON with exact CSV and NDJSON"},
	{Name: []string{"graph", "trust-stores"}, Method: "GET", Path: "/api/v1/graph/trust-stores/{id}", Summary: "List the discovered trust stores that carry a CA's anchor, and the hosts they sit on"},
	{Name: []string{"migrations", "assess"}, Method: "POST", Path: "/api/v1/migrations/assess", Summary: "Assess a migration plan read-only: what it would touch and what is unknown"},
	{Name: []string{"migrations", "plan-cohorts"}, Method: "GET", Path: "/api/v1/migrations/cohort-plan", Query: []string{"profile", "issuer_ca_id", "owner_id", "connector", "canary_size", "cohort_size"}, Summary: "Plan canary-first migration cohorts read-only from a selector: issuer, profile, owner or connector"},
	{Name: []string{"migrations", "start"}, Method: "POST", Path: "/api/v1/migrations/runs", Body: bodyFile, Summary: "Start exact-agent trust distribution, then release successor leaves only after signed readback"},
	{Name: []string{"migrations", "list"}, Method: "GET", Path: "/api/v1/migrations/runs", Summary: "List executable CA migration runs and their durable gates"},
	{Name: []string{"migrations", "show"}, Method: "GET", Path: "/api/v1/migrations/runs/{id}", Summary: "Show one executable migration run"},
	{Name: []string{"migrations", "pause"}, Method: "POST", Path: "/api/v1/migrations/runs/{id}/pause", Summary: "Pause advancement after any already-leased estate effect"},
	{Name: []string{"migrations", "resume"}, Method: "POST", Path: "/api/v1/migrations/runs/{id}/resume", Summary: "Resume the current gate without skipping unverified members"},
	{Name: []string{"migrations", "rollback"}, Method: "POST", Path: "/api/v1/migrations/runs/{id}/rollback", Summary: "Restore predecessor leaves newest-wave-first, then remove successor trust"},
	{Name: []string{"ca", "keys", "retirement"}, Method: "GET", Path: "/api/v1/ca/keys/{id}/retirement", Summary: "List the dependents blocking a CA key's destruction, and the destruction record once complete"},
	{Name: []string{"owners", "unowned"}, Method: "GET", Path: "/api/v1/owners/unowned", Summary: "List managed identities whose ownership cannot answer an incident question"},
	{Name: []string{"graph", "query"}, Method: "POST", Path: "/api/v1/graph/query", Body: bodyCypher, Summary: "Run a Cypher-style query"},

	{Name: []string{"risk", "credentials"}, Method: "GET", Path: "/api/v1/risk/credentials", Query: []string{"sort", "min_score", "privilege", "owner"}, Summary: "Rank credentials by risk score"},
	{Name: []string{"risk", "contextual-priorities"}, Method: "GET", Path: "/api/v1/risk/contextual-priorities", Summary: "Prioritize credential risk with blast-radius context"},
	// B-4: which identities signed, and did the transparency entry land.
	{Name: []string{"code-signing", "identities"}, Method: "GET", Path: "/api/v1/code-signing/identities", Summary: "List signing operations with transparency-log verification state"},

	// B-2: hosts whose SSH access does not run through the CA.
	{Name: []string{"ssh", "fleet"}, Method: "GET", Path: "/api/v1/ssh/fleet", Summary: "List hosts with standing SSH key access not under the CA"},

	// B-5: what is running and is the spine reachable.
	{Name: []string{"platform", "system"}, Method: "GET", Path: "/api/v1/platform/system", Summary: "Show running build, uptime, signer topology, spine reachability, and the issued/delivered/verified deployment roll-up"},

	// B-1: AN-7 pool pressure as an operator command, beside the outbox
	// circuit view it complements.
	{Name: []string{"operations", "bulkheads"}, Method: "GET", Path: "/api/v1/operations/bulkheads", Summary: "Show bounded worker-pool saturation and rejection counters"},

	// A1: the agent job ledger's health beside the pool pressure it depends on. A
	// queue that has stopped draining looks exactly like a quiet estate until
	// something expires, so this belongs where an operator already looks.
	{Name: []string{"operations", "jobs"}, Method: "GET", Path: "/api/v1/operations/jobs", Summary: "Show agent job queue depth, claims held, and the oldest unclaimed wait"},

	// B4: external account bindings are authorizations, so they are listable and
	// revocable from the same place the rest of the estate is driven.
	// F1: AD CS template posture beside the other discovery reads. An operator
	// triaging a dangerous template wants it in the same place they already run
	// discovery from, not only in a browser.
	{Name: []string{"posture", "adcs"}, Method: "GET", Path: "/api/v1/posture/adcs", Summary: "Show AD CS certificate template posture observed by an in-domain relay"},
	{Name: []string{"posture", "adcs", "modernize-preview"}, Method: "POST", Path: "/api/v1/posture/adcs/templates/modernize/preview", Body: bodyFile, ReadOnly: true, Summary: "Review the trstctl profile an inventoried AD CS template becomes, with its risky properties removed"},
	{Name: []string{"posture", "adcs", "modernize"}, Method: "POST", Path: "/api/v1/posture/adcs/templates/modernize", Body: bodyFile, Summary: "Create the trstctl profile an inventoried AD CS template becomes"},
	{Name: []string{"adcs", "issuers", "health"}, Method: "GET", Path: "/api/v1/adcs/issuers/health", Summary: "Show whether issuance through each AD CS issuer is working"},
	{Name: []string{"posture", "adcs", "drift"}, Method: "GET", Path: "/api/v1/posture/adcs/drift", Summary: "List immutable semantic AD CS template drift history"},

	{Name: []string{"acme", "eab", "list"}, Method: "GET", Path: "/api/v1/acme/eab-credentials", Summary: "List ACME external account binding credentials and their authorization scope"},
	{Name: []string{"acme", "eab", "disable"}, Method: "POST", Path: "/api/v1/acme/eab-credentials/{kid}/disable", Body: bodyNone, Summary: "Disable an ACME external account binding credential"},
	{Name: []string{"acme", "eab", "enable"}, Method: "POST", Path: "/api/v1/acme/eab-credentials/{kid}/enable", Body: bodyNone, Summary: "Re-enable a disabled ACME external account binding credential"},
	{Name: []string{"acme", "eab", "policy"}, Method: "PUT", Path: "/api/v1/acme/eab-credentials/{kid}/policy", Body: bodyFile, Summary: "Replace an ACME external account binding credential's scope, quota, window and pinned profile"},
	{Name: []string{"acme", "eab", "rotate"}, Method: "POST", Path: "/api/v1/acme/eab-credentials/{kid}/rotate", Body: bodyFile, Summary: "Register a successor ACME external account binding credential from a secret-store reference"},

	{Name: []string{"cbom", "preview"}, Method: "POST", Path: "/api/v1/cbom/scans/preview", Body: bodyFile, ReadOnly: true, Summary: "Normalize and review a CBOM scan without connecting, reading files, or writing state"},
	{Name: []string{"cbom", "scan"}, Method: "POST", Path: "/api/v1/cbom/scans", Body: bodyFile, Summary: "Run the reviewed bounded CBOM scan"},
	{Name: []string{"cbom", "assets"}, Method: "GET", Path: "/api/v1/cbom/assets", Summary: "List CBOM assets and crypto migration posture"},
	{Name: []string{"cbom", "export-cyclonedx"}, Method: "GET", Path: "/api/v1/cbom/export/cyclonedx", Summary: "Export the crypto inventory as a signed CycloneDX 1.6 CBOM"},
	{Name: []string{"cbom", "import"}, Method: "POST", Path: "/api/v1/cbom/imports", Query: []string{"source"}, RequiredQuery: []string{"source"}, Body: bodyFile, ExampleFile: "vendor.cdx.json", Summary: "Import a CycloneDX CBOM into the crypto inventory with its source (vendor:, source: or image:); the same BOM again changes nothing"},
	{Name: []string{"cbom", "scan-source"}, Summary: "Find a repository's RSA, ECDH and other crypto uses (Go, Java, Python) and write them as a CycloneDX CBOM to import"},
	{Name: []string{"cbom", "scan-image"}, Summary: "Run a CBOM scanner (cbomkit-theia) on an image, directory or archive offline and write its CycloneDX CBOM to import"},
	{Name: []string{"cbom", "verify-cyclonedx"}, Summary: "Verify a saved CycloneDX CBOM export, or a BOM by its embedded signature, offline against the audit evidence keys you pinned"},
	{Name: []string{"pqc", "campaigns", "create"}, Method: "POST", Path: "/api/v1/pqc/campaigns", Body: bodyFile, Summary: "Start a core PQC migration tracking campaign"},
	{Name: []string{"pqc", "campaigns", "list"}, Method: "GET", Path: "/api/v1/pqc/campaigns", Query: []string{"limit", "cursor"}, Summary: "List core PQC migration tracking campaigns"},
	{Name: []string{"pqc", "campaigns", "get"}, Method: "GET", Path: "/api/v1/pqc/campaigns/{id}", Summary: "Get a core PQC migration tracking campaign"},
	{Name: []string{"pqc", "campaigns", "update"}, Method: "PUT", Path: "/api/v1/pqc/campaigns/{id}", Body: bodyFile, Summary: "Update PQC campaign ownership, deadline, wave, or gate"},
	{Name: []string{"pqc", "campaigns", "readiness"}, Method: "POST", Path: "/api/v1/pqc/campaigns/{id}/readiness", Body: bodyFile, Summary: "Record a PQC campaign readiness gate"},
	{Name: []string{"pqc", "campaigns", "disposition"}, Method: "POST", Path: "/api/v1/pqc/campaigns/{id}/findings/{finding_id}/disposition", Body: bodyFile, Summary: "Record manual or external remediation evidence"},
	{Name: []string{"pqc", "campaigns", "close"}, Method: "POST", Path: "/api/v1/pqc/campaigns/{id}/close", Body: bodyOptionalFile, Summary: "Close a ready PQC campaign with signed evidence"},
	{Name: []string{"pqc", "pilots", "create"}, Method: "POST", Path: "/api/v1/pqc/pilots", Body: bodyFile, Summary: "Start a staged post-quantum handshake pilot that halts on its canary's evidence"},
	{Name: []string{"pqc", "pilots", "list"}, Method: "GET", Path: "/api/v1/pqc/pilots", Query: []string{"limit", "cursor"}, Summary: "List post-quantum handshake pilots"},
	{Name: []string{"pqc", "pilots", "get"}, Method: "GET", Path: "/api/v1/pqc/pilots/{id}", Summary: "Get a post-quantum handshake pilot with its waves, verdicts and signed readiness report"},
	{Name: []string{"pqc", "campaigns", "evidence"}, Method: "GET", Path: "/api/v1/pqc/campaigns/{id}/evidence", Summary: "Export signed PQC campaign closure evidence"},

	// The licensed crypto-migration commands that used to sit here now live in
	// command_licensed.go; they are appended to this table by buildCommandTable.

	{Name: []string{"agents", "list"}, Method: "GET", Path: "/api/v1/agents", Summary: "List in-network agents"},
	{Name: []string{"agents", "enroll-token-preview"}, Method: "POST", Path: "/api/v1/agents/enrollment-tokens/preview", Body: bodyOptionalFile, Summary: "Review the exact agent identity, roles, connection, permissions, and no-token boundary before minting"},
	{Name: []string{"agents", "enroll-token"}, Method: "POST", Path: "/api/v1/agents/enrollment-tokens", Body: bodyOptionalFile, Summary: "Mint a one-time agent bootstrap token"},
	{Name: []string{"agents", "revoke-cert"}, Method: "POST", Path: "/api/v1/agents/{id}/cert-revocations", Body: bodyFile, Summary: "Revoke an agent mTLS certificate"},
	{Name: []string{"agents", "offboard"}, Method: "POST", Path: "/api/v1/agents/{id}/offboard", Body: bodyFile, Summary: "Offboard an agent and leave tombstone evidence"},
	{Name: []string{"agents", "roles", "grant"}, Method: "POST", Path: "/api/v1/agents/{id}/roles", Body: bodyFile, Summary: "Set the roles an agent's next certificate carries; its next renewal signs them (needs agents:relay.grant)"},

	// AI assistant + root-cause analysis (SURFACE-003).
	{Name: []string{"ai", "status"}, Method: "GET", Path: "/api/v1/ai/status", Summary: "Show AI runtime and model status"},
	{Name: []string{"ai", "query"}, Method: "POST", Path: "/api/v1/ai/query", Body: bodyFile, Summary: "Ask the AI assistant a question"},
	{Name: []string{"ai", "rca"}, Method: "POST", Path: "/api/v1/ai/rca", Body: bodyFile, Summary: "Run an AI root-cause analysis"},

	// MCP tool surface (SURFACE-003).
	{Name: []string{"mcp", "tools"}, Method: "GET", Path: "/api/v1/mcp/tools", Summary: "List the MCP tools the server exposes"},
	{Name: []string{"mcp", "call"}, Method: "POST", Path: "/api/v1/mcp/tools/{tool}", Body: bodyFile, Summary: "Invoke an MCP tool"},

	// Secret store, dynamic leases, secret sharing, and dynamic PKI secret (GAP-006).
	{Name: []string{"secrets", "auth-methods", "list"}, Method: "GET", Path: "/api/v1/secrets/auth-methods", Summary: "List configured machine-auth login methods (secret-free projection)"},
	{Name: []string{"secrets", "auth-methods", "disable"}, Method: "POST", Path: "/api/v1/secrets/auth-methods/{name}/disable", Summary: "Disable a machine-auth method for this tenant (refused at login)"},
	{Name: []string{"secrets", "auth-methods", "enable"}, Method: "POST", Path: "/api/v1/secrets/auth-methods/{name}/enable", Summary: "Re-enable a machine-auth method for this tenant"},
	{Name: []string{"secrets", "sessions", "list"}, Method: "GET", Path: "/api/v1/secrets/sessions", Query: []string{"limit"}, Summary: "List issued machine-login sessions (event-sourced ledger)"},
	{Name: []string{"secrets", "sessions", "revoke"}, Method: "POST", Path: "/api/v1/secrets/sessions/{id}/revoke", Summary: "Revoke a machine session and deny its linked bearer before event append"},
	{Name: []string{"secrets", "sessions", "end"}, Method: "POST", Path: "/api/v1/secrets/sessions/self/revoke", Summary: "End the machine session the CLI's token is; any machine session may end itself"},
	{Name: []string{"secrets", "login", "preview"}, Method: "POST", Path: "/api/v1/secrets/login/preview", Body: bodyFile, ReadOnly: true, Summary: "Review one exact machine-login method without sending a credential or creating a session"},
	{Name: []string{"secrets", "login"}, Method: "POST", Path: "/api/v1/secrets/login", Body: bodyFile, Summary: "Exchange a machine credential for a workload session"},
	{Name: []string{"secrets", "store", "preview"}, Method: "POST", Path: "/api/v1/secrets/store/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact effect-free native secret create plan"},
	{Name: []string{"secrets", "access", "preview"}, Method: "POST", Path: "/api/v1/secrets/access/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact effect-free developer secret access plan"},
	{Name: []string{"secrets", "store", "put"}, Method: "POST", Path: "/api/v1/secrets/store", Body: bodyFile, Summary: "Store a secret"},
	{Name: []string{"secrets", "store", "import"}, Method: "POST", Path: "/api/v1/secrets/store/import", Body: bodyFile, Summary: "Atomically import a tree of up to 100 secrets from a private JSON file"},
	{Name: []string{"secrets", "migrate", "assess"}, Method: "POST", Path: "/api/v1/secrets/migrations/assess", Body: bodyFile, Summary: "Assess an export (dotenv, JSON or YAML per environment and folder) as a migration run: a value-free plan and its digest"},
	{Name: []string{"secrets", "migrate", "list"}, Method: "GET", Path: "/api/v1/secrets/migrations", Summary: "List secret migration runs, newest first"},
	{Name: []string{"secrets", "migrate", "show"}, Method: "GET", Path: "/api/v1/secrets/migrations/{id}", Summary: "Show a migration run: its plan, the rollback manifest, each secret's writer and the consumers' reads"},
	{Name: []string{"secrets", "migrate", "stage"}, Method: "POST", Path: "/api/v1/secrets/migrations/{id}/stage", Body: bodyFile, Summary: "Import the assessed export by its plan digest; the export's system stays each secret's writer until cutover"},
	{Name: []string{"secrets", "migrate", "permissions"}, Method: "POST", Path: "/api/v1/secrets/migrations/{id}/permissions", Body: bodyFile, Summary: "Apply the run's translated permissions as project memberships; held ones stay for review"},
	{Name: []string{"secrets", "migrate", "cutover"}, Method: "POST", Path: "/api/v1/secrets/migrations/{id}/cutover", Body: bodyOptionalFile, Summary: "Hand the staged secrets' writing to the store once every consumer has read them from it"},
	{Name: []string{"secrets", "migrate", "reissue"}, Method: "POST", Path: "/api/v1/secrets/migrations/{id}/reissue", Body: bodyFile, Summary: "Issue new values for credentials the export could not carry; reissued, never counted as migrated"},
	{Name: []string{"secrets", "migrate", "rollback"}, Method: "POST", Path: "/api/v1/secrets/migrations/{id}/rollback", Summary: "Undo a run from its manifest: restore the versions it found, delete what it created, keep what changed since"},
	{Name: []string{"secrets", "projects", "create"}, Method: "POST", Path: "/api/v1/secrets/projects", Body: bodyFile, Summary: "Create a secrets project with its environments (mark an environment restricted to open it to granted members only)"},
	{Name: []string{"secrets", "projects", "list"}, Method: "GET", Path: "/api/v1/secrets/projects", Summary: "List secrets projects with their owners"},
	{Name: []string{"secrets", "projects", "show"}, Method: "GET", Path: "/api/v1/secrets/projects/{project}", Summary: "Show a secrets project: environments, the secrets you may see with their owners, and members"},
	{Name: []string{"secrets", "projects", "rename"}, Method: "POST", Path: "/api/v1/secrets/projects/{project}/rename", Body: bodyFile, Summary: "Rename a secrets project (its display name; the slug stays)"},
	{Name: []string{"secrets", "projects", "environments", "rename"}, Method: "POST", Path: "/api/v1/secrets/projects/{project}/environments/{environment}/rename", Body: bodyFile, Summary: "Rename an environment of a secrets project (its display name; the slug stays)"},
	{Name: []string{"secrets", "projects", "environments", "add"}, Method: "POST", Path: "/api/v1/secrets/projects/{project}/environments", Body: bodyFile, Summary: "Add an environment to a secrets project"},
	{Name: []string{"secrets", "projects", "members", "grant"}, Method: "PUT", Path: "/api/v1/secrets/projects/{project}/members/{subject}", Body: bodyFile, Summary: "Grant a subject a role in a secrets project (optionally for listed environments)"},
	{Name: []string{"secrets", "projects", "members", "access"}, Method: "GET", Path: "/api/v1/secrets/projects/{project}/members/{subject}/access", Summary: "Show a member's effective access to the secrets project"},
	{Name: []string{"secrets", "projects", "members", "revoke"}, Method: "DELETE", Path: "/api/v1/secrets/projects/{project}/members/{subject}", Summary: "Revoke a subject's access to a secrets project"},
	{Name: []string{"secrets", "projects", "promote", "preview"}, Method: "POST", Path: "/api/v1/secrets/projects/{project}/promotions/preview", Body: bodyFile, ReadOnly: true, Summary: "Preview promoting an environment's secrets (or a folder) into another environment: a value-free plan and its digest"},
	{Name: []string{"secrets", "projects", "restore", "preview"}, Method: "POST", Path: "/api/v1/secrets/projects/{project}/restores/preview", Body: bodyFile, ReadOnly: true, Summary: "Preview restoring an environment (or a folder) to a point in time: a value-free plan and its digest"},
	{Name: []string{"secrets", "projects", "restore", "apply"}, Method: "POST", Path: "/api/v1/secrets/projects/{project}/restores", Body: bodyFile, Summary: "Apply a reviewed restore plan by its plan_digest as new versions; secrets outside the folder never change"},
	{Name: []string{"secrets", "projects", "promote", "apply"}, Method: "POST", Path: "/api/v1/secrets/projects/{project}/promotions", Body: bodyFile, Summary: "Apply a reviewed promotion plan by its plan_digest; a secret changed since the preview makes the plan stale"},
	{Name: []string{"secrets", "store", "list"}, Method: "GET", Path: "/api/v1/secrets/store", Query: []string{"limit", "cursor"}, Summary: "List stored secrets"},
	{Name: []string{"secrets", "store", "get"}, Method: "GET", Path: "/api/v1/secrets/store/{name}", Query: []string{"resolve"}, Summary: "Get a stored secret"},
	{Name: []string{"secrets", "store", "history"}, Method: "GET", Path: "/api/v1/secrets/store/history/{name}", Query: []string{"version"}, Summary: "Get a historical stored-secret version"},
	{Name: []string{"secrets", "store", "recover"}, Method: "POST", Path: "/api/v1/secrets/store/recover/{name}", Body: bodyFile, Summary: "Recover a stored secret to a point in time"},
	{Name: []string{"secrets", "store", "update"}, Method: "PUT", Path: "/api/v1/secrets/store/{name}", Body: bodyFile, Summary: "Replace a stored secret"},
	{Name: []string{"secrets", "store", "delete"}, Method: "DELETE", Path: "/api/v1/secrets/store/{name}", Summary: "Delete a stored secret"},
	{Name: []string{"secrets", "deleted", "list"}, Method: "GET", Path: "/api/v1/secrets/deleted", Query: []string{"limit"}, Summary: "List deleted secrets kept for restore (no values)"},
	{Name: []string{"secrets", "deleted", "restore"}, Method: "POST", Path: "/api/v1/secrets/deleted/{name}", Summary: "Restore a deleted secret at the version it had, with its history"},
	{Name: []string{"secrets", "deleted", "purge"}, Method: "DELETE", Path: "/api/v1/secrets/deleted/{name}", Summary: "Purge a deleted secret and its history now"},
	{Name: []string{"secrets", "approvals", "approve"}, Method: "POST", Path: "/api/v1/secrets/store/approvals/{name}", Body: bodyApprovalFile, Summary: "Approve an exact immutable secret-store change request"},
	{Name: []string{"secrets", "leases", "providers"}, Method: "GET", Path: "/api/v1/secrets/leases/providers", Summary: "List configured dynamic-secret providers and safe setup requirements"},
	{Name: []string{"secrets", "leases", "totp-seed"}, Method: "POST", Path: "/api/v1/secrets/leases/providers/{provider}/totp-seed", Body: bodyFile, Summary: "Replace a TOTP provider's seed with a newly enrolled one, proven by a current code from it"},
	{Name: []string{"secrets", "leases", "preview"}, Method: "POST", Path: "/api/v1/secrets/leases/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact effect-free dynamic-secret lease plan"},
	{Name: []string{"secrets", "leases", "issue"}, Method: "POST", Path: "/api/v1/secrets/leases", Body: bodyFile, Summary: "Issue a dynamic secret lease"},
	{Name: []string{"secrets", "leases", "get"}, Method: "GET", Path: "/api/v1/secrets/leases/{lease_id}", Summary: "Get dynamic secret lease metadata"},
	{Name: []string{"secrets", "leases", "renew"}, Method: "POST", Path: "/api/v1/secrets/leases/{lease_id}/renew", Body: bodyFile, Summary: "Renew a dynamic secret lease"},
	{Name: []string{"secrets", "leases", "revoke"}, Method: "POST", Path: "/api/v1/secrets/leases/{lease_id}/revoke", Summary: "Revoke a dynamic secret lease"},
	{Name: []string{"secrets", "honeytokens", "plant"}, Method: "POST", Path: "/api/v1/secrets/honeytokens", Body: bodyFile, Summary: "Plant an inert decoy API bearer; reveal its value once"},
	{Name: []string{"secrets", "honeytokens", "list"}, Method: "GET", Path: "/api/v1/secrets/honeytokens", Query: []string{"limit", "cursor"}, Summary: "List planted decoys without bearer values"},
	{Name: []string{"secrets", "honeytokens", "get"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/{id}", Summary: "Inspect a decoy trigger"},
	{Name: []string{"secrets", "honeytokens", "revoke"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/{id}/revoke", Summary: "Retire a planted decoy"},
	{Name: []string{"secrets", "honeytokens", "secrets", "register"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/secrets", Body: bodyFile, Summary: "Register a stored secret as a decoy whose every read alerts, naming the reader"},
	{Name: []string{"secrets", "honeytokens", "secrets", "list"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/secrets", Query: []string{"limit", "cursor"}, Summary: "List decoy secrets and who first read each one"},
	{Name: []string{"secrets", "honeytokens", "secrets", "get"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/secrets/{id}", Summary: "Investigate a decoy secret and its first read"},
	{Name: []string{"secrets", "honeytokens", "secrets", "retire"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/secrets/{id}/retire", Summary: "Stop watching a decoy secret; the secret stays in place"},
	{Name: []string{"secrets", "honeytokens", "databases", "plant"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/databases", Body: bodyFile, Summary: "Mint a decoy PostgreSQL login whose any use alerts; reveal its DSN once"},
	{Name: []string{"secrets", "honeytokens", "databases", "list"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/databases", Query: []string{"limit", "cursor"}, Summary: "List decoy database logins and whether one was used"},
	{Name: []string{"secrets", "honeytokens", "databases", "retire"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/databases/{id}/retire", Summary: "Stop watching a decoy login and remove its role and database"},
	{Name: []string{"secrets", "honeytokens", "files", "list"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/files", Query: []string{"limit", "cursor"}, Summary: "List decoy files host agents planted and which programs opened them"},
	{Name: []string{"secrets", "honeytokens", "files", "retire"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/files/{id}/retire", Summary: "Stop alerting on a decoy file; the file stays until the agent stops planting it"},
	{Name: []string{"secrets", "honeytokens", "kubernetes", "register"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/kubernetes", Body: bodyFile, Summary: "Register a Kubernetes service account token decoy; prints the manifest that plants it and the audit rules its cluster needs"},
	{Name: []string{"secrets", "honeytokens", "kubernetes", "list"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/kubernetes", Query: []string{"limit", "cursor"}, Summary: "List Kubernetes token decoys and who first read or used each one"},
	{Name: []string{"secrets", "honeytokens", "kubernetes", "retire"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/kubernetes/{id}/retire", Summary: "Stop alerting on a Kubernetes token decoy; its service account and Secret stay"},
	{Name: []string{"secrets", "honeytokens", "kubernetes", "report-audit-events"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/kubernetes/clusters/{cluster}/audit-events", Body: bodyFile, Summary: "Send a saved audit.k8s.io/v1 EventList for a cluster, as its audit webhook does"},
	{Name: []string{"secrets", "honeytokens", "aws", "accounts"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/aws/accounts", Summary: "List configured AWS decoy accounts and monitored Regions"},
	{Name: []string{"secrets", "honeytokens", "aws", "preview"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/aws/preview", Body: bodyFile, Summary: "Review AWS decoy IAM effects and CloudTrail scope without creating a key"},
	{Name: []string{"secrets", "honeytokens", "aws", "plant"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/aws", Body: bodyFile, Summary: "Create a denied AWS IAM bait key; reveal its secret once"},
	{Name: []string{"secrets", "honeytokens", "aws", "list"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/aws", Query: []string{"limit", "cursor"}, Summary: "List AWS decoy metadata"},
	{Name: []string{"secrets", "honeytokens", "aws", "get"}, Method: "GET", Path: "/api/v1/secrets/honeytokens/aws/{id}", Summary: "Inspect AWS decoy incidents and monitoring coverage"},
	{Name: []string{"secrets", "honeytokens", "aws", "retire"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/aws/{id}/retire", Summary: "Remove an AWS bait key and inspect the durable IAM deletion receipt"},
	{Name: []string{"secrets", "honeytokens", "aws", "rearm"}, Method: "POST", Path: "/api/v1/secrets/honeytokens/aws/{id}/rearm", Summary: "Rearm an AWS decoy while keeping earlier CloudTrail incident history"},
	{Name: []string{"secrets", "rotations", "preview"}, Method: "POST", Path: "/api/v1/secrets/rotations/preview", Body: bodyFile, ReadOnly: true, Summary: "Review the exact effect-free connector, static-provider or dynamic-lease rotation plan"},
	{Name: []string{"secrets", "rotations", "run"}, Method: "POST", Path: "/api/v1/secrets/rotations", Body: bodyFile, Summary: "Queue a worker-owned connector:<target>, static-provider or dynamic-lease:<provider> secret rotation"},
	{Name: []string{"secrets", "rotations", "list"}, Method: "GET", Path: "/api/v1/secrets/rotations", Query: []string{"key", "limit", "cursor"}, Summary: "List durable static-provider and dynamic-lease rotation commands and their phases"},
	{Name: []string{"secrets", "rotations", "get"}, Method: "GET", Path: "/api/v1/secrets/rotations/{id}", Summary: "Read one durable static-provider or dynamic-lease rotation command"},
	{Name: []string{"secrets", "rotation-schedules", "create"}, Method: "POST", Path: "/api/v1/secrets/rotation-schedules", Body: bodyFile, Summary: "Create a scheduled connector:<target> or static-provider secret rotation"},
	{Name: []string{"secrets", "rotation-schedules", "list"}, Method: "GET", Path: "/api/v1/secrets/rotation-schedules", Query: []string{"limit", "cursor"}, Summary: "List scheduled secret rotations"},
	{Name: []string{"secrets", "rotation-schedules", "get"}, Method: "GET", Path: "/api/v1/secrets/rotation-schedules/{id}", Summary: "Read one scheduled secret rotation"},
	{Name: []string{"secrets", "rotation-schedules", "pause"}, Method: "POST", Path: "/api/v1/secrets/rotation-schedules/{id}/pause", Body: bodyNone, Summary: "Pause future scheduled rotations without changing an in-flight receipt"},
	{Name: []string{"secrets", "rotation-schedules", "resume"}, Method: "POST", Path: "/api/v1/secrets/rotation-schedules/{id}/resume", Body: bodyNone, Summary: "Resume from the retained due time"},
	{Name: []string{"secrets", "rotation-schedules", "retire"}, Method: "POST", Path: "/api/v1/secrets/rotation-schedules/{id}/retire", Body: bodyNone, Summary: "Permanently retire future rotations while retaining history"},
	{Name: []string{"secrets", "rotation-schedules", "run-due"}, Method: "POST", Path: "/api/v1/secrets/rotation-schedules/run-due", Body: bodyNone, Summary: "Run due scheduled secret rotations"},
	{Name: []string{"secrets", "cloud-secret-managers"}, Method: "GET", Path: "/api/v1/secrets/cloud-secret-managers", Summary: "Show cloud secret-manager discovery and sync integration coverage"},
	{Name: []string{"secrets", "kubernetes-operator"}, Method: "GET", Path: "/api/v1/secrets/kubernetes-operator", Summary: "Show Kubernetes SecretSync operator coverage"},
	{Name: []string{"secrets", "workload-injection"}, Method: "GET", Path: "/api/v1/secrets/workload-injection", Summary: "Show no-code workload secret-injection coverage"},
	{Name: []string{"secrets", "unvaulted"}, Method: "GET", Path: "/api/v1/secrets/unvaulted", Summary: "Show unvaulted-secret detection and multi-vault visibility"},
	{Name: []string{"secrets", "syncs", "preview"}, Method: "POST", Path: "/api/v1/secrets/syncs/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact secret-sync plan without opening or enqueueing the value"},
	{Name: []string{"secrets", "syncs", "run"}, Method: "POST", Path: "/api/v1/secrets/syncs", Body: bodyFile, Summary: "Push a stored secret to a configured external sync target"},
	{Name: []string{"secrets", "syncs", "status"}, Method: "GET", Path: "/api/v1/secrets/syncs/{id}", Summary: "Read the durable delivery status of one secret-sync job"},
	{Name: []string{"secrets", "syncs", "reconcile"}, Method: "POST", Path: "/api/v1/secrets/syncs/{id}/reconcile", Body: bodyFile, Summary: "Resolve a sync command whose receiver outcome is unproven: read the destination back, or record what you saw there"},
	{Name: []string{"secrets", "syncs", "targets"}, Method: "GET", Path: "/api/v1/secrets/syncs/targets", Summary: "List supported and configured external secret-sync targets"},
	{Name: []string{"secrets", "deliveries", "report"}, Method: "POST", Path: "/api/v1/secrets/deliveries", Body: bodyFile, Summary: "Report the secret versions a consumer wrote (injected) or its application proved it uses (verified)"},
	{Name: []string{"secrets", "deliveries", "list"}, Method: "GET", Path: "/api/v1/secrets/deliveries", Query: []string{"name"}, RequiredQuery: []string{"name"}, Summary: "List each consumer's injected and verified versions of one secret against its current version"},
	{Name: []string{"secrets", "scoped-syncs", "define"}, Method: "POST", Path: "/api/v1/secrets/scoped-syncs", Body: bodyFile, Summary: "Define a scoped sync: every secret under a source prefix to a KV v2 target under a destination prefix"},
	{Name: []string{"secrets", "scoped-syncs", "list"}, Method: "GET", Path: "/api/v1/secrets/scoped-syncs", Summary: "List scoped syncs"},
	{Name: []string{"secrets", "scoped-syncs", "show"}, Method: "GET", Path: "/api/v1/secrets/scoped-syncs/{id}", Summary: "Show a scoped sync with the destination keys it manages and their delivery status"},
	{Name: []string{"secrets", "scoped-syncs", "replace"}, Method: "PUT", Path: "/api/v1/secrets/scoped-syncs/{id}", Body: bodyFile, Summary: "Replace a scoped sync's definition in place; moving the destination releases the keys it managed there, which stay"},
	{Name: []string{"secrets", "scoped-syncs", "remove"}, Method: "DELETE", Path: "/api/v1/secrets/scoped-syncs/{id}", Summary: "Remove a scoped sync; the destination keys it wrote stay"},
	{Name: []string{"secrets", "scoped-syncs", "mode"}, Method: "PUT", Path: "/api/v1/secrets/scoped-syncs/{id}/mode", Body: bodyFile, Summary: "Set a scoped sync's mode: manual, auto, or approved (planned like auto, each plan applied once approved)"},
	{Name: []string{"secrets", "scoped-syncs", "preview"}, Method: "POST", Path: "/api/v1/secrets/scoped-syncs/{id}/preview", ReadOnly: true, Summary: "Preview a scoped sync: a value-free plan per destination key and its digest"},
	{Name: []string{"secrets", "scoped-syncs", "apply"}, Method: "POST", Path: "/api/v1/secrets/scoped-syncs/{id}/apply", Body: bodyFile, Summary: "Apply a reviewed scoped sync plan by its plan_digest; a changed source or destination makes it stale"},
	{Name: []string{"secrets", "syncs", "workload-identities", "create"}, Method: "POST", Path: "/api/v1/secrets/syncs/workload-identity-sources", Body: bodyFile, Summary: "Create a cloud workload-identity source for bounded secret-sync delivery"},
	{Name: []string{"secrets", "syncs", "workload-identities", "list"}, Method: "GET", Path: "/api/v1/secrets/syncs/workload-identity-sources", Summary: "List secret-sync workload-identity sources and runtime status"},
	{Name: []string{"secrets", "syncs", "workload-identities", "get"}, Method: "GET", Path: "/api/v1/secrets/syncs/workload-identity-sources/{id}", Summary: "Get a secret-sync workload-identity source"},
	{Name: []string{"secrets", "syncs", "workload-identities", "update"}, Method: "PUT", Path: "/api/v1/secrets/syncs/workload-identity-sources/{id}", Body: bodyFile, Summary: "Replace a secret-sync workload-identity source"},
	{Name: []string{"secrets", "syncs", "workload-identities", "delete"}, Method: "DELETE", Path: "/api/v1/secrets/syncs/workload-identity-sources/{id}", Summary: "Delete a secret-sync workload-identity source"},
	{Name: []string{"secrets", "scans", "repositories"}, Method: "GET", Path: "/api/v1/secrets/scans/repositories", Summary: "Show repository secret-scanning posture"},
	{Name: []string{"secrets", "scans", "move"}, Method: "POST", Path: "/api/v1/discovery/findings/{id}/secret-move", Summary: "Move a leaked secret a scan found into the native store: re-find it in your checkout, store it, link the finding"},
	{Name: []string{"secrets", "scans", "hooks", "test"}, Method: "POST", Path: "/api/v1/secrets/scans/hooks/{hook_id}", Summary: "Send a signed ping (or a push payload) to a native GitHub scan webhook with its secret, as GitHub would"},
	{Name: []string{"secrets", "scans", "repositories", "webhook"}, Method: "POST", Path: "/api/v1/secrets/scans/repositories/{provider}/webhook", Body: bodyFile, Summary: "Queue a normalized repository secret scan"},
	{Name: []string{"secrets", "scans", "third-party"}, Method: "GET", Path: "/api/v1/secrets/scans/third-party", Summary: "Show CI/CD, registry, Slack, and Jira secret-scanning posture"},
	{Name: []string{"secrets", "scans", "third-party", "ingest"}, Method: "POST", Path: "/api/v1/secrets/scans/third-party/{provider}/ingest", Body: bodyFile, Summary: "Queue a CI/CD, registry, Slack, or Jira artifact secret scan"},
	{Name: []string{"secrets", "scans", "preview"}, Method: "POST", Path: "/api/v1/secrets/scans/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact effect-free Gitleaks scan plan"},
	{Name: []string{"secrets", "scans", "run"}, Method: "POST", Path: "/api/v1/secrets/scans", Body: bodyFile, Summary: "Run Gitleaks and record redacted scan findings"},
	{Name: []string{"secrets", "shares", "preview"}, Method: "POST", Path: "/api/v1/secrets/shares/preview", Body: bodyFile, ReadOnly: true, Summary: "Review a one-time share plan without sending the value"},
	{Name: []string{"secrets", "shares", "create"}, Method: "POST", Path: "/api/v1/secrets/shares", Body: bodyFile, Summary: "Create a reviewed one-time secret share"},
	{Name: []string{"secrets", "shares", "redeem"}, Method: "POST", Path: "/api/v1/secrets/shares/redeem", Body: bodyFile, Summary: "Redeem a secret share"},
	{Name: []string{"secrets", "pki", "preview"}, Method: "POST", Path: "/api/v1/secrets/pki/preview", Body: bodyFile, ReadOnly: true, Summary: "Review exact PKI issuance prerequisites and effects in an effect-free plan"},
	{Name: []string{"secrets", "pki"}, Method: "POST", Path: "/api/v1/secrets/pki", Body: bodyFile, Summary: "Sign a requester CSR or explicitly request a deprecated server-generated PKI keypair"},

	// Transit/EaaS served key operations (KMS-01/F66). These commands call fixed
	// compile-time Go handlers behind internal/crypto, matching prior-art adapter
	// shapes such as crypto.Signer / JCA / OpenSSL ENGINE without runtime provider
	// registration or policy-fed crypto-provider behavior.
	{Name: []string{"kmip", "clients", "list"}, Method: "GET", Path: "/api/v1/kmip/clients", Summary: "List this tenant's registered KMIP clients"},
	{Name: []string{"kmip", "clients", "register"}, Method: "POST", Path: "/api/v1/kmip/clients", Body: bodyFile, Summary: "Register a KMIP client and print its one-time enrollment username and password"},
	{Name: []string{"kmip", "clients", "enroll"}, Method: "POST", Path: "/api/v1/kmip/clients/{id}/enrollment", Summary: "Issue a KMIP client a new one-time enrollment, for a move to a new certificate"},
	{Name: []string{"kmip", "clients", "remove"}, Method: "DELETE", Path: "/api/v1/kmip/clients/{id}", Summary: "Remove a KMIP client; its certificate is refused from its next request"},
	{Name: []string{"transit", "keys", "list"}, Method: "GET", Path: "/api/v1/transit/keys", Summary: "List tenant-scoped Transit key metadata"},
	{Name: []string{"transit", "keys", "versions"}, Method: "GET", Path: "/api/v1/transit/keys/{name}/versions", Summary: "List the complete metadata-only history for a Transit key"},
	{Name: []string{"transit", "status"}, Method: "GET", Path: "/api/v1/transit/status", Summary: "Read effect-free Transit restore and KMIP runtime posture"},
	{Name: []string{"transit", "keys", "create"}, Method: "POST", Path: "/api/v1/transit/keys", Body: bodyFile, Summary: "Create a tenant-scoped transit key"},
	{Name: []string{"transit", "keys", "rotate"}, Method: "POST", Path: "/api/v1/transit/keys/rotate", Body: bodyFile, Summary: "Rotate a tenant-scoped transit key"},
	{Name: []string{"transit", "keys", "trim"}, Method: "POST", Path: "/api/v1/transit/keys/trim", Body: bodyFile, Summary: "Destroy a transit key's versions below min_available_version (keys:approve)"},
	{Name: []string{"transit", "keys", "delete"}, Method: "POST", Path: "/api/v1/transit/keys/delete", Body: bodyFile, Summary: "Destroy a transit key and every version of it (keys:approve)"},
	{Name: []string{"transit", "encrypt"}, Method: "POST", Path: "/api/v1/transit/encrypt", Body: bodyFile, Summary: "Encrypt plaintext with a transit key"},
	{Name: []string{"transit", "decrypt"}, Method: "POST", Path: "/api/v1/transit/decrypt", Body: bodyFile, Summary: "Decrypt transit ciphertext"},
	{Name: []string{"transit", "rewrap"}, Method: "POST", Path: "/api/v1/transit/rewrap", Body: bodyFile, Summary: "Re-encrypt transit ciphertext under the current key version"},
	{Name: []string{"transit", "hmac"}, Method: "POST", Path: "/api/v1/transit/hmac", Body: bodyFile, Summary: "Compute an HMAC with a transit key"},
	{Name: []string{"transit", "sign"}, Method: "POST", Path: "/api/v1/transit/sign", Body: bodyFile, Summary: "Sign a message with a transit signing key"},
	{Name: []string{"transit", "verify"}, Method: "POST", Path: "/api/v1/transit/verify", Body: bodyFile, Summary: "Verify a transit signature"},

	// Code-signing (CLM-06/F50). The served API signs artifact digests with a
	// managed key or a verified keyless identity, then queues Rekor transparency-log
	// publication through outbox.
	{Name: []string{"code-signing", "preview"}, Method: "POST", Path: "/api/v1/code-signing/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact managed-key signing plan without signing or publishing"},
	{Name: []string{"code-signing", "keyless-preview"}, Method: "POST", Path: "/api/v1/code-signing/keyless/preview", Body: bodyFile, ReadOnly: true, Summary: "Review an exact keyless signing plan without attesting, signing, or publishing"},
	{Name: []string{"code-signing", "sign"}, Method: "POST", Path: "/api/v1/code-signing/sign", Body: bodyFile, Summary: "Sign an artifact digest with a managed code-signing key"},
	{Name: []string{"code-signing", "keys", "certificate"}, Method: "GET", Path: "/api/v1/code-signing/keys/{key_id}/certificate", Summary: "Show a managed code-signing key's certificate chain, attached or configured (for jarsigner, osslsigncode, Notation)"},
	{Name: []string{"code-signing", "keys", "attach-certificate"}, Method: "PUT", Path: "/api/v1/code-signing/keys/{key_id}/certificate", Body: bodyFile, Summary: "Attach or rotate a managed code-signing key's certificate chain, checked against the key, without a restart"},
	{Name: []string{"code-signing", "keys", "detach-certificate"}, Method: "DELETE", Path: "/api/v1/code-signing/keys/{key_id}/certificate", Summary: "Remove the certificate chain attached to a managed code-signing key; the configured chain, if any, is served again"},
	{Name: []string{"code-signing", "keys", "csr"}, Method: "POST", Path: "/api/v1/code-signing/keys/{key_id}/csr", Body: bodyFile, Summary: "Get a certificate request signed by a managed code-signing key inside the signer"},
	{Name: []string{"code-signing", "keyless"}, Method: "POST", Path: "/api/v1/code-signing/keyless", Body: bodyFile, Summary: "Sign an artifact digest with a verified Sigstore/Fulcio identity"},
	{Name: []string{"code-signing", "rekor-bundle"}, Method: "GET", Path: "/api/v1/code-signing/identities/{operation_id}/rekor-bundle", Summary: "Show a signing operation's recorded Rekor entry and its cosign bundle (for cosign attach signature --rekor-response)"},

	// BYOK/HSM managed-key lifecycle (CRYPTO-005). Generate mints provider-resident
	// material; rotate/revoke/zeroize are destructive and require a distinct-approver
	// approval (dual control) recorded through the dedicated served approval route.
	{Name: []string{"managed-keys", "custody"}, Method: "GET", Path: "/api/v1/managed-keys/custody", Summary: "Show secret-free HSM/KMS provider requirements and current signer readiness"},
	{Name: []string{"managed-keys", "list"}, Method: "GET", Path: "/api/v1/managed-keys", Query: []string{"limit", "cursor"}, Summary: "List tenant managed keys from the durable projection after a restart"},
	{Name: []string{"managed-keys", "get"}, Method: "GET", Path: "/api/v1/managed-keys/{provider}/{key_id}", Summary: "Read one managed key using its provider and key handle"},
	{Name: []string{"managed-keys", "operation"}, Method: "GET", Path: "/api/v1/managed-keys/operations/{operation_id}", Summary: "Read the durable status of an accepted managed-key command"},
	{Name: []string{"managed-keys", "preview"}, Method: "POST", Path: "/api/v1/managed-keys/preview", Body: bodyFile, ReadOnly: true, Summary: "Review managed-key generation without writing state or contacting the provider"},
	{Name: []string{"managed-keys", "generate"}, Method: "POST", Path: "/api/v1/managed-keys", Body: bodyFile, Summary: "Generate a BYOK/HSM-resident managed key"},
	{Name: []string{"managed-keys", "approve"}, Method: "POST", Path: "/api/v1/managed-keys/approvals", Body: bodyApprovalFile, Summary: "Approve an exact immutable managed-key request"},
	{Name: []string{"managed-keys", "rotate"}, Method: "POST", Path: "/api/v1/managed-keys/rotate", Body: bodyFile, Summary: "Rotate a managed key (requires dual-control approval)"},
	{Name: []string{"managed-keys", "revoke"}, Method: "POST", Path: "/api/v1/managed-keys/revoke", Body: bodyFile, Summary: "Revoke a managed key at the provider (requires dual-control approval)"},
	{Name: []string{"managed-keys", "zeroize"}, Method: "POST", Path: "/api/v1/managed-keys/zeroize", Body: bodyFile, Summary: "Zeroize a managed key's material at the provider (requires dual-control approval)"},
	{Name: []string{"managed-keys", "verify-custody"}, Method: "POST", Path: "/api/v1/managed-keys/verify-custody", Body: bodyFile, Summary: "Prove the provider can still sign with this managed key and record the proof time"},
}

var specialCommandTable = []Command{
	{Name: []string{"pcas", "succession", "approval", "prepare"}, Summary: "Prepare an exact custody-bound payload for an independent approval authority"},
	{Name: []string{"pcas", "succession", "approval", "assemble"}, Summary: "Verify a detached authority signature and assemble a succession request"},
	{Name: []string{"audit", "verify"}, Summary: "Verify any saved audit export completely offline"},
	{Name: []string{"run"}, Summary: "Run a child process with fetched secrets injected into its environment"},
	{Name: []string{"access", "run"}, Summary: "Run a command with a short-lived access bundle run credential, revoked when it exits"},
	{Name: []string{"access", "agent"}, Summary: "Run an agent or CI job with gateway-only sessions to its delegated accounts and no credential; the sessions end when it exits"},
	{Name: []string{"switching", "import", "preview"}, Method: "POST", Path: "/api/v1/switching/imports/preview", Summary: "Map another product's certificate export without changing state: outcomes, gaps and the digest to apply"},
	{Name: []string{"switching", "import", "apply"}, Method: "POST", Path: "/api/v1/switching/imports", Summary: "Apply a reviewed export digest: record the import, its certificates (watch-only) and owners"},
	{Name: []string{"secrets", "scans", "staged-diff"}, Summary: "Scan staged or CI-diff Git files with Gitleaks before commit or merge"},
	{Name: []string{"secrets", "scans", "pre-commit", "install"}, Summary: "Install a Git pre-commit hook that blocks leaked secrets"},
}

// Commands returns the CLI's command set.
func Commands() []Command {
	out := make([]Command, 0, len(commandTable)+len(specialCommandTable))
	out = append(out, commandTable...)
	out = append(out, specialCommandTable...)
	return out
}

// pathParams returns the {placeholder} names in the command's path, in order.
func (c Command) pathParams() []string {
	var out []string
	rest := c.Path
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			return out
		}
		closeIdx := strings.IndexByte(rest[open:], '}')
		if closeIdx < 0 {
			return out
		}
		out = append(out, rest[open+1:open+closeIdx])
		rest = rest[open+closeIdx+1:]
	}
}

// matchCommand finds the command whose name is the longest prefix of words, and
// returns the remaining (non-name) arguments.
func matchCommand(words []string) (Command, []string, bool) {
	best := -1
	var match Command
	for _, c := range commandTable {
		if len(c.Name) <= len(words) && hasPrefix(words, c.Name) && len(c.Name) > best {
			best = len(c.Name)
			match = c
		}
	}
	if best < 0 {
		return Command{}, nil, false
	}
	return match, words[best:], true
}

func hasPrefix(words, prefix []string) bool {
	for i, p := range prefix {
		if words[i] != p {
			return false
		}
	}
	return true
}
