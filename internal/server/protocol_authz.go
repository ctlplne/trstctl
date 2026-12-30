// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
)

const ProtocolFeatureAuthzTestRef = "internal/server/protocol_authz_test.go"

// ProtocolAuthzEntry records the authorization contract for one non-/api/v1
// protocol surface. RoutePatterns includes mounted operations that refuse
// requests by policy. Permission gives the primary issuance permission.
// PrincipalMapping explains exceptions, including public bootstrap reads,
// protocol credentials and operations that require a different permission.
// PublicRationale explains protocols without a trstctl permission check.
type ProtocolAuthzEntry struct {
	Protocol            string
	FeatureIDs          []string
	RoutePatterns       []string
	Permission          authz.Permission
	PublicRationale     string
	TenantMapping       string
	PrincipalMapping    string
	EnablementAuthority string
	DefaultDenyTest     string
}

// ProtocolAuthzManifest is the feature-to-authz manifest for the served enrollment,
// SSH, SPIFFE, ACME, and timestamping protocol surfaces.
func ProtocolAuthzManifest() []ProtocolAuthzEntry {
	return []ProtocolAuthzEntry{
		{
			Protocol:            "acme",
			FeatureIDs:          []string{"F5", "F46", "F69", "F70", "F71", "F72", "F73", "F74"},
			RoutePatterns:       protocolAuthzRoutePatterns("acme"),
			PublicRationale:     "ACME is a public CA protocol: the ACME account key, JWS nonce, challenge validation, and certificate possession checks authenticate the action rather than a trstctl bearer token.",
			TenantMapping:       "tenant is fixed by protocols.acme.tenant_id or the server default tenant before ACME state/log events are appended.",
			PrincipalMapping:    "The account key thumbprint identifies the caller. Account reads, updates and order listings require a signature from the account named in the URL. The orders list uses POST-as-GET. Issuance also checks identifier authorization.",
			EnablementAuthority: "operator/admin configuration enables the mount; any future runtime toggle must require " + string(authz.CertsIssue) + ".",
			DefaultDenyTest:     "internal/server/protocols_served_test.go",
		},
		{
			Protocol:      "est",
			FeatureIDs:    []string{"F22"},
			RoutePatterns: protocolAuthzRoutePatterns("est"),
			Permission:    authz.CertsIssue,
			TenantMapping: "The EST mount binds protocols.est.tenant_id or the server default tenant. API tokens, device proofs and renewal certificates must belong to that tenant.",
			PrincipalMapping: "The main listener serves cacerts and csrattrs publicly on both the default and factory paths. " +
				"The default path checks bearer token authority (certs:issue), ABAC, policy and profile requirements before enrollment or renewal. " +
				"Factory enrollment and renewal require CSR-bound proofs signed by the birth key and current operational key respectively. " +
				"The separate mutual-TLS listener requires an eligible EST certificate for renewal and refuses initial enrollment. Server-side key generation is disabled.",
			EnablementAuthority: "operator/admin configuration enables the mount; API tokens used for enrollment must carry " + string(authz.CertsIssue) + ".",
			DefaultDenyTest:     "internal/server/protocols_served_enroll_test.go",
		},
		{
			Protocol:        "scep",
			FeatureIDs:      []string{"F23", "F56"},
			RoutePatterns:   protocolAuthzRoutePatterns("scep"),
			PublicRationale: "GetCACaps and GetCACert are public bootstrap operations. PKIOperation checks CMS protection, transaction identity, the applicable challenge policy and the enrollment profile.",
			TenantMapping:   "tenant is fixed by protocols.scep.tenant_id or the server default tenant before the enroller records certificate events.",
			PrincipalMapping: "SCEP enrollment binds the client certificate and request transaction. " +
				"The mscep_admin challenge page requires HTTP Basic credentials for an enabled hmac-dynamic policy in this tenant. The optional plain-HTTP publication listener omits that page.",
			EnablementAuthority: "operator/admin configuration enables the mount; any future runtime toggle must require " + string(authz.CertsRequest) + ".",
			DefaultDenyTest:     "internal/server/protocols_served_enroll_test.go",
		},
		{
			Protocol:            "cmp",
			FeatureIDs:          []string{"F55"},
			RoutePatterns:       protocolAuthzRoutePatterns("cmp"),
			PublicRationale:     "CMP is a PKI enrollment protocol: the protected PKIMessage, transaction id idempotency, profile checks, and sealed RA transport key are the protocol credential boundary.",
			TenantMapping:       "tenant is fixed by protocols.cmp.tenant_id or the server default tenant before the enroller records certificate events.",
			PrincipalMapping:    "principal is the CMP PKIMessage transaction and subject CSR; request headers are not trusted as identity.",
			EnablementAuthority: "operator/admin configuration enables the mount; any future runtime toggle must require " + string(authz.CertsRequest) + ".",
			DefaultDenyTest:     "internal/server/protocols_served_enroll_test.go",
		},
		{
			Protocol:      "ssh",
			FeatureIDs:    []string{"F43", "F45"},
			RoutePatterns: protocolAuthzRoutePatterns("ssh"),
			// Reading a signed reset is distinct from submitting one through the API.
			Permission:    authz.CertsIssue,
			TenantMapping: "tenant is fixed by protocols.ssh.tenant_id or the server default tenant when the signer-backed SSH CA is built; the authenticated caller must belong to that same tenant.",
			PrincipalMapping: "The CA key, KRL, signed KRL and signed reset bundles are public trust material. Fetching a bundle cannot reset an adoption. " +
				"The authenticated trstctl caller (API token or session) must hold " + string(authz.CertsIssue) + " to issue and " + string(authz.CertsWrite) + " to revoke. " +
				"ABAC deny rules and the per-tenant rate limit apply. Direct user and host issuance check protocols.ssh_user_principals and protocols.ssh_host_principals respectively. " +
				"The ssh.cert.issued and ssh.cert.revoked events record the caller as actor with the principal names and validity.",
			EnablementAuthority: "operator/admin configuration enables the mount; issuance requires " + string(authz.CertsIssue) + " and revocation requires " + string(authz.CertsWrite) + ".",
			DefaultDenyTest:     "internal/server/protocols_served_spiffe_ssh_test.go",
		},
		{
			Protocol:            "tsa",
			FeatureIDs:          []string{"F51"},
			RoutePatterns:       protocolAuthzRoutePatterns("tsa"),
			PublicRationale:     "RFC 3161 timestamping is a public protocol: the request contains a hashed message imprint, not tenant data, and the signer-held TSA key only returns an auditable timestamp token.",
			TenantMapping:       "tenant is fixed by protocols.tsa.tenant_id or the server default tenant when the TSA authority is built.",
			PrincipalMapping:    "principal is the timestamp request nonce/message-imprint tuple; request headers are not trusted as identity.",
			EnablementAuthority: "operator/admin configuration enables the mount; any future runtime toggle must require " + string(authz.CertsIssue) + ".",
			DefaultDenyTest:     "internal/tsa/http_test.go",
		},
		{
			Protocol:            "spiffe",
			FeatureIDs:          []string{"F24", "F25", "F30"},
			RoutePatterns:       protocolAuthzRoutePatterns("spiffe"),
			PublicRationale:     "The SPIFFE Workload API is local UDS-only and requires workload.spiffe.io:true metadata; caller selectors, not bearer headers, decide which registered workload identity can receive an SVID.",
			TenantMapping:       "tenant is fixed by protocols.spiffe.tenant_id or the server default tenant in the Workload API server config.",
			PrincipalMapping:    "principal is the local UDS caller selector set matched against registration entries and the requested SPIFFE ID/audience.",
			EnablementAuthority: "operator/admin configuration enables the socket; any future runtime registration toggle must require " + string(authz.CertsIssue) + ".",
			DefaultDenyTest:     "internal/server/protocols_served_spiffe_ssh_test.go",
		},
	}
}

func protocolHTTPMountPatterns(protocol string) []string {
	switch protocol {
	case "acme":
		return []string{"/directory", "/acme/"}
	case "est":
		return []string{"/.well-known/est/"}
	case "scep":
		return []string{"/scep", "/scep/"}
	case "cmp":
		return []string{"/cmp"}
	case "ssh":
		return []string{"/ssh/"}
	case "tsa":
		return []string{"/tsa"}
	default:
		return nil
	}
}

// protocolHTTPNamespacePatterns returns every path shape owned by an HTTP machine
// protocol, including child paths that are not valid operations. The root mux
// reserves this larger set before the browser SPA fallback so a disabled or
// misspelled protocol URL can never become a successful console document.
func protocolHTTPNamespacePatterns(protocol string) []string {
	switch protocol {
	case "acme":
		return []string{"/directory", "/directory/", "/acme/"}
	case "est":
		return []string{"/.well-known/est/"}
	case "scep":
		return []string{"/scep", "/scep/"}
	case "cmp":
		return []string{"/cmp", "/cmp/"}
	case "ssh":
		return []string{"/ssh/"}
	case "tsa":
		return []string{"/tsa", "/tsa/"}
	default:
		return nil
	}
}

func protocolAuthzRoutePatterns(protocol string) []string {
	switch protocol {
	case "acme":
		return []string{
			"GET /directory",
			"GET /acme/renewal-info/{certid}",
			"GET /acme/new-nonce",
			"HEAD /acme/new-nonce",
			"POST /acme/new-account",
			"POST /acme/acct/{id}",
			"POST /acme/acct/{id}/orders",
			"POST /acme/new-order",
			"POST /acme/authz/{id}",
			"POST /acme/chal/{id}",
			"POST /acme/order/{id}",
			"POST /acme/order/{id}/finalize",
			"POST /acme/cert/{id}",
			"POST /acme/key-change",
			"POST /acme/revoke-cert",
		}
	case "est":
		return []string{
			"GET /.well-known/est/cacerts",
			"GET /.well-known/est/csrattrs",
			"POST /.well-known/est/simpleenroll",
			"POST /.well-known/est/simplereenroll",
			"POST /.well-known/est/serverkeygen", // Mounted but disabled.
			"GET /.well-known/est/factory/cacerts",
			"GET /.well-known/est/factory/csrattrs",
			"POST /.well-known/est/factory/simpleenroll",
			"POST /.well-known/est/factory/simplereenroll",
		}
	case "scep":
		return []string{
			"GET /scep?operation=GetCACaps",
			"GET /scep?operation=GetCACert",
			"GET /scep?operation=PKIOperation",
			"POST /scep?operation=PKIOperation",
			"GET /scep/pkiclient.exe?operation=GetCACaps",
			"GET /scep/pkiclient.exe?operation=GetCACert",
			"GET /scep/pkiclient.exe?operation=PKIOperation",
			"POST /scep/pkiclient.exe?operation=PKIOperation",
			"GET /scep/mscep_admin/{policy}",
		}
	case "cmp":
		return []string{"POST /cmp"}
	case "ssh":
		return []string{
			"GET /ssh/ca",
			"POST /ssh/issue/user",
			"POST /ssh/issue/host",
			"GET /ssh/krl",
			"GET /ssh/krl/signed",
			"GET /ssh/krl/resets",
			"POST /ssh/revoke",
		}
	case "tsa":
		return []string{"POST /tsa"}
	case "spiffe":
		return []string{
			"gRPC UDS " + workloadpb.SpiffeWorkloadAPI_FetchX509SVID_FullMethodName,
			"gRPC UDS " + workloadpb.SpiffeWorkloadAPI_FetchX509Bundles_FullMethodName,
			"gRPC UDS " + workloadpb.SpiffeWorkloadAPI_FetchJWTSVID_FullMethodName,
			"gRPC UDS " + workloadpb.SpiffeWorkloadAPI_FetchJWTBundles_FullMethodName,
			"gRPC UDS " + workloadpb.SpiffeWorkloadAPI_ValidateJWTSVID_FullMethodName,
		}
	default:
		return nil
	}
}
