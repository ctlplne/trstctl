// SPDX-License-Identifier: BUSL-1.1

package connector

import "sort"

// What each E1 connector family is actually known to work against (epic E3).
//
// The obvious shape for this surface is a firmware compatibility table — "F5
// BIG-IP 15.1–17.1 supported" — and that shape is the reason it is not what this
// is. A version range is a claim about hardware somebody ran, and this
// repository has run none. Publishing one would be marketing wearing the
// clothes of evidence, and an operator would reasonably plan a migration around
// it.
//
// What this repository can attest is narrower and true: which API or local
// execution contract each connector implements, which operations its tests
// exercise, and what is explicitly not covered. DeviceProven separately tells
// callers whether that test is a faithful management-API double. Keeping those
// facts separate prevents an ordinary connector unit test from being presented
// as appliance proof.
//
// The distinction matters most when it disappoints. An operator asking "will
// this work against our 16.1 boxes" deserves "we implement iControl REST and
// exercise these three calls against a double of it; nobody has run it against
// 16.1 hardware" rather than a version number that was typed rather than
// measured.

// SupportRow is one family's attested support surface.
type SupportRow struct {
	// Family is the connector name.
	Family string
	// APIContract names the management API this connector speaks, in the
	// vendor's own terms, so an operator can match it to their device's docs.
	APIContract string
	// ProvenOperations are the operations exercised against a faithful double
	// of that API in this repository's test suite. Read from the code that
	// exists, not from intent.
	ProvenOperations []string
	// KnownLimits are the things this family cannot do, stated plainly. A limit
	// here is a property of the device's API, not a backlog item — the
	// difference matters, because one is a constraint to design around and the
	// other is a wait.
	KnownLimits []string
	// HardwareTested is whether any physical or vendor-hosted device has been
	// run against this connector in CI.
	//
	// False for every family today, and it is a field rather than a footnote so
	// the surface cannot quietly imply otherwise. When a family gains a real
	// device in CI this flips and the docs page regenerates.
	HardwareTested bool
	// ProvenAgainst says what the family's tests run against.
	ProvenAgainst string
}

// What a family is proven against.
const (
	// ProvenOnStock is the vendor's own program, run by the tests.
	ProvenOnStock = "stock software"
	// ProvenOnStandIn is a stand-in written from the vendor's documentation.
	ProvenOnStandIn = "stand-in from vendor documents"
	// ProvenOnOwnContract is a stand-in of a contract that no vendor document
	// describes.
	ProvenOnOwnContract = "stand-in without vendor documents"
)

// supportMatrix is the attested surface, one row per accepted E1 family. The
// exact-denominator guard in support_matrix_test.go cross-checks this table
// against E1Families, so a family cannot vanish from the published matrix just
// because its relay migration has not been implemented.
var supportMatrix = []SupportRow{
	{
		Family:        "a10",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "A10 Thunder aXAPI v3",
		ProvenOperations: []string{
			"deploy: upload certificate and key, then bind to the client-SSL template",
			"rollback: re-bind the template to a previously installed certificate",
		},
		KnownLimits: []string{
			"a client-SSL template that sets hsm-type or template-hsm is never given another key; the hint works one way only: A10 documents no property that says where one key is held, so a template without them is delivered to as before",
			"memory is written only with configuration_save=exclusive_device; without it, save the configuration before the appliance restarts",
			"both members of a high availability pair are not reached: one management address is changed, and configuration synchronization between members is the operator's",
			"proven against a stand-in written from the ACOS 6.0.2 aXAPI reference; no Thunder has confirmed it",
			"a client-ssl template with several certificates must already hold one installed by the destination, or only the one to renew",
			"a10 cannot generate the key on the appliance: the reference gives no way to put subject alternative names in a request",
			"partition-aware deploys are not modeled",
		},
	},
	{
		Family:        "aws-acm",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "AWS Certificate Manager (AWS JSON 1.1) and Elastic Load Balancing v2 listeners (Query API), SigV4",
		ProvenOperations: []string{
			"deploy: import an externally issued certificate and key into a new or existing ACM ARN",
			"listener target (listener_arn): import each deploy as a new certificate tagged with its fingerprint and point the listener's default certificate at it (A166-L2)",
			"rollback: point the listener back at the predecessor, found by its tag and confirmed by reading it back, uploading nothing (listener targets)",
			"readback: the certificate the listener serves by default (listener targets)",
			"request contract: sign the exact AWS JSON 1.1 and Query API requests with SigV4 through the connector sandbox",
		},
		KnownLimits: []string{
			"AWS documents no customer HSM for a certificate that ACM holds, so there is nothing to check before an import",
			"a target without listener_arn re-imports in place under one certificate ARN, which keeps no previous " +
				"version, so it can neither roll back nor read back",
			"a listener target re-points the listener's default certificate only; SNI certificates added to the " +
				"listener and CloudFront distributions are not re-pointed",
			"proven against ACM and Elastic Load Balancing stand-ins that verify SigV4; a live account is not yet proven",
		},
	},
	{
		Family:        "azure-keyvault",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "Azure Key Vault Certificates and Secrets REST API v7.4 (import, versions, version secret)",
		ProvenOperations: []string{
			"deploy: import a PEM certificate and an exportable key as a new version of a named vault certificate",
			"rollback: find the predecessor's version by fingerprint, read that version's retained secret and import it as the newest version (A166-L1)",
			"readback: the fingerprint of the version the vault serves by name",
			"authentication: obtain a Key Vault access token from Microsoft Entra using the stored oauth_credentials_ref application grant, or use bearer_token_ref",
		},
		KnownLimits: []string{
			"nothing is imported over a certificate whose current key or policy is RSA-HSM or EC-HSM; reading the key needs the keys/get permission, and without it the policy of an imported certificate decides. trstctl does not have the vault make the next HSM key and hand out its CSR",
			"a PEM key is imported as PKCS #8",
			"automatic access token renewal requires a public Azure vault and a valid application secret. An external process must update bearer_token_ref",
			"rollback re-imports the predecessor's key from the vault's own copy, so it needs that version's key to be " +
				"exportable and the identity to be allowed to read secrets; consumers that read a certificate by version, " +
				"not by name, are not re-pointed",
			"proven against a Key Vault stand-in written from the REST API; a live vault is not yet proven",
		},
	},
	{
		Family:        "cisco",
		ProvenAgainst: ProvenOnStandIn,
		APIContract: "Cisco ISE OpenAPI system certificates (import, per-node list, role update) for targets " +
			"with node_hostname and certificate_roles; the legacy certificate-import call (HTTP Basic, JSON) otherwise",
		ProvenOperations: []string{
			"deploy (node_hostname and certificate_roles): import the certificate and the password-protected key as a system certificate " +
				"on the node under a fingerprint-derived friendly name, bound to the named roles; the predecessor " +
				"stays in the node's system store",
			"rollback: move the roles back to a previously imported fingerprint-named system certificate, uploading " +
				"nothing (targets with node_hostname only)",
			"readback: report the system certificate serving the target's roles on the node, and whether it serves " +
				"all of them (targets with node_hostname only)",
			"deploy (legacy): import certificate and key under a named entry",
			"appliance key (key_generation=appliance, targets with node_hostname): ISE generates an ECDSA P-256 " +
				"key and a CSR on the node, the request ID is kept for the renewal job so a retry reuses it, and the " +
				"signed certificate is bound to the request under its fingerprint name with the target's roles",
		},
		KnownLimits: []string{
			"Cisco documents no way to tell whether an ISE certificate's key is held in hardware, so trstctl cannot check it before it replaces the certificate",
			"proven against a stand-in written from the field list of the vendor's SDK; no ISE has confirmed it",
			"the legacy import of a target without node_hostname appears in no Cisco document and is not expected to work on a device; set node_hostname and certificate_roles",
			"a target without node_hostname imports in place under the target name; its rollback and readback are " +
				"refused as not configured rather than reported done",
			"an ISE role belongs to one system certificate per node, so a deploy or rollback takes the role from the " +
				"certificate that held it, and moving the Admin role restarts that node's application server",
			"system certificates accumulate on the node, one per deploy, and nothing removes them",
			"an appliance-key bind sends only the leaf, so the node must already trust the issuing CA, and ISE " +
				"turns a request into its system certificate when bound, so a renewal picked up after its bind stops",
		},
	},
	{
		Family:        "envoy",
		ProvenAgainst: ProvenOnOwnContract,
		APIContract:   "a trstctl HTTP contract for a secret-serving endpoint (v3 Secret payload); it is not an Envoy API",
		ProvenOperations: []string{
			"deploy: read the current SDS secret and push the desired v3 Secret only when it differs",
			"retry: after a lost update reply, read the certificate again and skip the write if it matches",
			"relay deploy: a target declaring vantage network is driven by the network relay through the " +
				"same connector (targets with vantage network only)",
		},
		KnownLimits: []string{
			"the endpoint is a management service you provide. See Envoy certificate delivery in the deployment connector guide for the HTTP contract and listener check",
			"the default target is a co-resident loopback SDS endpoint and executes on a host agent; a target " +
				"that declares vantage network is driven by a network relay against a remote SDS endpoint",
			"no automatic restore after a failed write. GET never retrieves a key. Explicit host restore requires a proven predecessor retained by the agent",
			"no E1 network-relay migration as a family: the relay path exists only for targets that declare " +
				"it, and no family-wide refusal or readback exists",
		},
	},
	{
		Family:        "f5",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "F5 BIG-IP iControl REST",
		ProvenOperations: []string{
			"deploy: upload, crypto-install, and bind to a Client SSL profile",
			"rollback: re-bind the profile to a previously installed crypto object",
			"readback: report the selected Client SSL certificate. Deploy and rollback preserve the other slots and verify the complete binding list",
			"HA-peer sync: deploy, rollback, and readback reach BOTH peers when a peer " +
				"endpoint is configured — a pair whose certificate stores do not replicate " +
				"is treated as one target, and a readback reports serving only when both " +
				"peers are bound to the deployed certificate",
			"appliance key (key_generation=appliance, single BIG-IP): the BIG-IP generates an ECDSA P-256 " +
				"key and CSR named for the renewal job, the signed certificate is installed and the Client SSL " +
				"profile bound to it with that key, and a rollback re-binds a predecessor with its own key",
		},
		KnownLimits: []string{
			"the intermediates of each certificate are installed as their own object and set as the profile's chain; an operator's chain object is not deleted",
			"uploaded files are removed from /var/config/rest/downloads after the install, also after a failure; an account that may not run rm overwrites them with one byte instead, and if both fail the deployment fails and names the rm command",
			"a key that the BIG-IP holds in its FIPS card or a network HSM (securityType fips or nethsm) is never replaced: nothing is changed. Where the device does not tell, only an administrator's permission for the destination allows a software key",
			"proven against a stand-in; no BIG-IP has confirmed it",
			"an HA pair keeps control-plane keys: each BIG-IP keeps its own crypto objects, so each peer " +
				"would generate a different key for one certificate",
			"the HA peer shares the pair's synced admin credential; a pair with per-peer " +
				"credentials is not modeled",
			"a shared profile requires cert_key_chain_name. Use existing, uniquely named slots without protected keys or unsupported settings. Serialize profile edits when the device lacks conditional writes",
			"configuration_save defaults to manual. exclusive_device requests a device-wide save and verifies each peer separately. Keep other writers out for the entire change",
			"partition (folder) routing is not modeled beyond the default",
		},
	},
	{
		Family:        "fortigate",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "FortiOS REST (monitor vpn-certificate/local/import; CMDB vpn.certificate/local, system/global, vpn.ssl/settings)",
		ProvenOperations: []string{
			"deploy: import the certificate and key as a new local certificate, or change an existing one " +
				"in place; with bind_to (admin or ssl-vpn) the object is fingerprint-named and the " +
				"admin-server-cert or SSL-VPN servercert setting is pointed at it",
			"rollback: re-point the bound setting at a previously installed fingerprint-named " +
				"local certificate (targets with bind_to only)",
			"readback: report the local certificate the bound setting points at (targets with " +
				"bind_to only)",
		},
		KnownLimits: []string{
			"a certificate in certificate hsm-local is never replaced; a key that a TPM or a network HSM protects in any other way is not reported per certificate and is not seen",
			"FortiOS saves a change made through the API unless cfg-save is set to manual or revert; on such a device, save it yourself",
			"proven against a stand-in written from the FortiOS administration guide; no FortiGate has confirmed it, and the full API reference was not read",
			"changing an existing certificate in place (a target without bind_to) is described by no page that was read; prefer bind_to",
			"FortiWeb has another API and is not supported",
			"a target without bind_to deploys in place under the target name, so no predecessor " +
				"survives and its rollback is refused as not configured rather than reported done",
			"FortiOS caps a local-certificate name at 35 characters; a fingerprint-named deploy " +
				"needs a target name of 22 characters or fewer",
			"VDOM routing is not modeled; the certificate is made in the VDOM of the API user",
		},
	},
	{
		Family:        "gcp-certificate-manager",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "Google Cloud Certificate Manager certificates and certificateMapEntries REST API",
		ProvenOperations: []string{
			"deploy: patch a self-managed certificate and private key with updateMask=self_managed; with " +
				"certificate_map_entry the deploy instead creates a fingerprint-named certificate and points " +
				"the map entry at it, leaving the predecessor in the project",
			"rollback: re-point the certificate map entry at a previously created fingerprint-named " +
				"certificate, uploading nothing (targets with certificate_map_entry only); a predecessor the " +
				"project no longer holds fails rather than reporting success",
			"readback: report the certificate the map entry points at (targets with certificate_map_entry only)",
			"completion: poll the returned long-running operation until it succeeds or reaches a bounded failure",
			"authentication: renew access with the stored oauth_credentials_ref Google offline grant, or use bearer_token_ref",
		},
		KnownLimits: []string{
			"a self-managed Google certificate is uploaded with its key and Google documents no hardware option, so there is nothing to check before an upload",
			"automatic token renewal requires a Google OAuth client with offline access for the configured project and location. An external process must update bearer_token_ref",
			"a target without certificate_map_entry patches the target-named certificate in place, so no " +
				"predecessor survives and its rollback is refused as not configured",
			"objects accumulate one certificate per deploy on a map-entry target and nothing prunes them",
			"E1 migrated: an enrolled network relay executes deploys, re-binds and readbacks and the " +
				"control plane refuses the deploy while a relay is enrolled; where none is enrolled the " +
				"control plane's egress-guarded client executes them, including the re-bind rollback",
		},
	},
	{
		Family:        "kemp",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "Kemp LoadMaster API in JSON form (POST /accessv2 with an API key)",
		ProvenOperations: []string{
			"deploy: upload the certificate and key, add missing intermediates, and put the certificate on " +
				"the virtual service while keeping the other certificates of its list",
			"rollback: put a previously installed certificate back on the virtual service",
			"readback: report the certificate the virtual service holds",
		},
		KnownLimits: []string{
			"no LoadMaster document that could be read says where a certificate's key is held, so trstctl cannot check it before it replaces the certificate",
			"a change made through the API is assumed to be kept over a restart and synchronized to the second unit of a pair; no page read says so",
			"needs firmware 7.2.50 or later with the API interface and session management enabled; token_ref holds a LoadMaster API key",
			"the target names the virtual service by index, address:port or nickname",
			"proven against a stand-in written from the vendor's API reference; no LoadMaster has confirmed it",
		},
	},
	{
		Family:        "mysql",
		ProvenAgainst: ProvenOnStock,
		APIContract:   "host-local MySQL TLS files plus a fixed mysql-tls-reload action for ALTER INSTANCE RELOAD TLS",
		ProvenOperations: []string{
			"deploy: replace the configured certificate and key files and run the exact allowlisted reload",
			"rollback: restore the encrypted predecessor bundle on the exact host agent, reload, and reverify",
		},
		KnownLimits: []string{
			"the host-agent lab verifies two replacements and an encrypted predecessor restore on pinned MySQL 8.4.10 using MySQL SSLRequest and stock VERIFY_IDENTITY queries on loopback; external installations require separate qualification",
			"no E1 network-relay migration: execution is host-agent local with no network-relay constructor, " +
				"relay proof, or E1 refusal",
		},
	},
	{
		Family:        "netscaler",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "Citrix NetScaler NITRO REST",
		ProvenOperations: []string{
			"deploy: upload the certificate and key files, then update an existing SSL certkey to use them",
			"rollback: point that certkey back to its predecessor files",
			"readback: check the certificate file on the certkey and whether any SSL virtual server is bound to it",
			"appliance key (key_generation=appliance): the NetScaler generates an ECDSA P-256 key file and a " +
				"CSR named for the renewal job, the certkey binds the signed certificate to that key, and a " +
				"rollback re-binds a predecessor with its own key file, which is never read",
		},
		KnownLimits: []string{
			"a certkey that names a fipskey or an hsmkey is never given another key",
			"each intermediate is added as a certkey named trstctl-ic-<fingerprint> and linked; a link an administrator made between two certkeys of their own stays",
			"key_generation=appliance needs csr_country, csr_state and csr_organization, which the NetScaler requires in a request",
			"the private key files stay in the appliance's SSL directory: the certkey uses the current one and rollback the earlier ones; take down a certificate to remove its files",
			"proven against a stand-in written from the vendor's NITRO client library and documentation; no NetScaler has confirmed it",
			"create the SSL certkey and bind it to the intended virtual server before deployment. A binding to any virtual server does not prove which listener serves the certificate",
			"configuration_save defaults to manual. exclusive_device checks for pending changes, verifies the certkey files and saves only the current partition. A busy or unreadable configuration blocks the change",
			"cluster and HA-pair propagation is not performed; one NSIP is addressed",
		},
	},
	{
		Family:        "paloalto",
		ProvenAgainst: ProvenOnStandIn,
		APIContract:   "PAN-OS XML API (certificate import, config set, partial commit)",
		ProvenOperations: []string{
			"deploy: import the certificate and the private key as separate calls, in order; with " +
				"ssl_tls_profile the objects are fingerprint-named, the shared SSL/TLS service " +
				"profile is set to the new certificate and a partial commit scoped to commit_admin " +
				"pushes only that administrator's changes",
			"rollback: set the SSL/TLS service profile back to a previously imported " +
				"fingerprint-named certificate and partial-commit it (targets with ssl_tls_profile only)",
			"readback: check the active profile after the partial commit job succeeds (targets with " +
				"ssl_tls_profile only)",
			"appliance key (key_generation=appliance, targets with ssl_tls_profile): the firewall generates an " +
				"ECDSA P-256 key and a CSR for an external authority in a certificate object named for the " +
				"renewal job, the signed certificate is imported into it and the profile set to it in a partial " +
				"commit; readback exports the bound certificate, never its key, and a rollback sets the profile " +
				"back to a predecessor's object after checking it holds that certificate",
		},
		KnownLimits: []string{
			"a certificate object marked private-key-on-hsm is never replaced by an imported or generated key, in an ordered rollout or outside one; a destination without ssl_tls_profile is checked at delivery, not by the connection test",
			"a target without ssl_tls_profile imports in place under the target name and issues no " +
				"commit, leaving the candidate configuration to the operator's own commit policy; " +
				"its rollback is refused as not configured rather than reported done",
			"configure a dedicated commit_admin. A partial commit can include other staged changes by the same administrator",
			"the connector addresses a firewall directly and supports shared profiles. Panorama pushes are outside this contract",
			"PAN-OS keeps no CSR once the certificate for it is imported, so an appliance-key renewal " +
				"reclaimed after that import stops and says so instead of requesting a second signature",
		},
	},
	{
		Family:        "postgresql",
		ProvenAgainst: ProvenOnStock,
		APIContract:   "host-local PostgreSQL TLS files plus allowlisted pg_ctl reload",
		ProvenOperations: []string{
			"deploy: replace the configured certificate and key files and run the exact allowlisted reload",
			"live reload: a bundled PostgreSQL server started with ssl=on serves the renewed certificate " +
				"after the connector's pg_ctl reload, observed by a real SSLRequest handshake",
			"rollback: restore the encrypted predecessor bundle on the exact host agent, reload, and reverify",
		},
		KnownLimits: []string{
			"the live proof runs the pinned bundled PostgreSQL runtime inside the repository tests; no " +
				"external or customer PostgreSQL version was tested",
			"no E1 network-relay migration: execution is host-agent local with no network-relay constructor, " +
				"relay proof, or E1 refusal",
		},
	},
}

// SupportMatrix returns the attested support rows, ordered by family.
func SupportMatrix() []SupportRow {
	out := append([]SupportRow(nil), supportMatrix...)
	sort.Slice(out, func(i, j int) bool { return out[i].Family < out[j].Family })
	return out
}

// SupportRowFor returns one family's row.
func SupportRowFor(family string) (SupportRow, bool) {
	for _, row := range supportMatrix {
		if row.Family == family {
			return row, true
		}
	}
	return SupportRow{}, false
}
