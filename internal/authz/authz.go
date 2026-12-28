// SPDX-License-Identifier: BUSL-1.1

// Package authz implements role-based access control (F8): permissions, roles
// (built-in and custom), project/team scopes, and the allow/deny decision. It is
// a pure decision engine — it holds no transport or storage concerns — so the API
// enforcement middleware and any future caller share one authorization model.
//
// A Principal carries the role grants resolved for a request; each Grant pairs a
// Role with the Scope it applies in. Authorization succeeds only when a grant's
// scope covers the target and its role allows the permission, and never across a
// tenant boundary.
package authz

import (
	"slices"
	"sort"
	"strings"
	"time"
)

// Permission is an action on a resource, named "<resource>:<verb>".
type Permission string

// Well-known permissions for the v1 resources.
const (
	OwnersRead      Permission = "owners:read"
	OwnersWrite     Permission = "owners:write"
	IssuersRead     Permission = "issuers:read"
	IssuersWrite    Permission = "issuers:write"
	IdentitiesRead  Permission = "identities:read"
	IdentitiesWrite Permission = "identities:write"
	CertsRead       Permission = "certs:read"
	CertsWrite      Permission = "certs:write"
	AuditRead       Permission = "audit:read"
	AuditWrite      Permission = "audit:write"
	// AuditArchiveRead downloads the tenant's own archived audit segments
	// (A234). It is separate from audit:read: of the built-in roles only admin
	// and auditor hold it; a custom role or a scoped token can grant it.
	AuditArchiveRead Permission = "audit:archive.read"
	// SSHKRLAdopt carries a predecessor's SSH KRL into this tenant (C0463).
	// Adopted revocations are permanent, so it is separate from certs:write:
	// of the built-in roles only admin holds it; a custom role can grant it.
	SSHKRLAdopt Permission = "ssh:krl.adopt"
	// SSHKRLReset records a signed reset that takes one adopted list out of the
	// served KRL (C0463). Only admin holds it and no custom role can grant it:
	// the reset's signature, which hosts check, is the real authority.
	SSHKRLReset  Permission = "ssh:krl.reset"
	PrivacyRead  Permission = "privacy:read"
	PrivacyWrite Permission = "privacy:write"
	GraphRead    Permission = "graph:read"
	RiskRead     Permission = "risk:read"
	AgentsRead   Permission = "agents:read"
	AgentsWrite  Permission = "agents:write"
	// AgentsTrustManage registers signer-provisioned AGID roots and attestors.
	// Trust placement must not come with routine fleet enrollment authority.
	AgentsTrustManage Permission = "agents:trust.manage"
	// AgentsVerify asks whether a delegated call may be honored. It reads
	// nothing else, for a service that receives such calls.
	AgentsVerify       Permission = "agents:verify"
	AgentsHeartbeat    Permission = "agents:heartbeat"
	AgentsJobPoll      Permission = "agents:job.poll"
	AgentsJobComplete  Permission = "agents:job.complete"
	AgentsJobReport    Permission = "agents:job.report"
	DiscoveryRead      Permission = "discovery:read"
	DiscoveryWrite     Permission = "discovery:write"
	NHIRead            Permission = "nhi:read"
	PolicyRead         Permission = "policy:read"
	PolicyWrite        Permission = "policy:write"
	NotificationsRead  Permission = "notifications:read"
	NotificationsWrite Permission = "notifications:write"
	ConnectorsRead     Permission = "connectors:read"
	ConnectorsWrite    Permission = "connectors:write"
	LifecycleRead      Permission = "lifecycle:read"
	IncidentsRead      Permission = "incidents:read"
	IncidentsWrite     Permission = "incidents:write"
	// IncidentsGameDay is deliberately separate from routine incident write.
	// A rehearsal can enqueue real estate work, so a principal must be granted
	// that authority explicitly even though the aggregate later proves every
	// frozen member is non-production.
	IncidentsGameDay Permission = "incidents:game-day"
	PrivateEgress    Permission = "egress:private"
	// CapabilitiesRead reads the secret-free product capability projection. It is
	// separate from AccessRead because knowing which controls the current caller
	// can use is navigation posture, not authority to enumerate members or roles.
	CapabilitiesRead Permission = "capabilities:read"
	// ChangesWrite plans and applies a reviewed configuration change set
	// (A248). Every object in the set also needs its own write permission.
	ChangesWrite Permission = "changes:write"
	AccessRead   Permission = "access:read"
	// ProviderPermissionsWrite decides what a managed-service provider may do to the tenant.
	ProviderPermissionsWrite Permission = "provider-permissions:write"
	AccessWrite              Permission = "access:write"
	// AccessApprove lets a distinct custodian review PAM access without the
	// authority to request or activate a privileged session.
	AccessApprove Permission = "access:approve"
	// AccessTargetsWrite changes where future privileged sessions may be issued.
	// A session requester must not acquire this authority via AccessWrite.
	AccessTargetsWrite Permission = "access:targets.write"
	AccessRoleAssign   Permission = "access:role.assign"
	// AccessBundleRun mints a short-lived run credential under the caller's own
	// live access bundle grants (A251). The run's authority is derived again
	// from those grants at every request. Minting a run for another principal
	// also needs AccessWrite and every permission the run carries.
	AccessBundleRun Permission = "access:bundle.run"
	// AccessTerminate ends another principal's live privileged session through
	// its gateway (A255): the operator watching a session can stop it.
	AccessTerminate Permission = "access:terminate"
	// AccessSessionsOpen requests, opens, reads the progress of and revokes the
	// caller's own privileged sessions, and nothing else of access (A257): what
	// an agent launched with its delegated accounts needs, which an access
	// bundle may carry. AccessWrite includes it.
	AccessSessionsOpen Permission = "access:sessions.open"
	// RecordingsRead plays back and watches gateway session recordings;
	// RecordingsExport exports a recording with its signed manifest and holds
	// it past retention (A255). Recordings show what a privileged session did,
	// so neither comes with access:read.
	RecordingsRead   Permission = "recordings:read"
	RecordingsExport Permission = "recordings:export"

	// Secrets-surface permissions (GAP-006 served secrets API). SecretsRead reads a
	// stored secret's value; SecretsWrite creates/rotates/deletes a secret, mints a
	// one-time share, and issues a dynamic PKI secret. The machine-login route
	// (POST /api/v1/secrets/auth/login) is PUBLIC (it authenticates a credential and
	// is the entry point for an unauthenticated workload), so it carries no
	// permission here.
	SecretsRead  Permission = "secrets:read"
	SecretsWrite Permission = "secrets:write"

	// Certificate-profile and registration-authority permissions (S8.1). The RA
	// model separates who may REQUEST a certificate (CertsRequest) from who may
	// APPROVE/ISSUE it (CertsIssue), so a requester cannot self-issue.
	ProfilesRead  Permission = "profiles:read"
	ProfilesWrite Permission = "profiles:write"
	CertsRequest  Permission = "certs:request"
	CertsIssue    Permission = "certs:issue"
	// CertsRevoke revokes certificates without the authority to issue them or
	// to review approvals, so a response integration can hold revocation alone
	// (N0083). CertsIssue includes it.
	CertsRevoke Permission = "certs:revoke"
	// CertsAttest asks for a certificate by proving a workload identity, and
	// nothing else: the attested X.509 and SSH routes take it. A job that holds
	// it alone gets nothing without its proof. CertsIssue includes it.
	CertsAttest Permission = "certs:attest"

	// Managed-key (BYOK/HSM) lifecycle permissions (CRYPTO-005 / EXC-CRYPTO-01).
	// KeysRead lists managed keys; KeysWrite drives the remote-custody lifecycle
	// (generate/rotate/revoke/zeroize). KeysApprove records one principal's vote for
	// a pending destructive managed-key transition. Keeping approval separate from
	// write lets operators grant four-eyes authority without granting provider
	// mutation authority. The store still rejects requester self-approval even when
	// a principal deliberately holds both permissions.
	KeysRead    Permission = "keys:read"
	KeysWrite   Permission = "keys:write"
	KeysApprove Permission = "keys:approve"
	// KeysSign signs digests with managed code-signing keys and nothing more.
	// KeysWrite includes it, so a token made before it existed keeps working;
	// a pipeline's token holds this one alone, which cannot rotate, revoke
	// or destroy a key.
	KeysSign Permission = "keys:sign"

	// ApprovalsReview is a computed route-admission predicate, not a grantable
	// authority. Principal.Can derives it from one of the real domain review
	// permissions below, and approval handlers still authorize every returned or
	// decided request against its exact domain permission. Deliberately do not add
	// it to allResourcePermissions or any role: holding it must never flatten the
	// certificate, secret, and managed-key separation.
	ApprovalsReview Permission = "approvals:review"

	// SecretsMembersManage is a computed route-admission predicate like
	// ApprovalsReview (A235-L1): Principal.Can derives it from access:write or
	// secrets:write. The secrets-project membership handlers then decide which
	// one the caller acts under: access:write manages every project in full;
	// secrets:write manages only a project whose admin role the caller holds,
	// within its own grant; and they evaluate ABAC against that real
	// permission. Never grantable and never in a role.
	SecretsMembersManage Permission = "secrets:members.manage"

	// SecretsSessionSelf is a computed route-admission predicate (A238-L7):
	// every principal holds it within its own tenant. Its one route ends the
	// machine session that presents the request, and nothing else, so it
	// gives no authority: any session can give up its own, whatever its scopes
	// (a CSI volume's session holds only secrets:read and ends itself when the
	// pod's volume goes). Never grantable and never in a role.
	SecretsSessionSelf Permission = "secrets:session.self"

	// OwnKeys is a computed route-admission predicate: every principal holds it
	// within its own tenant. Its routes make, list and revoke the access keys of
	// the person who calls them, with no more than that person's own rights, so
	// it gives no authority. Never grantable and never in a role.
	OwnKeys Permission = "access:keys.own"
	// SigningKeyStop is a computed route-admission predicate for the emergency
	// brake of a code-signing key: whoever may use, manage or approve for a key
	// may switch it off. The handler decides for the key that is named.
	SigningKeyStop Permission = "access:signing_keys.stop"

	// MCPTools admits an authenticated tenant member to the tool dispatcher.
	// It confers no domain permissions and cannot be assigned to a role.
	// The dispatcher checks each advertised and requested operation.
	MCPTools Permission = "mcp:tools"

	// AgentsGrantRelay authorizes minting an enrollment token that carries the
	// NETWORK role (epic A2) — an agent that relays for devices which cannot host
	// an agent themselves, and therefore holds the credentials that drive them —
	// changing an enrolled agent's roles, which its next renewal signs (A191),
	// and authorizing a rollout that can replace an agent executable.
	//
	// It is deliberately separate from AgentsWrite, on the same reasoning as
	// KeysApprove being separate from KeysWrite: enrolling a host agent is
	// routine fleet work, while creating a relay places appliance credentials on
	// a machine of the operator's choosing. Those are different decisions and
	// should be grantable to different people. Anyone holding only AgentsWrite can
	// still enroll host agents all day.
	AgentsGrantRelay Permission = "agents:relay.grant"
	// DecoyEventsReport sends a Kubernetes cluster's audit events to the decoy
	// registry (Q6-O2). It is what the API server's audit webhook token holds,
	// and nothing else: it reads nothing and changes no configuration, so a
	// leaked webhook token reports events and does no more.
	DecoyEventsReport Permission = "decoys:events.report"
	// DecoysRead and DecoysWrite read and retire planted decoy credentials
	// without reading or writing real secret values (N0083). SecretsRead
	// includes DecoysRead and SecretsWrite includes DecoysWrite.
	DecoysRead  Permission = "decoys:read"
	DecoysWrite Permission = "decoys:write"
	// EstateRead reads the consolidated picture of several installations, for the
	// business units its holder was given. EstateManage registers installations,
	// allows and ends the sharing of this one, decides conflicts and gives readers
	// their business units; it sees every unit.
	EstateRead   Permission = "estate:read"
	EstateManage Permission = "estate:manage"
	// EstateExport fetches what this installation agreed to share with one center,
	// and nothing else. It is the whole scope of the token a center holds.
	EstateExport Permission = "estate:export"
	// AccessReview decides the rows of a recurring access review that are
	// assigned to its holder. It changes no right by itself.
	AccessReview Permission = "access:review"
	// PolicyFleetRead reads the releases of rules that go to several
	// installations and where each installation stands. PolicyFleetManage makes
	// and publishes releases, offers them, and accepts and ends a center here.
	// Applying a release needs ChangesWrite and the rights for what it writes.
	PolicyFleetRead   Permission = "policy_fleet:read"
	PolicyFleetManage Permission = "policy_fleet:manage"
	// PolicyFleetSync fetches the offer of one site and brings back its report.
	// It is the whole scope of the token a site holds.
	PolicyFleetSync Permission = "policy_fleet:sync"
	// OperationsPlatformRead reads exact process-wide counters, such as the
	// worker-pool bulkheads, that every tenant shares (C0340). A tenant that
	// lacks it sees only coarse pressure bands. It is separate from AccessRead
	// because those counters describe the whole installation, not one tenant.
	OperationsPlatformRead Permission = "operations:platform.read"
	// ProviderTenantsProvision is reserved for the operator of the configured
	// Provider tenant. Tenant custom roles and default CLI tokens cannot grant it.
	ProviderTenantsProvision Permission = "provider:tenants.provision"
)

// Wildcard is a permission that allows every action; it is held by admin.
const Wildcard Permission = "*"

// allResourcePermissions is every concrete (non-wildcard) permission.
func allResourcePermissions() []Permission {
	return []Permission{
		OwnersRead, OwnersWrite, IssuersRead, IssuersWrite,
		IdentitiesRead, IdentitiesWrite, CertsRead, CertsWrite,
		AuditWrite, PrivacyRead, PrivacyWrite,
		GraphRead, RiskRead, AgentsRead, AgentsWrite, AgentsGrantRelay, AgentsTrustManage, AgentsVerify,
		AgentsHeartbeat, AgentsJobPoll, AgentsJobComplete, AgentsJobReport,
		DiscoveryRead, DiscoveryWrite, NHIRead, PolicyRead, PolicyWrite, NotificationsRead, NotificationsWrite,
		ConnectorsRead, ConnectorsWrite, LifecycleRead,
		IncidentsRead, IncidentsWrite, IncidentsGameDay, PrivateEgress, CapabilitiesRead, ChangesWrite,
		AccessRead, AccessWrite, AccessApprove, AccessTargetsWrite, AccessRoleAssign, AccessBundleRun,
		AccessTerminate, AccessSessionsOpen, RecordingsRead, RecordingsExport, ProviderPermissionsWrite,
		ProfilesRead, ProfilesWrite, CertsRequest, CertsIssue, CertsRevoke, CertsAttest,
		SecretsRead, SecretsWrite, DecoyEventsReport, DecoysRead, DecoysWrite,
		KeysRead, KeysWrite, KeysApprove, KeysSign, OperationsPlatformRead,
		EstateRead, EstateManage, EstateExport, AccessReview,
		PolicyFleetRead, PolicyFleetManage, PolicyFleetSync,
	}
}

// CustomRoleVocabulary is what a tenant custom role may grant (A207): every
// concrete permission a person's role can hold. It leaves out the wildcard,
// the computed approvals:review predicate, and the agent channel's machine
// permissions.
func CustomRoleVocabulary() []Permission {
	return withPermissions(withoutPermissions(allResourcePermissions(),
		AgentsHeartbeat, AgentsJobPoll, AgentsJobComplete, AgentsJobReport), AuditRead, AuditArchiveRead, SSHKRLAdopt)
}

// KnownPermissions lists, sorted, every permission a token or role may carry:
// the wildcard, each built-in role's permissions and the custom-role vocabulary.
func KnownPermissions() []string {
	set := map[string]bool{string(Wildcard): true}
	for _, p := range allResourcePermissions() {
		set[string(p)] = true
	}
	for _, p := range CustomRoleVocabulary() {
		set[string(p)] = true
	}
	for _, role := range BuiltinRoles() {
		for _, p := range role.Permissions {
			set[string(p)] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// KnownPermission reports whether p is one of KnownPermissions.
func KnownPermission(p string) bool {
	if _, oneKey := SigningKeyOf(Permission(p)); oneKey {
		return true
	}
	known := KnownPermissions()
	i := sort.SearchStrings(known, p)
	return i < len(known) && known[i] == p
}

// Role is a named set of permissions.
type Role struct {
	Name        string
	Permissions []Permission
}

// Allows reports whether the role grants the permission (Wildcard grants all).
// A broader permission includes the narrower one split out of it, so roles
// granted before the split keep what they could do: AccessWrite includes
// AccessSessionsOpen, KeysWrite includes KeysSign, CertsIssue includes CertsRevoke and CertsAttest, SecretsRead includes
// DecoysRead and SecretsWrite includes DecoysWrite (N0083).
func (r Role) Allows(p Permission) bool {
	for _, have := range r.Permissions {
		if _, oneKey := SigningKeyOf(have); oneKey && p == KeysSign {
			// Enough to reach the signing routes, which then check the key.
			return true
		}
		if have == Wildcard || have == p || includes(have, p) {
			return true
		}
	}
	return false
}

func includes(have, p Permission) bool {
	switch have {
	case AccessWrite:
		return p == AccessSessionsOpen
	case CertsIssue:
		return p == CertsRevoke || p == CertsAttest
	case SecretsRead:
		return p == DecoysRead
	case SecretsWrite:
		return p == DecoysWrite
	case KeysWrite:
		if p == KeysSign {
			return true
		}
	}
	// A right to sign includes the right to sign with one named key.
	_, oneKey := SigningKeyOf(p)
	return oneKey && (have == KeysSign || have == KeysWrite)
}

// BuiltinRoles returns the platform's built-in roles: human/operator roles plus
// machine-actor roles for enrolled agents, MCP automation, and CLI users.
func BuiltinRoles() map[string]Role {
	// Read-only and automation roles see metadata, never secret values: secrets:read
	// reveals plaintext (GET /api/v1/secrets/store/{name}), so it is granted only
	// deliberately, through operator, cli, admin or a custom role.
	readOnly := []Permission{OwnersRead, IssuersRead, IdentitiesRead, CertsRead, PrivacyRead, GraphRead, RiskRead, AgentsRead, DiscoveryRead, NHIRead, PolicyRead, NotificationsRead, ConnectorsRead, LifecycleRead, IncidentsRead, CapabilitiesRead, AccessRead, ProfilesRead, KeysRead}
	agent := []Permission{CertsRead, AgentsHeartbeat, AgentsJobPoll, AgentsJobComplete, AgentsJobReport, DiscoveryWrite}
	mcp := []Permission{OwnersRead, IssuersRead, IdentitiesRead, CertsRead, AuditRead, PrivacyRead, GraphRead, RiskRead, AgentsRead, DiscoveryRead, DiscoveryWrite, NHIRead, PolicyRead, NotificationsRead, ConnectorsRead, LifecycleRead, IncidentsRead, CapabilitiesRead, AccessRead, ProfilesRead, CertsRequest, KeysRead}
	// The CLI machine role is broad but not sovereign. AccessRoleAssign is withheld
	// because a CLI token that can hand out roles can hand itself more. A2's
	// AgentsGrantRelay and AgentsTrustManage are withheld on the same reasoning:
	// they authorize placing an appliance-credential relay or an AGID trust root.
	// An operator should make either decision deliberately rather than a CLI token
	// carrying it by default. Enrolling host agents is still in. Reading other
	// principals' session recordings and ending their sessions (A255) are
	// withheld the same way: they belong to an operator or auditor, not to a
	// machine token. AccessSessionsOpen (A257) is not listed: the role's
	// AccessWrite includes it. DecoyEventsReport (Q6-O2) belongs to a cluster's
	// audit webhook token, not to a person's CLI. AccessReview belongs to the
	// person a review names, not to a machine token.
	cli := withPermissions(withoutPermissions(allResourcePermissions(), AccessRoleAssign, AccessTargetsWrite, AgentsGrantRelay, AgentsTrustManage, AgentsVerify,
		AccessTerminate, AccessSessionsOpen, RecordingsRead, RecordingsExport, DecoyEventsReport, OperationsPlatformRead,
		ProviderPermissionsWrite, EstateRead, EstateManage, EstateExport, AccessReview,
		PolicyFleetRead, PolicyFleetManage, PolicyFleetSync), AuditRead)
	return map[string]Role{
		"admin": {Name: "admin", Permissions: []Permission{Wildcard}},
		// Deciding what a provider may do to the tenant is the administrator's alone.
		"operator": {Name: "operator", Permissions: withPermissions(withoutPermissions(allResourcePermissions(), ProviderPermissionsWrite), ProviderTenantsProvision)},
		"viewer":   {Name: "viewer", Permissions: readOnly},
		"auditor":  {Name: "auditor", Permissions: []Permission{AuditRead, AuditArchiveRead, CapabilitiesRead, RecordingsRead, RecordingsExport}},
		"agent":    {Name: "agent", Permissions: agent},
		"mcp":      {Name: "mcp", Permissions: mcp},
		"cli":      {Name: "cli", Permissions: cli},
		// Registration authority: may author/read profiles and REQUEST certificates,
		// but may NOT approve/issue them (no certs:issue) — the RA separation (S8.1).
		"ra-officer": {Name: "ra-officer", Permissions: []Permission{OwnersRead, ProfilesRead, ProfilesWrite, CertsRead, CertsRequest, CapabilitiesRead}},
		// For people who work with secrets and manage no access: a team's
		// developers read and write secrets, and a reader only reads them.
		// Neither holds access:write, so neither can add itself to a
		// restricted project; the project's own admins decide that.
		"secrets-developer": {Name: "secrets-developer", Permissions: []Permission{SecretsRead, SecretsWrite, OwnersRead, CapabilitiesRead}},
		"secrets-reader":    {Name: "secrets-reader", Permissions: []Permission{SecretsRead, OwnersRead, CapabilitiesRead}},
	}
}

func withoutPermissions(perms []Permission, drop ...Permission) []Permission {
	dropped := map[Permission]bool{}
	for _, p := range drop {
		dropped[p] = true
	}
	out := make([]Permission, 0, len(perms))
	for _, p := range perms {
		if !dropped[p] {
			out = append(out, p)
		}
	}
	return out
}

func withPermissions(perms []Permission, add ...Permission) []Permission {
	seen := map[Permission]bool{}
	out := make([]Permission, 0, len(perms)+len(add))
	for _, p := range perms {
		if !seen[p] {
			out = append(out, p)
			seen[p] = true
		}
	}
	for _, p := range add {
		if !seen[p] {
			out = append(out, p)
			seen[p] = true
		}
	}
	return out
}

// Scope is the reach of a grant or the target of a request: a tenant, optionally
// narrowed to a project/team, certificate profile, or issuer. Empty dimensions
// mean tenant-wide for that dimension.
type Scope struct {
	TenantID string
	Project  string
	Profile  string
	Issuer   string
}

// Covers reports whether a grant with scope g authorizes an action targeting t.
// It never crosses a tenant boundary; tenant-wide dimensions cover any target
// value, while a grant narrowed to a project/profile/issuer covers only that
// exact non-empty target.
func (g Scope) Covers(t Scope) bool {
	if g.TenantID != t.TenantID {
		return false
	}
	return dimensionCovers(g.Project, t.Project) &&
		dimensionCovers(g.Profile, t.Profile) &&
		dimensionCovers(g.Issuer, t.Issuer)
}

func dimensionCovers(grant, target string) bool {
	return grant == "" || grant == target
}

// Grant binds a role to the scope it applies in.
type Grant struct {
	Role  Role
	Scope Scope
}

// BundleRunSubjectPrefix marks a bundle run's token subject.
const BundleRunSubjectPrefix = "bundle-run:"

// BundleRunPrincipal returns the principal and whether subject is a bundle run.
func BundleRunPrincipal(subject string) (string, bool) {
	principal, ok := strings.CutPrefix(subject, BundleRunSubjectPrefix)
	return principal, ok && principal != ""
}

// ProviderMark ends the name under which a provider's person works in a customer's workspace.
const ProviderMark = " (provider)"

// ProviderSubject is how a provider's person is named in a customer's history.
func ProviderSubject(operator string) string { return operator + ProviderMark }

// ProviderPerson returns the person behind a work session's subject, and whether subject is one.
func ProviderPerson(subject string) (string, bool) {
	at := len(subject) - len(ProviderMark)
	if at <= 0 || !strings.EqualFold(subject[at:], ProviderMark) {
		return subject, false
	}
	return subject[:at], true
}

// approvalPerson is the person a subject stands for where two people are asked for: the owner
// of a bundle run, and the person behind a provider's work session, who is nobody else when
// they sign in with their own account of the organization.
func approvalPerson(subject string) string {
	if principal, ok := BundleRunPrincipal(subject); ok {
		subject = principal
	}
	person, _ := ProviderPerson(subject)
	return person
}

// SameApprovalPrincipal compares requester and reviewer subjects for separation
// of duties. It unwraps one valid bundle-run prefix and a work session's mark and
// compares with Unicode case folding (C0525), so a case-variant spelling of one
// account cannot fill a second approval seat. Surrounding whitespace is still significant.
func SameApprovalPrincipal(requester, reviewer string) bool {
	return strings.EqualFold(approvalPerson(requester), approvalPerson(reviewer))
}

// SameEmergencyPrincipal is deliberately conservative for a quorum-free
// grant: identity casing and surrounding whitespace cannot let a list author
// name themselves. Existing bundle-run aliases are unwrapped as well.
func SameEmergencyPrincipal(author, responder string) bool {
	return SameApprovalPrincipal(strings.TrimSpace(author), strings.TrimSpace(responder))
}

// TokenLimit names the one certificate authority and the one certificate rule that an API
// token may issue under. A token that carries it holds certs:issue for that pair and
// nothing else.
type TokenLimit struct {
	AuthorityID string
	ProfileName string
}

// IsSet reports whether the token is limited.
func (l TokenLimit) IsSet() bool { return l.AuthorityID != "" || l.ProfileName != "" }

// Principal is an authenticated caller with its resolved grants.
type Principal struct {
	TenantID string
	Subject  string
	Grants   []Grant
	// TokenLimit is set for a token limited to one authority and one rule. Its grant
	// carries the same two facts, so a route that names no authority or rule refuses it.
	TokenLimit TokenLimit
	// Delegated marks an API token that one person minted for another subject
	// (F262). Historical cross-subject tokens may read in that subject's scope,
	// but mutation and approval routes refuse them so a
	// minter cannot cast a second person's vote.
	Delegated bool
	// Assistant marks a key made for an AI assistant. It is accepted by the assistant
	// interface alone, and whatever its scopes say it changes nothing by itself.
	Assistant bool
	// RunID is set when the principal is an access bundle run (A251): the run
	// whose live grants give its authority, and whose bundles name the
	// accounts it may open privileged sessions to (A257).
	RunID string
	// AuthTime (A277) is when the person behind a browser session last
	// authenticated, as the sign-in proved it. It is zero for API tokens and
	// for sign-ins that cannot say, which never count as a fresh sign-in.
	AuthTime time.Time
	// TokenExpiresAt bounds the lifetime of a successor minted with this
	// bearer. It is zero for browser sessions and non-expiring credentials.
	TokenExpiresAt time.Time
	// TokenEndsSoon marks a bearer that should be replaced before TokenExpiresAt. The
	// answers to its requests say so.
	TokenEndsSoon bool
	// TokenID is the API token or machine session the request authenticated
	// with, empty for browser sessions (M0021).
	TokenID string
	// HostOrigin marks an API token minted on the deployment host
	// (`trstctl token create`) or by a token that was. Such a token is the
	// host's credential, not the tenant's: once the tenant has a member it
	// may not change the tenant's own trust switches.
	HostOrigin bool
	// SigningKeys binds a token to these code-signing keys; nil binds it to none.
	SigningKeys []string
	// ProviderWork marks the browser session of a provider's operator working in the tenant.
	ProviderWork bool
	// ProviderWorkID and ProviderWorkEnds name that work session and when it runs out.
	ProviderWorkID   string
	ProviderWorkEnds time.Time
}

// keptFromProviderWork reports the rights that decide who gets in, what a person asked for
// is approved, and what a provider may do. They stay with the customer: a provider's work
// session never holds them, whatever its role lists.
func keptFromProviderWork(perm Permission) bool {
	switch perm {
	case Wildcard, AccessWrite, AccessApprove, AccessRoleAssign, AccessReview, ProviderPermissionsWrite, EstateManage, EstateExport,
		PolicyFleetManage, PolicyFleetSync:
		return true
	}
	return false
}

// Can reports whether the principal may perform perm on a target scope. It
// requires the principal's tenant to match the target's, then a grant whose
// scope covers the target and whose role allows the permission.
func (p Principal) Can(perm Permission, target Scope) bool {
	if p.TenantID != target.TenantID {
		return false
	}
	if p.ProviderWork && keptFromProviderWork(perm) {
		return false
	}
	// The two computed admissions below do not look at the target, so a limited token
	// gets no part of them.
	if p.TokenLimit.IsSet() && (perm == MCPTools || perm == SecretsSessionSelf || perm == OwnKeys || perm == SigningKeyStop) {
		return false
	}
	if perm == MCPTools {
		if p.TenantID == "" || p.Subject == "" {
			return false
		}
		for _, g := range p.Grants {
			if g.Scope.TenantID != p.TenantID {
				continue
			}
			for _, granted := range g.Role.Permissions {
				if granted != "" && !IsComputed(granted) {
					return true
				}
			}
		}
		return false
	}
	if perm == ApprovalsReview {
		// A key for an assistant that reads who may do what may look at the queue. The
		// routes that decide refuse it.
		if p.Assistant && p.Can(AccessRead, target) {
			return true
		}
		return slices.ContainsFunc(ApprovalRights(), func(right Permission) bool { return p.Can(right, target) })
	}
	if perm == SecretsMembersManage {
		return p.Can(AccessWrite, target) || p.Can(SecretsWrite, target)
	}
	if perm == SigningKeyStop {
		return slices.ContainsFunc(SigningKeyStopRights(), func(right Permission) bool { return p.Can(right, target) })
	}
	if perm == SecretsSessionSelf || perm == OwnKeys {
		return true
	}
	for _, g := range p.Grants {
		if g.Scope.Covers(target) && g.Role.Allows(perm) {
			return true
		}
	}
	return false
}

// IsComputed reports whether perm is a computed route-admission predicate
// rather than a grantable permission. For computed permissions,
// route admission does not send it through ABAC, and its handlers evaluate
// ABAC against the real permission the caller acts under.
func IsComputed(perm Permission) bool {
	return perm == MCPTools || perm == ApprovalsReview || perm == SecretsMembersManage || perm == SecretsSessionSelf || perm == OwnKeys || perm == SigningKeyStop
}

// SigningKeyStopRights are the rights of which one lets a person switch a
// code-signing key off: to manage it, to sign with it, to approve a change of it
// or to approve its signatures.
func SigningKeyStopRights() []Permission {
	return []Permission{KeysWrite, KeysSign, KeysApprove, CertsIssue}
}

// Registry is the catalog of role definitions — the built-in roles plus any
// custom (tenant-defined) roles. Custom roles are added by name and override a
// built-in of the same name.
type Registry struct {
	roles map[string]Role
}

// NewRegistry returns a registry of the built-in roles plus the given custom
// roles.
func NewRegistry(custom ...Role) *Registry {
	roles := BuiltinRoles()
	for _, r := range custom {
		roles[r.Name] = r
	}
	return &Registry{roles: roles}
}

// Role returns the named role and whether it exists.
func (r *Registry) Role(name string) (Role, bool) {
	role, ok := r.roles[name]
	return role, ok
}

// Roles returns the registered role catalog in stable name order.
func (r *Registry) Roles() []Role {
	if r == nil {
		return nil
	}
	roles := make([]Role, 0, len(r.roles))
	for _, role := range r.roles {
		copied := Role{Name: role.Name, Permissions: append([]Permission(nil), role.Permissions...)}
		roles = append(roles, copied)
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })
	return roles
}
