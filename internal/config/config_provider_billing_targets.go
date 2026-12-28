// SPDX-License-Identifier: BUSL-1.1

package config

import "strings"

// The settings of the Provider's outside systems. Core reads them so that a program without
// the Provider services can say in words that they are not used; ee/providersettings
// checks them and ee/providerservices acts on them.

// ProviderBillingSync configures where the Provider plane pushes each
// customer's closed, signed usage periods (MSP-2): the operator's billing or
// PSA systems. A customer is pushed to a target only after a Provider operator
// maps it to its company there; the deployment config names the targets, the
// Provider plane owns the mappings.
type ProviderBillingSync struct {
	Targets []ProviderBillingTarget `json:"targets,omitempty"`
}

// ProviderBillingTarget is one external billing system. Type "json" is the
// generic signed JSON push of the billing-sync core; vendor PSA types arrive
// with their own connectors. Credentials are references resolved for each
// delivery, never values in config.
type ProviderBillingTarget struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Name     string `json:"name,omitempty"`
	Endpoint string `json:"endpoint"`
	// TokenRef is an optional bearer token reference; SigningKeyRef the HMAC
	// key reference every push is signed with (X-Trstctl-Signature).
	TokenRef      string `json:"token_ref,omitempty"`
	SigningKeyRef string `json:"signing_key_ref,omitempty"`
	// Cadence is the usage period pushed: "monthly" (the default) or "daily",
	// in whole UTC calendar periods.
	Cadence               string   `json:"cadence,omitempty"`
	AllowPrivateEndpoint  bool     `json:"allow_private_endpoint,omitempty"`
	AllowInsecureLoopback bool     `json:"allow_insecure_loopback,omitempty"`
	PrivateEgressCIDRs    []string `json:"private_egress_cidrs,omitempty"`
	// ConnectWise configures a "connectwise" target (MSP-3): each customer's
	// figures land as additions of its company's one active agreement of
	// AgreementType. Endpoint is the site's REST root,
	// https://{host}/{codebase}/apis/3.0.
	ConnectWise *ConnectWiseBillingTarget `json:"connectwise,omitempty"`
	// Autotask configures an "autotask" target (MSP-4): each customer's
	// figures become the whole units of its company's Recurring Service
	// contract services. Endpoint is the zone's REST root,
	// https://webservicesN.autotask.net/atservicesrest/v1.0.
	Autotask *AutotaskBillingTarget `json:"autotask,omitempty"`
	// Syncro configures a "syncro" target (MSP-6): each customer's figures
	// become the line quantities of its one active recurring invoice
	// schedule. Endpoint is the account's API root,
	// https://{subdomain}.syncromsp.com/api/v1.
	Syncro *SyncroBillingTarget `json:"syncro,omitempty"`
	// HaloPSA configures a "halopsa" target (MSP-5): each customer's
	// figures become the line quantities of its client's recurring invoice.
	// Endpoint is the instance root, https://{instance}.halopsa.com.
	HaloPSA *HaloPSABillingTarget `json:"halopsa,omitempty"`
	// Gradient configures a "gradient" target (MSP-7): each customer's
	// figures become its account's counts of Gradient services, which
	// Gradient forwards to the MSP's PSA. Endpoint is the API root,
	// https://app.usegradient.com.
	Gradient *GradientBillingTarget `json:"gradient,omitempty"`
	// Pax8 configures a "pax8" target (MSP-8): each customer's figures are
	// uploaded as usage lines of its Pax8 subscription. Endpoint is the API
	// root, https://api.pax8.com.
	Pax8 *Pax8BillingTarget `json:"pax8,omitempty"`
	// NinjaOne configures a "ninjaone" RMM target (MSP-9): the Provider lists
	// each mapped customer's devices under its NinjaOne organization, maps
	// them to the customer's agents, reports agent health to a device custom
	// field, and runs the agent's install, upgrade and remove scripts.
	// Endpoint is the regional host, e.g. https://app.ninjarmm.com. An RMM
	// target receives no usage periods and opens no tickets.
	NinjaOne *NinjaOneTarget `json:"ninjaone,omitempty"`
	// Datto configures a "datto" RMM target (MSP-10): the same for a Datto
	// RMM platform, whose sites are the customers' organizations and whose
	// ComStore components run the agent's install, upgrade and remove as
	// quick jobs. Endpoint is the platform's API host, e.g.
	// https://pinotage-api.centrastage.net.
	Datto *DattoTarget `json:"datto,omitempty"`
	// NCentral configures an "ncentral" RMM target (MSP-12): the same for an
	// N-able N-central server, whose customers are the organizations and
	// whose API-enabled repository scripts run the agent's install, upgrade
	// and remove as direct scheduled tasks. Endpoint is the server, e.g.
	// https://ncentral.example.com.
	NCentral *NCentralTarget `json:"ncentral,omitempty"`
	// Kaseya configures a "kaseya" RMM target (MSP-13): the same for a
	// Kaseya VSA 9 server, whose organizations are the customers' and whose
	// agent procedures run the agent's install, upgrade and remove. Endpoint
	// is the VSA server, e.g. https://vsa.example.com.
	Kaseya *KaseyaTarget `json:"kaseya,omitempty"`
	// Automate configures an "automate" RMM target (MSP-11): the same for a
	// ConnectWise Automate server, whose clients are the customers' and
	// whose execute command runs the agent's install, upgrade and remove
	// shell lines. Health is not written back to Automate yet. Endpoint is
	// the server, e.g. https://automate.example.com.
	Automate *AutomateTarget `json:"automate,omitempty"`
	// ITGlue configures an "itglue" documentation target (MSP-14): each
	// mapped customer's certificate inventory and expiry dates are kept in
	// one flexible asset under the customer's IT Glue organization, written
	// when the inventory changes and linking back to trstctl. Endpoint is the
	// regional API host: https://api.itglue.com, https://api.eu.itglue.com or
	// https://api.au.itglue.com.
	ITGlue *ITGlueTarget `json:"itglue,omitempty"`
	// Hudu configures a "hudu" documentation target (MSP-15): the same in
	// one asset of an asset layout under the customer's Hudu company.
	// Endpoint is the instance, e.g. https://msp.huducloud.com.
	Hudu *HuduTarget `json:"hudu,omitempty"`
}

// HuduTarget is a Hudu instance the Provider documents customers'
// certificates in.
type HuduTarget struct {
	// APIKeyRef names the API key (file: or env:).
	APIKeyRef string `json:"api_key_ref"`
	// AssetLayoutID is the asset layout of the records; give trstctl a
	// layout of its own, because each update replaces the asset's fields.
	AssetLayoutID int64 `json:"asset_layout_id"`
	// Fields are the layout's field labels in lowercase with underscores.
	Fields HuduFields `json:"fields"`
	// ConsoleURL is the trstctl console's https base URL the record links
	// back to.
	ConsoleURL string `json:"console_url"`
}

// HuduFields are the fields a record fills: inventory (a rich-text field)
// is required; the next expiry (a date field), certificate count (a number
// field) and link (a text field) are optional.
type HuduFields struct {
	Inventory  string `json:"inventory"`
	NextExpiry string `json:"next_expiry,omitempty"`
	Count      string `json:"count,omitempty"`
	Link       string `json:"link,omitempty"`
}

// ITGlueTarget is an IT Glue account the Provider documents customers'
// certificates in.
type ITGlueTarget struct {
	// APIKeyRef names the API key (file: or env:).
	APIKeyRef string `json:"api_key_ref"`
	// FlexibleAssetTypeID is the flexible-asset type of the records; give
	// trstctl a type of its own, because each update clears the fields it
	// does not write.
	FlexibleAssetTypeID int64 `json:"flexible_asset_type_id"`
	// Traits are the name-keys of the type's fields.
	Traits ITGlueTraits `json:"traits"`
	// ConsoleURL is the trstctl console's https base URL the record links
	// back to.
	ConsoleURL string `json:"console_url"`
}

// ITGlueTraits are the name-keys of the fields a record fills: title (the
// field used for the asset's name) and inventory (a text or rich-text field)
// are required; the next expiry (a date field), certificate count (a number
// field) and link (a text field) are optional.
type ITGlueTraits struct {
	Title      string `json:"title"`
	Inventory  string `json:"inventory"`
	NextExpiry string `json:"next_expiry,omitempty"`
	Count      string `json:"count,omitempty"`
	Link       string `json:"link,omitempty"`
}

// AutomateTarget is a ConnectWise Automate server the Provider runs agents
// through.
type AutomateTarget struct {
	// Username is the integrator user; PasswordRef names its password
	// (file: or env:).
	Username    string `json:"username"`
	PasswordRef string `json:"password_ref"`
	// ClientID is the integration's client ID, sent as the clientID header.
	ClientID string `json:"client_id"`
	// ExecuteCommandID is the Automate command that executes a shell line.
	ExecuteCommandID int64 `json:"execute_command_id"`
	// InstallLine, UpgradeLine and RemoveLine are each action's shell line
	// in Automate's "<shell>!!! <arguments>" form; an install's enrollment
	// arguments are appended.
	InstallLine string `json:"install_line"`
	UpgradeLine string `json:"upgrade_line"`
	RemoveLine  string `json:"remove_line"`
}

// KaseyaTarget is a Kaseya VSA server the Provider runs agents through.
type KaseyaTarget struct {
	// Username is the VSA user; AccessTokenRef names the user's personal
	// access token (file: or env:).
	Username       string `json:"username"`
	AccessTokenRef string `json:"access_token_ref"`
	// InstallProcedureID, UpgradeProcedureID and RemoveProcedureID are the
	// agent procedures of each agent action.
	InstallProcedureID int64 `json:"install_procedure_id"`
	UpgradeProcedureID int64 `json:"upgrade_procedure_id"`
	RemoveProcedureID  int64 `json:"remove_procedure_id"`
	// EnrollmentField is the agent custom field an install's enrollment
	// line is written to; the install procedure reads it (a procedure run
	// now takes no parameters).
	EnrollmentField string `json:"enrollment_field"`
	// HealthField is the agent custom field the agent's health is written
	// to; empty reports none.
	HealthField string `json:"health_field,omitempty"`
}

// NCentralTarget is an N-able N-central server the Provider runs agents
// through.
type NCentralTarget struct {
	// UserJWTRef names the API-only user's JWT (file: or env:).
	UserJWTRef string `json:"user_jwt_ref"`
	// InstallScriptID, UpgradeScriptID and RemoveScriptID are the script
	// repository items (each with its API toggle on) of each agent action.
	InstallScriptID int64 `json:"install_script_id"`
	UpgradeScriptID int64 `json:"upgrade_script_id"`
	RemoveScriptID  int64 `json:"remove_script_id"`
	// CredentialType is the tasks' credential ("LocalSystem" when empty).
	CredentialType string `json:"credential_type,omitempty"`
	// HealthPropertyID is the device custom property the agent's health is
	// written to; 0 reports none.
	HealthPropertyID int64 `json:"health_property_id,omitempty"`
}

// DattoTarget is a Datto RMM platform the Provider runs agents through.
type DattoTarget struct {
	// APIKeyRef and APISecretRef name the API user's key and secret (file:
	// or env:); both are handled as credentials.
	APIKeyRef    string `json:"api_key_ref"`
	APISecretRef string `json:"api_secret_ref"`
	// InstallComponentUID, UpgradeComponentUID and RemoveComponentUID are
	// the components each agent action runs as a quick job.
	InstallComponentUID string `json:"install_component_uid"`
	UpgradeComponentUID string `json:"upgrade_component_uid"`
	RemoveComponentUID  string `json:"remove_component_uid"`
	// HealthUDF is the user-defined field (1-30) the agent's health is
	// written to; 0 reports none.
	HealthUDF int `json:"health_udf,omitempty"`
}

// NinjaOneTarget is a NinjaOne instance the Provider runs agents through.
type NinjaOneTarget struct {
	// ClientID is the API client's ID; ClientSecretRef names its secret
	// (file: or env:).
	ClientID        string `json:"client_id"`
	ClientSecretRef string `json:"client_secret_ref"`
	// InstallScriptID, UpgradeScriptID and RemoveScriptID are the
	// automation-library scripts of each agent action.
	InstallScriptID int64 `json:"install_script_id"`
	UpgradeScriptID int64 `json:"upgrade_script_id"`
	RemoveScriptID  int64 `json:"remove_script_id"`
	// RunAs is the scripts' credential role ("system" when empty).
	RunAs string `json:"run_as,omitempty"`
	// HealthField is the device custom field the agent's health is written
	// to; empty reports none.
	HealthField string `json:"health_field,omitempty"`
}

// DocumentationTargetTypes are the target types that keep each customer's
// certificate inventory in a documentation record (MSP-14 onward).
var DocumentationTargetTypes = map[string]bool{"itglue": true, "hudu": true}

// IsDocumentation reports whether the target keeps customers' certificate
// inventories in documentation records.
func (t ProviderBillingTarget) IsDocumentation() bool { return DocumentationTargetTypes[t.Type] }

// RMMTargetTypes are the target types that run the agent through an RMM.
var RMMTargetTypes = map[string]bool{"ninjaone": true, "datto": true, "ncentral": true, "kaseya": true, "automate": true}

// IsRMM reports whether the target runs the agent's lifecycle through an
// RMM (MSP-9 onward).
func (t ProviderBillingTarget) IsRMM() bool { return RMMTargetTypes[t.Type] }

// PushesUsage reports whether the billing sweep pushes usage periods to
// the target.
func (t ProviderBillingTarget) PushesUsage() bool { return !t.IsRMM() && !t.IsDocumentation() }

// Pax8DefaultAudience is the audience of Pax8's client-credentials tokens.
const Pax8DefaultAudience = "api://p8p.client"

// Pax8BillingTarget is a Pax8 vendor integration.
type Pax8BillingTarget struct {
	// TokenURL is the OAuth2 token endpoint and Audience its audience
	// (default api://p8p.client), as Pax8 issues them at vendor onboarding.
	TokenURL string `json:"token_url"`
	Audience string `json:"audience,omitempty"`
	// ClientID is the vendor application's client ID; ClientSecretRef names
	// its secret (file: or env:).
	ClientID        string `json:"client_id"`
	ClientSecretRef string `json:"client_secret_ref"`
	// Products maps a meter to its Pax8 product and unit of measurement.
	Products map[string]Pax8Product `json:"products"`
}

// Pax8Product is the Pax8 product and unit a meter's usage line carries.
type Pax8Product struct {
	ProductID         string `json:"product_id"`
	UnitOfMeasurement string `json:"unit_of_measurement"`
}

// EffectiveAudience is the token audience, the Pax8 default when unset.
func (p Pax8BillingTarget) EffectiveAudience() string {
	if strings.TrimSpace(p.Audience) != "" {
		return p.Audience
	}
	return Pax8DefaultAudience
}

// GradientBillingTarget is a Gradient Synthesize vendor integration.
type GradientBillingTarget struct {
	// TokenRef names the GRADIENT-TOKEN value the MSP's Gradient account
	// issues for this integration (file: or env:).
	TokenRef string `json:"token_ref"`
	// Services maps a meter to the Gradient service (SKU) ID whose count
	// carries it.
	Services map[string]string `json:"services"`
}

// HaloPSABillingTarget is a HaloPSA instance the Provider pushes usage to.
type HaloPSABillingTarget struct {
	// Tenant is the hosted tenant name of the token request; empty for a
	// self-hosted instance.
	Tenant string `json:"tenant,omitempty"`
	// ClientID is the API application's client ID; ClientSecretRef names
	// its client secret (file: or env:), resolved for each delivery.
	ClientID        string `json:"client_id"`
	ClientSecretRef string `json:"client_secret_ref"`
	// RecurringInvoiceName, when set, picks the recurring invoice among a
	// client's recurring invoices.
	RecurringInvoiceName string `json:"recurring_invoice_name,omitempty"`
	// Items maps a meter to the HaloPSA item ID whose line carries it.
	Items map[string]int64 `json:"items"`
	// Tickets, when set, opens a ticket for the customer's alerts (MSP-5).
	Tickets *HaloPSATickets `json:"tickets,omitempty"`
}

// HaloPSATickets is the ticket type and status IDs of alert tickets.
type HaloPSATickets struct {
	TicketTypeID   int64    `json:"ticket_type_id"`
	StatusNewID    int64    `json:"status_new_id,omitempty"`
	StatusClosedID int64    `json:"status_closed_id"`
	Kinds          []string `json:"kinds,omitempty"`
}

// SyncroBillingTarget is a Syncro account the Provider pushes usage to.
type SyncroBillingTarget struct {
	// APITokenRef names the API token (file: or env:), resolved for each
	// delivery and sent only in the Authorization header.
	APITokenRef string `json:"api_token_ref"`
	// ScheduleName, when set, picks the schedule among a customer's active
	// recurring invoice schedules.
	ScheduleName string `json:"schedule_name,omitempty"`
	// Products maps a meter to the Syncro product ID whose line carries it.
	Products map[string]int64 `json:"products"`
	// Tickets, when set, opens a ticket for the customer's alerts (MSP-6).
	Tickets *SyncroTickets `json:"tickets,omitempty"`
}

// SyncroTickets is the problem type and statuses of alert tickets.
type SyncroTickets struct {
	ProblemType  string   `json:"problem_type"`
	StatusNew    string   `json:"status_new,omitempty"`
	StatusClosed string   `json:"status_closed,omitempty"`
	Kinds        []string `json:"kinds,omitempty"`
}

// EffectiveStatusNew is the status a ticket opens with, "New" when unset.
func (t SyncroTickets) EffectiveStatusNew() string {
	if t.StatusNew != "" {
		return t.StatusNew
	}
	return "New"
}

// EffectiveStatusClosed is the status that closes a ticket, "Resolved"
// when unset.
func (t SyncroTickets) EffectiveStatusClosed() string {
	if t.StatusClosed != "" {
		return t.StatusClosed
	}
	return "Resolved"
}

// AutotaskBillingTarget is an Autotask PSA zone the Provider pushes usage to.
type AutotaskBillingTarget struct {
	// Username is the API user.
	Username string `json:"username"`
	// SecretRef names the API user's secret and IntegrationCodeRef the
	// integration's tracking identifier (file: or env:), resolved for each
	// delivery.
	SecretRef          string `json:"secret_ref"`
	IntegrationCodeRef string `json:"integration_code_ref"`
	// ContractName, when set, picks the contract among a company's current
	// Recurring Service contracts.
	ContractName string `json:"contract_name,omitempty"`
	// Services maps a meter to the Autotask service ID whose units carry
	// it. A meter without a service is not pushed.
	Services map[string]int64 `json:"services"`
	// Tickets, when set, opens a ticket under the customer's company for
	// its alerts (MSP-4).
	Tickets *AutotaskTickets `json:"tickets,omitempty"`
}

// AutotaskTickets holds the zone's picklist values for alert tickets.
type AutotaskTickets struct {
	QueueID        int64    `json:"queue_id,omitempty"`
	StatusNew      int64    `json:"status_new"`
	StatusComplete int64    `json:"status_complete"`
	Priority       int64    `json:"priority"`
	NoteType       int64    `json:"note_type,omitempty"`
	NotePublish    int64    `json:"note_publish,omitempty"`
	Kinds          []string `json:"kinds,omitempty"`
}

// EffectiveNoteType and EffectiveNotePublish default the note picklists to 1.
func (t AutotaskTickets) EffectiveNoteType() int64 {
	if t.NoteType > 0 {
		return t.NoteType
	}
	return 1
}

// EffectiveNotePublish is the note publish picklist value, 1 when unset.
func (t AutotaskTickets) EffectiveNotePublish() int64 {
	if t.NotePublish > 0 {
		return t.NotePublish
	}
	return 1
}

// TicketKinds is the alert kinds this target opens tickets for; nil when it
// opens none.
func (t ProviderBillingTarget) TicketKinds() []string {
	switch {
	case t.ConnectWise != nil && t.ConnectWise.Tickets != nil:
		return t.ConnectWise.Tickets.EffectiveKinds()
	case t.Autotask != nil && t.Autotask.Tickets != nil:
		if len(t.Autotask.Tickets.Kinds) == 0 {
			return append([]string(nil), PSATicketAlertKinds...)
		}
		return append([]string(nil), t.Autotask.Tickets.Kinds...)
	case t.Syncro != nil && t.Syncro.Tickets != nil:
		if len(t.Syncro.Tickets.Kinds) == 0 {
			return append([]string(nil), PSATicketAlertKinds...)
		}
		return append([]string(nil), t.Syncro.Tickets.Kinds...)
	case t.HaloPSA != nil && t.HaloPSA.Tickets != nil:
		if len(t.HaloPSA.Tickets.Kinds) == 0 {
			return append([]string(nil), PSATicketAlertKinds...)
		}
		return append([]string(nil), t.HaloPSA.Tickets.Kinds...)
	}
	return nil
}

// ConnectWiseBillingTarget is a ConnectWise PSA site the Provider pushes
// usage to.
type ConnectWiseBillingTarget struct {
	// CompanyID is the PSA login company the API member belongs to (the
	// first part of its Basic credentials), not a customer's company.
	CompanyID string `json:"company_id"`
	// ClientID is the integration's clientId: it identifies the
	// integration to ConnectWise; it does not authenticate.
	ClientID string `json:"client_id"`
	// PublicKeyRef and PrivateKeyRef name the API member's keys (file: or
	// env:), resolved for each delivery.
	PublicKeyRef  string `json:"public_key_ref"`
	PrivateKeyRef string `json:"private_key_ref"`
	// AgreementType names the agreement type each mapped company has one
	// active agreement of.
	AgreementType string `json:"agreement_type"`
	// Products maps a meter (certificates_current, agents, secrets_stored)
	// to the catalog identifier of its addition. A meter without a product
	// is not pushed.
	Products map[string]string `json:"products"`
	// Tickets, when set, opens a service ticket under the customer's
	// company for its alerts, notes later alerts on it and closes it when
	// the alert's condition clears (MSP-3).
	Tickets *ConnectWiseTickets `json:"tickets,omitempty"`
}

// ConnectWiseTickets configures alert tickets on a ConnectWise site.
type ConnectWiseTickets struct {
	// Board is the service board the tickets open on.
	Board string `json:"board"`
	// NewStatus is the status a ticket opens with; empty takes the board's
	// default.
	NewStatus string `json:"new_status,omitempty"`
	// ClosedStatus is the board's status that closes a ticket.
	ClosedStatus string `json:"closed_status"`
	// Kinds limits the alert kinds that open tickets; empty means all of
	// PSATicketAlertKinds.
	Kinds []string `json:"kinds,omitempty"`
}

// PSATicketAlertKinds are the alert kinds a PSA target can open tickets for:
// certificate expiry, a failed renewal, an unhealthy revocation endpoint and
// credential drift.
var PSATicketAlertKinds = []string{"certificate.expiry", "identity.renewal_failed", "revocation.health", "credential.drift"}

// EffectiveKinds is the alert kinds that open tickets.
func (t ConnectWiseTickets) EffectiveKinds() []string {
	if len(t.Kinds) == 0 {
		return append([]string(nil), PSATicketAlertKinds...)
	}
	return append([]string(nil), t.Kinds...)
}

// EffectiveCadence is the target's cadence, monthly when unset.
func (t ProviderBillingTarget) EffectiveCadence() string {
	if c := strings.TrimSpace(t.Cadence); c != "" {
		return c
	}
	return "monthly"
}

// Target returns the configured target with this ID.
func (b ProviderBillingSync) Target(id string) (ProviderBillingTarget, bool) {
	for _, t := range b.Targets {
		if t.ID == id {
			return t, true
		}
	}
	return ProviderBillingTarget{}, false
}
