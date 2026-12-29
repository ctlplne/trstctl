// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                   = (*endpointResource)(nil)
	_ resource.ResourceWithConfigure      = (*endpointResource)(nil)
	_ resource.ResourceWithImportState    = (*endpointResource)(nil)
	_ resource.ResourceWithValidateConfig = (*endpointResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*endpointResource)(nil)
)

const (
	onDestroyKeep  = "keep"
	onDestroyClose = "close"

	// replacementWait is how long a new certificate for a site in service may take to arrive
	// when the configuration names no other time.
	replacementWait = "5m"

	platformIssuerID = "trstctl-issuing-ca"
	defaultReason    = "managed by Terraform"
)

type endpointResource struct {
	client *Client
}

type endpointModel struct {
	ID                  types.String `tfsdk:"id"`
	Name                types.String `tfsdk:"name"`
	OwnerID             types.String `tfsdk:"owner_id"`
	TargetID            types.String `tfsdk:"target_id"`
	IssuerSource        types.String `tfsdk:"issuer_source"`
	IssuerID            types.String `tfsdk:"issuer_id"`
	ProfileName         types.String `tfsdk:"profile_name"`
	SubjectKeyAlgorithm types.String `tfsdk:"subject_key_algorithm"`
	Reason              types.String `tfsdk:"reason"`
	WildcardAck         types.Bool   `tfsdk:"wildcard_blast_radius_acknowledged"`
	OnDestroy           types.String `tfsdk:"on_destroy"`
	WaitForCertificate  types.String `tfsdk:"wait_for_certificate"`
	Status              types.String `tfsdk:"status"`
	InventoryState      types.String `tfsdk:"inventory_state"`
	CertificateSerial   types.String `tfsdk:"certificate_serial"`
	CertificateNotAfter types.String `tfsdk:"certificate_not_after"`
	RenewalNextAction   types.String `tfsdk:"renewal_next_action"`
	ReplacedIdentityIDs types.List   `tfsdk:"replaced_identity_ids"`
}

func NewEndpointResource() resource.Resource {
	return &endpointResource{}
}

func (r *endpointResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_endpoint"
}

func (r *endpointResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = rschema.Schema{
		MarkdownDescription: "A site: a name on a destination, with its owner, issuing CA and profile. trstctl issues the certificate, installs it, renews it before it ends and tells the owner when something needs attention. " +
			"A change of owner, CA, profile or key algorithm replaces the certificate without a gap. A change of name or destination replaces the site. " +
			"Destroying it is a decision: `on_destroy` says whether trstctl keeps the site in service or closes it.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Id of the site's identity in trstctl. A new certificate for the same name, owner or CA gets a new id.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       replace,
				MarkdownDescription: "The name on the certificate, such as `shop.example.test`. It must equal the name that the destination's check presents (`verify_server_name`).",
			},
			"owner_id": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Id of the owner who answers for the site. The owner needs a current attestation.",
			},
			"target_id": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       replace,
				MarkdownDescription: "Id of the destination (`trstctl_deployment_target`) that installs the certificate.",
			},
			"issuer_source": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Where the CA comes from: `platform` (the built-in CA), `private` (a CA created in trstctl) or `external` (a registered CA). The `trstctl_certificate_authority` data source returns it.",
			},
			"issuer_id": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Id of the CA. For `platform` it is `trstctl-issuing-ca`.",
			},
			"profile_name": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Certificate profile of the site. Leave it out to use the tenant's default.",
			},
			"subject_key_algorithm": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Key algorithm of the certificate: `ECDSA-P256`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. Leave it out for the default.",
			},
			"reason": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultReason),
				MarkdownDescription: "Why the site is set up, for the audit trail. It is sent when the site is created or its certificate is replaced.",
			},
			"wildcard_blast_radius_acknowledged": rschema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Set it to `true` for a wildcard `name` such as `*.example.test`. The certificate and its key then work for every host directly under the domain, so somebody who takes the key from one server can pretend to be any of them.",
			},
			"on_destroy": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(onDestroyKeep),
				MarkdownDescription: "What destroying this resource does. `keep` (the default) forgets the site and changes nothing in trstctl: renewal goes on and the certificate stays valid. `close` takes the site out of service: renewal stops, the certificate is revoked with the reason `cessationOfOperation`, the identity is retired and the destination is removed when no other site uses it. The plan names these steps.",
			},
			"wait_for_certificate": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "How long an apply waits until the host serves the new certificate, for example `10m`. Unset, a create ends when trstctl accepts the site, and the certificate arrives within a minute or two. A change that replaces the certificate always waits, for `5m` when this is unset, because the old certificate is revoked only after that.",
			},
			"status": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "State of the identity in trstctl, for example `issued` or `renewing`.",
			},
			"inventory_state": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "How far the certificate got: `issuing`, `issued`, `delivered`, `served` and so on.",
			},
			"certificate_serial": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Serial number of the current certificate, in hexadecimal.",
			},
			"certificate_not_after": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "End of the current certificate, in RFC 3339 form.",
			},
			"renewal_next_action": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "What the automatic renewal does next.",
			},
			"replaced_identity_ids": rschema.ListAttribute{
				Computed:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Earlier identities of the site that are still open, because the host did not serve the new certificate in time. Their certificate stays valid, and the next apply closes them. Normally empty.",
			},
		},
	}
}

func (r *endpointResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

var keyAlgorithms = map[string]bool{"ECDSA-P256": true, "ML-DSA-44": true, "ML-DSA-65": true, "ML-DSA-87": true}

// ValidateConfig refuses at plan time what the API would refuse at apply time.
func (r *endpointResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg endpointModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	known := func(v types.String) bool { return !v.IsNull() && !v.IsUnknown() }
	bad := func(name, detail string) {
		resp.Diagnostics.AddAttributeError(path.Root(name), "Invalid "+strings.ReplaceAll(name, "_", " "), detail)
	}
	if known(cfg.Name) && strings.TrimSpace(cfg.Name.ValueString()) == "" {
		bad("name", "The name must not be empty.")
	}
	if known(cfg.Name) && strings.HasPrefix(cfg.Name.ValueString(), "*.") && !cfg.WildcardAck.IsUnknown() && !cfg.WildcardAck.ValueBool() {
		bad("wildcard_blast_radius_acknowledged", "A wildcard certificate works for every host directly under its domain. Set this to true to accept that.")
	}
	for name, v := range map[string]types.String{"owner_id": cfg.OwnerID, "target_id": cfg.TargetID} {
		if known(v) && !isUUID(v.ValueString()) {
			bad(name, "This must be the id of an existing object, for example from the resource that creates it.")
		}
	}
	if known(cfg.IssuerSource) {
		switch src := cfg.IssuerSource.ValueString(); src {
		case "platform":
			if known(cfg.IssuerID) && cfg.IssuerID.ValueString() != platformIssuerID {
				bad("issuer_id", "The id of the platform CA is "+platformIssuerID+".")
			}
		case "private", "external":
		default:
			bad("issuer_source", "Use platform, private or external.")
		}
	}
	if known(cfg.SubjectKeyAlgorithm) && !keyAlgorithms[cfg.SubjectKeyAlgorithm.ValueString()] {
		bad("subject_key_algorithm", "Use ECDSA-P256, ML-DSA-44, ML-DSA-65 or ML-DSA-87.")
	}
	if known(cfg.OnDestroy) && cfg.OnDestroy.ValueString() != onDestroyKeep && cfg.OnDestroy.ValueString() != onDestroyClose {
		bad("on_destroy", "Use keep or close.")
	}
	if known(cfg.WaitForCertificate) {
		if d, err := time.ParseDuration(cfg.WaitForCertificate.ValueString()); err != nil || d <= 0 {
			bad("wait_for_certificate", "Use a duration such as 5m.")
		}
	}
}

// ModifyPlan says in the plan what a destroy does to the site.
func (r *endpointResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() {
		return
	}
	if !req.Plan.Raw.IsNull() {
		r.keepIDUnlessReplaced(ctx, req, resp)
		return
	}
	var state endpointModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.Name.ValueString()
	if state.OnDestroy.ValueString() != onDestroyClose {
		resp.Diagnostics.AddWarning("The site "+name+" stays in service",
			"Destroying this resource only forgets the site. Renewal goes on and the certificate stays valid, while its destination stays: the provider will not delete a destination that a site in service uses. Set on_destroy to close, and apply that change first, to take the site out of service.")
		return
	}
	resp.Diagnostics.AddWarning("The site "+name+" will be taken out of service", r.closePlan(ctx, state.ID.ValueString()))
}

// keepIDUnlessReplaced keeps the id of a site that stays the same identity. A new
// owner, CA, profile or key algorithm makes a new identity, and its id is not known yet.
func (r *endpointResource) keepIDUnlessReplaced(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	var plan, state endpointModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() || plan.changesCertificate(state) {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("id"), state.ID)...)
	if len(state.replacedIDs()) == 0 {
		return
	}
	// An earlier apply set up the new certificate and could not close the old identity yet. That is work for this one.
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("replaced_identity_ids"), listOf(nil))...)
	for _, name := range []string{"status", "inventory_state", "certificate_serial", "certificate_not_after", "renewal_next_action"} {
		resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root(name), types.StringUnknown())...)
	}
}

// replacedIDs are the earlier identities of the site that are still open.
func (m endpointModel) replacedIDs() []string {
	ids := make([]string, 0, len(m.ReplacedIdentityIDs.Elements()))
	for _, v := range m.ReplacedIdentityIDs.Elements() {
		if id, ok := v.(types.String); ok {
			ids = append(ids, id.ValueString())
		}
	}
	return ids
}

func listOf(ids []string) types.List {
	values := make([]attr.Value, 0, len(ids))
	for _, id := range ids {
		values = append(values, types.StringValue(id))
	}
	return types.ListValueMust(types.StringType, values)
}

// closePlan asks trstctl what closing the site does, without doing it.
func (r *endpointResource) closePlan(ctx context.Context, id string) string {
	if r.client == nil {
		return "Renewal stops, the certificate is revoked, the identity is retired and the destination is removed when no other site uses it."
	}
	key, err := newCallKey("endpoint", "close-preview", id)
	if err == nil {
		var out siteCloseResult
		if out, err = r.client.CloseSite(ctx, id, true, key); err == nil && len(out.Items) == 1 {
			return describeClose(out)
		}
	}
	return "trstctl could not preview the closing now (" + errText(err) + "). Closing stops renewal, revokes the certificate, retires the identity and removes the destination when no other site uses it."
}

func errText(err error) string {
	if err == nil {
		return "no answer"
	}
	return err.Error()
}

func describeClose(out siteCloseResult) string {
	item := out.Items[0]
	var b strings.Builder
	switch item.Result {
	case "already_closed", "cannot_close":
		return item.Detail
	}
	for _, step := range item.Steps {
		b.WriteString("- " + step + "\n")
	}
	if out.ApprovalRequired {
		b.WriteString("Another person approves the revocation first. Destroy stops with the request, and you run it again after the approval.\n")
	}
	for _, mine := range item.Yours {
		b.WriteString("Stays yours: " + mine + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *endpointModel) request() EndpointRequest {
	return EndpointRequest{
		IdentityName: m.Name.ValueString(), OwnerID: m.OwnerID.ValueString(), TargetID: m.TargetID.ValueString(),
		Issuer:      Issuer{Source: m.IssuerSource.ValueString(), ID: m.IssuerID.ValueString()},
		ProfileName: optionalString(m.ProfileName), SubjectKeyAlgorithm: optionalString(m.SubjectKeyAlgorithm),
		Reason: m.Reason.ValueString(), WildcardAcknowledged: m.WildcardAck.ValueBool(),
	}
}

// enroll reviews the site, then creates it with the reviewed fingerprint. A
// replaced identity keeps serving until the new certificate is installed.
func (r *endpointResource) enroll(ctx context.Context, plan *endpointModel, replaces string) (string, error) {
	req := plan.request()
	req.ReplaceIdentityID = replaces
	preview, err := r.client.PreviewEndpoint(ctx, req)
	if err != nil {
		return "", err
	}
	if !preview.Ready {
		return "", fmt.Errorf("trstctl does not consider this site ready: %s", strings.Join(preview.Changes, "; "))
	}
	req.PreviewFingerprint = preview.RequestFingerprint
	// The fingerprint binds the exact review, including the state of an identity that
	// the site reuses, so the key is the same for a repeat of this change and an
	// approval that a second person gave for it still holds.
	key := stableIdempotencyKey("endpoint", "enroll", preview.RequestFingerprint)
	binding, err := r.client.CreateEndpoint(ctx, req, key)
	if err != nil {
		return "", err
	}
	return binding.Identity.ID, nil
}

func (r *endpointResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan endpointModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id, err := r.enroll(ctx, &plan, "")
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl site", err.Error())
		return
	}
	plan.ID, plan.ReplacedIdentityIDs = types.StringValue(id), listOf(nil)
	view, waitErr := r.settle(ctx, id, plan.WaitForCertificate)
	plan.setView(view)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	if waitErr != nil {
		resp.Diagnostics.AddError("Wait for the certificate of "+plan.Name.ValueString(), waitErr.Error())
	}
}

var failedInventoryStates = map[string]bool{
	"issuance_failed": true, "issuance_unconfirmed": true, "delivery_failed": true, "verify_failed": true,
}

// settle waits until the host serves the certificate, when the configuration asks for it.
func (r *endpointResource) settle(ctx context.Context, id string, wait types.String) (EndpointView, error) {
	view, err := r.client.GetEndpoint(ctx, id)
	if wait.IsNull() || wait.IsUnknown() || err != nil {
		return view, err
	}
	limit, parseErr := time.ParseDuration(wait.ValueString())
	if parseErr != nil {
		return view, parseErr
	}
	deadline := time.Now().Add(limit)
	for view.InventoryState != "served" {
		if failedInventoryStates[view.InventoryState] {
			return view, fmt.Errorf("the certificate did not reach the host (%s); the site's page in trstctl says why", view.InventoryState)
		}
		if !time.Now().Before(deadline) {
			return view, fmt.Errorf("the host did not serve the certificate within %s (state %s); the site stays set up, run apply again to check", limit, view.InventoryState)
		}
		select {
		case <-ctx.Done():
			return view, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if view, err = r.client.GetEndpoint(ctx, id); err != nil {
			return view, err
		}
	}
	return view, nil
}

// setView copies what trstctl reports about the certificate.
func (m *endpointModel) setView(v EndpointView) {
	m.Status = types.StringValue(v.Identity.Status)
	m.InventoryState = types.StringValue(v.InventoryState)
	m.CertificateSerial = types.StringValue(v.Certificate.Serial)
	m.CertificateNotAfter = types.StringValue("")
	if v.Certificate.NotAfter != nil {
		m.CertificateNotAfter = types.StringValue(v.Certificate.NotAfter.UTC().Format(time.RFC3339))
	}
	m.RenewalNextAction = types.StringValue(v.Renewal.NextAction)
}

// isInService is false once the site was closed or its certificate revoked outside Terraform.
func (v EndpointView) isInService() bool {
	return v.Identity.Status != "retired" && v.Identity.Status != "revoked"
}

func (r *endpointResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state endpointModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	view, err := r.client.GetEndpoint(ctx, state.ID.ValueString())
	if err != nil {
		if maybeNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read trstctl site", err.Error())
		return
	}
	if !view.isInService() {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Name = types.StringValue(view.Identity.Name)
	state.OwnerID = types.StringValue(view.Owner.ID)
	if view.Destination.TargetID != "" {
		state.TargetID = types.StringValue(view.Destination.TargetID)
	}
	if view.Issuer.ID != "" {
		state.IssuerSource, state.IssuerID = types.StringValue(view.Issuer.Source), types.StringValue(view.Issuer.ID)
	}
	state.ProfileName = nullIfEmpty(view.chosen("profile_name"))
	state.SubjectKeyAlgorithm = nullIfEmpty(view.chosen("subject_key_algorithm"))
	state.ReplacedIdentityIDs = listOf(state.replacedIDs())
	state.setView(view)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

// chosen is a setting that someone chose for the site, or empty when it follows the default.
func (v EndpointView) chosen(attribute string) string {
	value, _ := v.Identity.Attributes[attribute].(string)
	return value
}

// Update replaces the certificate of a site whose owner, CA, profile or key
// algorithm changed. The new identity is set up for the same name and destination
// first. Closing the old one revokes its certificate, so that waits until the host
// serves the new certificate; what an apply could not finish, the next one does.
func (r *endpointResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state endpointModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = state.ID
	replaced, wait := state.replacedIDs(), types.StringNull()
	if plan.changesCertificate(state) {
		newID, err := r.enroll(ctx, &plan, state.ID.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Replace the certificate of "+plan.Name.ValueString(), err.Error())
			return
		}
		plan.ID, replaced = types.StringValue(newID), append(replaced, state.ID.ValueString())
	}
	if len(replaced) > 0 {
		if wait = plan.WaitForCertificate; wait.IsNull() {
			wait = types.StringValue(replacementWait)
		}
	}
	view, err := r.settle(ctx, plan.ID.ValueString(), wait)
	plan.setView(view)
	for err == nil && len(replaced) > 0 {
		if _, err = r.closeSite(ctx, replaced[0]); err == nil || maybeNotFound(err) {
			replaced, err = replaced[1:], nil
		}
	}
	plan.ReplacedIdentityIDs = listOf(replaced)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	switch {
	case err != nil && len(replaced) > 0:
		resp.Diagnostics.AddError("Finish the replacement of the certificate of "+plan.Name.ValueString(),
			"The new certificate is set up. The old one stays valid until the next apply closes its identity ("+strings.Join(replaced, ", ")+"): "+err.Error())
	case err != nil:
		resp.Diagnostics.AddError("Read trstctl site", err.Error())
	}
}

// changesCertificate is true when a changed attribute needs a new certificate.
func (m endpointModel) changesCertificate(prior endpointModel) bool {
	return !m.OwnerID.Equal(prior.OwnerID) || !m.IssuerSource.Equal(prior.IssuerSource) || !m.IssuerID.Equal(prior.IssuerID) ||
		!m.ProfileName.Equal(prior.ProfileName) || !m.SubjectKeyAlgorithm.Equal(prior.SubjectKeyAlgorithm)
}

// closeSite takes one site out of service. Its key is the same on every run, so a run after an
// approval finds the approved request, and a run after a close that stopped halfway tries the
// failed site again: trstctl does not keep the answer of a close that failed.
func (r *endpointResource) closeSite(ctx context.Context, id string) (siteCloseResult, error) {
	out, err := r.client.CloseSite(ctx, id, false, stableIdempotencyKey("endpoint", "close", id))
	if err != nil {
		return out, err
	}
	return out, closeError(out)
}

// closeError is the reason a close did not finish, or nil.
func closeError(out siteCloseResult) error {
	if len(out.Items) != 1 {
		return fmt.Errorf("trstctl answered for %d sites, expected one", len(out.Items))
	}
	if item := out.Items[0]; item.Result == "failed" {
		return fmt.Errorf("%s", item.Detail)
	}
	return nil
}

func (r *endpointResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state endpointModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state.OnDestroy.ValueString() != onDestroyClose {
		resp.Diagnostics.AddWarning("The site "+state.Name.ValueString()+" stays in service",
			"trstctl still renews its certificate. Import it again with its name, or close it with the close-a-site command.")
		return
	}
	var out siteCloseResult
	for _, id := range append(state.replacedIDs(), state.ID.ValueString()) {
		var err error
		if out, err = r.closeSite(ctx, id); err != nil && !maybeNotFound(err) {
			resp.Diagnostics.AddError("Close trstctl site "+state.Name.ValueString(), err.Error())
			return
		}
	}
	for _, item := range out.Items {
		if item.Result == "cannot_close" {
			resp.Diagnostics.AddWarning("Nothing to close for "+item.Name, item.Detail)
		}
		for _, mine := range item.Yours {
			resp.Diagnostics.AddWarning("Stays yours for "+item.Name, mine)
		}
	}
}

// ImportState takes the id of the site's identity or its name.
func (r *endpointResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if !isUUID(id) {
		found, err := r.client.FindEndpoints(ctx, id)
		if err != nil {
			resp.Diagnostics.AddError("Import trstctl site", err.Error())
			return
		}
		if len(found) != 1 {
			resp.Diagnostics.AddError("Import trstctl site", fmt.Sprintf("Found %d sites named %q that are in service; import by id instead.", len(found), id))
			return
		}
		id = found[0].ID
	}
	set := func(name, v string) {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root(name), v)...)
	}
	set("id", id)
	set("on_destroy", onDestroyKeep)
	set("reason", defaultReason)
}
