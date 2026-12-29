// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                   = (*deploymentTargetResource)(nil)
	_ resource.ResourceWithConfigure      = (*deploymentTargetResource)(nil)
	_ resource.ResourceWithImportState    = (*deploymentTargetResource)(nil)
	_ resource.ResourceWithValidateConfig = (*deploymentTargetResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*deploymentTargetResource)(nil)
)

// configDigestKey names the private state that holds the digest of the settings
// the server returned at the last apply, so a server that adds defaults to them
// does not show as drift.
const configDigestKey = "config_digest"

type deploymentTargetResource struct {
	client *Client
}

type deploymentTargetModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	Connector  types.String `tfsdk:"connector"`
	ConfigJSON types.String `tfsdk:"config_json"`
	Enabled    types.Bool   `tfsdk:"enabled"`
	Revision   types.String `tfsdk:"revision"`
}

func NewDeploymentTargetResource() resource.Resource {
	return &deploymentTargetResource{}
}

func (r *deploymentTargetResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_deployment_target"
}

func (r *deploymentTargetResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "A destination: where trstctl installs a certificate, such as an NGINX file pair on a host with an agent. The connector decides which settings it takes.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Destination id.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Destination name. It is unique in the tenant.",
			},
			"connector": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Connector type, for example `nginx`, `apache`, `haproxy` or `iis`.",
			},
			"config_json": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       []planmodifier.String{keepEquivalentJSON()},
				MarkdownDescription: "Settings of the connector as a JSON object, for example `jsonencode({executor = \"agent\", cert_path = \"/etc/nginx/tls/server.crt\"})`. Spacing and key order do not count. A change made in the console shows as a difference.",
			},
			"enabled": rschema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether trstctl may deploy to this destination. Defaults to true.",
			},
			"revision": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Revision of the settings that trstctl holds now.",
			},
		},
	}
}

func (r *deploymentTargetResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

// ValidateConfig refuses at plan time what the API would refuse at apply time.
func (r *deploymentTargetResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg deploymentTargetModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !cfg.Name.IsUnknown() && !cfg.Name.IsNull() && strings.TrimSpace(cfg.Name.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Invalid name", "The name must not be empty.")
	}
	if !cfg.Connector.IsUnknown() && !cfg.Connector.IsNull() && strings.TrimSpace(cfg.Connector.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(path.Root("connector"), "Invalid connector", "Name the connector type, for example nginx.")
	}
	if cfg.ConfigJSON.IsUnknown() || cfg.ConfigJSON.IsNull() {
		return
	}
	if problem := checkConfigObject(cfg.ConfigJSON.ValueString()); problem != "" {
		resp.Diagnostics.AddAttributeError(path.Root("config_json"), "Invalid settings", problem)
	}
}

// checkConfigObject says what is wrong with settings that are no JSON object, and
// for a destination on a host with an agent, with an agent id that has no id's
// shape. It returns an empty string when the settings are fine.
func checkConfigObject(raw string) string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		return "The settings must be a JSON object, for example jsonencode({cert_path = \"/etc/nginx/tls/server.crt\"})."
	}
	if id, ok := obj["required_agent_id"]; ok {
		var s string
		if err := json.Unmarshal(id, &s); err != nil || !isUUID(s) {
			return "required_agent_id must be the id of an agent. Read it with the trstctl_agent data source."
		}
	}
	return ""
}

func (m *deploymentTargetModel) target() DeploymentTarget {
	return DeploymentTarget{
		Name: strings.TrimSpace(m.Name.ValueString()), Connector: strings.TrimSpace(m.Connector.ValueString()),
		Config: json.RawMessage(m.ConfigJSON.ValueString()), Enabled: m.Enabled.IsNull() || m.Enabled.ValueBool(),
	}
}

// setFrom copies what the server holds. The settings stay as written unless
// they differ from what the last apply saw.
func (m *deploymentTargetModel) setFrom(t DeploymentTarget, known []byte) bool {
	config := settingsOf(t)
	changed := !specUnchanged(m.ConfigJSON, known, config)
	if changed {
		m.ConfigJSON = types.StringValue(compactJSON(config))
	}
	m.ID = types.StringValue(t.ID)
	m.Name = types.StringValue(t.Name)
	m.Connector = types.StringValue(t.Connector)
	m.Enabled = types.BoolValue(t.Enabled)
	m.Revision = types.StringValue(t.RevisionID)
	return changed
}

func (r *deploymentTargetResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan deploymentTargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	key, err := newCallKey("deployment-target", "create", plan.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl deployment target", err.Error())
		return
	}
	got, err := r.client.CreateDeploymentTarget(ctx, plan.target(), key)
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl deployment target", err.Error())
		return
	}
	plan.ID, plan.Revision = types.StringValue(got.ID), types.StringValue(got.RevisionID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, configDigestKey, digestValue(settingsOf(got)))...)
}

// settingsOf is the settings of a target, an empty object when it has none.
func settingsOf(t DeploymentTarget) json.RawMessage {
	if len(t.Config) == 0 {
		return json.RawMessage(`{}`)
	}
	return t.Config
}

func (r *deploymentTargetResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state deploymentTargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	known, diags := req.Private.GetKey(ctx, configDigestKey)
	resp.Diagnostics.Append(diags...)
	got, err := r.client.GetDeploymentTarget(ctx, state.ID.ValueString())
	if err != nil {
		if maybeNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read trstctl deployment target", err.Error())
		return
	}
	changed := state.setFrom(got, known)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	if changed || known == nil {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, configDigestKey, digestValue(settingsOf(got)))...)
	}
}

func (r *deploymentTargetResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state deploymentTargetModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	key, err := newCallKey("deployment-target", "update", state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Update trstctl deployment target", err.Error())
		return
	}
	got, err := r.client.UpdateDeploymentTarget(ctx, state.ID.ValueString(), plan.target(), key)
	if err != nil {
		resp.Diagnostics.AddError("Update trstctl deployment target", err.Error())
		return
	}
	plan.ID, plan.Revision = state.ID, types.StringValue(got.RevisionID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, configDigestKey, digestValue(settingsOf(got)))...)
}

func (r *deploymentTargetResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state deploymentTargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	sites, err := r.client.SitesUsing(ctx, id)
	if maybeNotFound(err) {
		return
	}
	if err == nil && len(sites) > 0 {
		err = errors.New(sitesStillUse(sites))
	}
	if err == nil {
		var key string
		if key, err = newCallKey("deployment-target", "delete", id); err == nil {
			err = r.client.DeleteDeploymentTarget(ctx, id, key)
		}
	}
	if err != nil && !maybeNotFound(err) {
		resp.Diagnostics.AddError("Delete trstctl deployment target", err.Error())
	}
}

// sitesStillUse says why a destination stays while sites in service use it, and what to do.
func sitesStillUse(sites []string) string {
	return fmt.Sprintf("%s still in service on this destination. Deleting it ends their installation and renewal. "+
		"Close them first (set on_destroy to close on their trstctl_endpoint and apply), or leave this destination in trstctl with terraform state rm.",
		strings.Join(sites, ", "))
}

// ModifyPlan warns, when the plan destroys a destination, about the sites that use it.
func (r *deploymentTargetResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if r.client == nil || req.State.Raw.IsNull() || !req.Plan.Raw.IsNull() {
		return
	}
	var state deploymentTargetModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if sites, err := r.client.SitesUsing(ctx, state.ID.ValueString()); err == nil && len(sites) > 0 {
		resp.Diagnostics.AddWarning("The destination "+state.Name.ValueString()+" is in use", sitesStillUse(sites))
	}
}

// ImportState takes the destination's id or its name.
func (r *deploymentTargetResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if !isUUID(id) {
		found, err := r.client.FindDeploymentTargets(ctx, id)
		if err != nil {
			resp.Diagnostics.AddError("Import trstctl deployment target", err.Error())
			return
		}
		if len(found) != 1 {
			resp.Diagnostics.AddError("Import trstctl deployment target", fmt.Sprintf("Found %d destinations named %q; import by id instead.", len(found), id))
			return
		}
		id = found[0].ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
