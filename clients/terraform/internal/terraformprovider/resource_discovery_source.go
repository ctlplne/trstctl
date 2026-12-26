// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/go-uuid"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                   = (*discoverySourceResource)(nil)
	_ resource.ResourceWithConfigure      = (*discoverySourceResource)(nil)
	_ resource.ResourceWithImportState    = (*discoverySourceResource)(nil)
	_ resource.ResourceWithValidateConfig = (*discoverySourceResource)(nil)
	_ resource.ResourceWithModifyPlan     = (*discoverySourceResource)(nil)
)

// sourceDigestKey names the private state that holds the digest of the settings
// the server returned at the last apply.
const sourceDigestKey = "source_digest"

// minScheduleInterval keeps a schedule from asking a source for more than a scan a minute.
const minScheduleInterval = time.Minute

// discoverySourceKinds are the kinds that a tenant declares, as the API lists them.
var discoverySourceKinds = map[string]bool{
	"adcs": true, "agent": true, "api_key": true, "azure_machine_identity": true, "cloud_access_key": true,
	"cloud_certificate": true, "cloud_kms_key": true, "cloud_machine_entitlement": true, "cloud_network_path": true,
	"cloud_secret": true, "credential_compromise": true, "ct_log": true, "drift": true, "gcp_machine_identity": true,
	"k8s_ingress_gateway": true, "load_balancer_tls": true, "manual": true, "network": true, "nhi_behavior": true,
	"nhi_cross_surface": true, "oauth_grant": true, "pam_signin": true, "secret_store": true, "service_account": true,
	"ssh": true, "ssh_trust": true,
}

type discoverySourceResource struct {
	client *Client
}

type discoverySourceModel struct {
	ID               types.String `tfsdk:"id"`
	Name             types.String `tfsdk:"name"`
	Kind             types.String `tfsdk:"kind"`
	ConfigJSON       types.String `tfsdk:"config_json"`
	ScheduleInterval types.String `tfsdk:"schedule_interval"`
	ScheduleEnabled  types.Bool   `tfsdk:"schedule_enabled"`
	ScheduleID       types.String `tfsdk:"schedule_id"`
	ScheduleName     types.String `tfsdk:"schedule_name"`
}

func NewDiscoverySourceResource() resource.Resource {
	return &discoverySourceResource{}
}

func (r *discoverySourceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_discovery_source"
}

func (r *discoverySourceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "A place that trstctl scans for certificates, with the schedule that runs the scan again and again. " +
			"trstctl has no way to delete a source: destroying this resource retires its schedule and leaves the source, with its findings, in place.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Source id.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Source name. It is unique in the tenant. A new name renames the source, which keeps its findings.",
			},
			"kind": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "Kind of source, for example `network`, `ct_log`, `cloud_certificate` or `ssh`.",
			},
			"config_json": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("{}"),
				PlanModifiers:       []planmodifier.String{keepEquivalentJSON()},
				MarkdownDescription: "Settings of the source as a JSON object. A `network` or `ssh` source names a segment that you declared before. Spacing and key order do not count.",
			},
			"schedule_interval": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "How often the source is scanned, for example `24h`. At least `1m`. Leave it out to scan only when someone starts a run. A new interval retires the old schedule and starts another.",
			},
			"schedule_enabled": rschema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Set it to false to pause the schedule. Defaults to true.",
			},
			"schedule_id": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Id of the schedule that this resource keeps for the source.",
			},
			"schedule_name": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Name of that schedule. trstctl never frees the name of a retired schedule, so the provider adds a suffix of its own.",
			},
		},
	}
}

func (r *discoverySourceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

const intervalHelp = "Use a whole number of seconds of at least 1m, for example 24h."

func parseInterval(v string) (time.Duration, bool) {
	d, err := time.ParseDuration(v)
	return d, err == nil && d >= minScheduleInterval && d%time.Second == 0
}

// ValidateConfig refuses at plan time what the API would refuse at apply time.
func (r *discoverySourceResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg discoverySourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !cfg.Name.IsUnknown() && !cfg.Name.IsNull() && strings.TrimSpace(cfg.Name.ValueString()) == "" {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Invalid name", "The name must not be empty.")
	}
	if !cfg.Kind.IsUnknown() && !cfg.Kind.IsNull() && !discoverySourceKinds[cfg.Kind.ValueString()] {
		resp.Diagnostics.AddAttributeError(path.Root("kind"), "Invalid kind", fmt.Sprintf("%q is no kind of source that you can declare.", cfg.Kind.ValueString()))
	}
	if !cfg.ConfigJSON.IsUnknown() && !cfg.ConfigJSON.IsNull() {
		if problem := checkConfigObject(cfg.ConfigJSON.ValueString()); problem != "" {
			resp.Diagnostics.AddAttributeError(path.Root("config_json"), "Invalid settings", problem)
		}
	}
	if !cfg.ScheduleInterval.IsUnknown() && !cfg.ScheduleInterval.IsNull() {
		if _, ok := parseInterval(cfg.ScheduleInterval.ValueString()); !ok {
			resp.Diagnostics.AddAttributeError(path.Root("schedule_interval"), "Invalid interval", intervalHelp)
		}
	}
}

// ModifyPlan tells the plan which schedule the source has afterwards: none when
// there is no interval, the same one while the interval stays, a new one otherwise.
func (r *discoverySourceResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() {
		return
	}
	var plan, state discoverySourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if !req.State.Raw.IsNull() {
		resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	}
	if resp.Diagnostics.HasError() || plan.ScheduleInterval.IsUnknown() {
		return
	}
	switch {
	case plan.ScheduleInterval.IsNull():
		plan.ScheduleID, plan.ScheduleName = types.StringNull(), types.StringNull()
	case !state.ScheduleID.IsNull() && sameInterval(plan.ScheduleInterval, state.ScheduleInterval):
		plan.ScheduleID, plan.ScheduleName = state.ScheduleID, state.ScheduleName
	default:
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("schedule_id"), plan.ScheduleID)...)
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("schedule_name"), plan.ScheduleName)...)
}

func (m *discoverySourceModel) source() DiscoverySource {
	cfg := m.ConfigJSON.ValueString()
	if cfg == "" {
		cfg = "{}"
	}
	return DiscoverySource{Kind: m.Kind.ValueString(), Name: strings.TrimSpace(m.Name.ValueString()), Config: json.RawMessage(cfg)}
}

func sourceSettings(s DiscoverySource) json.RawMessage {
	if len(s.Config) == 0 {
		return json.RawMessage(`{}`)
	}
	return s.Config
}

// newScheduleName is a name that no earlier schedule of the source used.
func newScheduleName(source string) (string, error) {
	id, err := uuid.GenerateUUID()
	if err != nil {
		return "", err
	}
	return source + " (Terraform " + id[:8] + ")", nil
}

// startSchedule creates the schedule that the plan asks for.
func (r *discoverySourceResource) startSchedule(ctx context.Context, plan *discoverySourceModel) error {
	interval, ok := parseInterval(plan.ScheduleInterval.ValueString())
	if !ok {
		return errors.New("schedule_interval must be a whole number of seconds of at least 1m")
	}
	name, err := newScheduleName(plan.Name.ValueString())
	if err != nil {
		return err
	}
	key, err := newCallKey("discovery-schedule", "create", name)
	if err != nil {
		return err
	}
	got, err := r.client.CreateDiscoverySchedule(ctx, DiscoverySchedule{
		SourceID: plan.ID.ValueString(), Name: name, IntervalSeconds: int64(interval / time.Second), Enabled: plan.ScheduleEnabled.ValueBool(),
	}, key)
	if err != nil {
		return err
	}
	plan.ScheduleID, plan.ScheduleName = types.StringValue(got.ID), types.StringValue(name)
	return nil
}

func (r *discoverySourceResource) stopSchedule(ctx context.Context, id string) error {
	err := r.client.RetireDiscoverySchedule(ctx, id, stableIdempotencyKey("discovery-schedule", "retire", id))
	if maybeNotFound(err) {
		return nil
	}
	return err
}

func (r *discoverySourceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan discoverySourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The API answers a create that equals a saved source with that source, so a create
	// must not meet one that somebody else set up.
	same, err := r.client.FindDiscoverySources(ctx, strings.TrimSpace(plan.Name.ValueString()))
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl discovery source", err.Error())
		return
	}
	if left, err := r.leftByDestroy(ctx, plan.source(), same); err != nil {
		resp.Diagnostics.AddError("Create trstctl discovery source", err.Error())
		return
	} else if len(same) > 0 && !left {
		resp.Diagnostics.AddError("Create trstctl discovery source", fmt.Sprintf("A source named %q exists already. Import it, or choose another name.", plan.Name.ValueString()))
		return
	}
	key, err := newCallKey("discovery-source", "create", plan.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl discovery source", err.Error())
		return
	}
	got, err := r.client.SaveDiscoverySource(ctx, plan.source(), key)
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl discovery source", err.Error())
		return
	}
	plan.ID = types.StringValue(got.ID)
	plan.ScheduleID, plan.ScheduleName = types.StringNull(), types.StringNull()
	var schedErr error
	if !plan.ScheduleInterval.IsNull() {
		schedErr = r.startSchedule(ctx, &plan)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, sourceDigestKey, digestValue(sourceSettings(got)))...)
	if schedErr != nil {
		resp.Diagnostics.AddError("Create the schedule of trstctl discovery source", "The source exists. "+schedErr.Error())
	}
}

// leftByDestroy is true when the only source with this name is what a destroy of the same
// configuration leaves: the same kind and settings, and no schedule. A create takes it back.
func (r *discoverySourceResource) leftByDestroy(ctx context.Context, want DiscoverySource, same []DiscoverySource) (bool, error) {
	if len(same) != 1 || same[0].Kind != want.Kind || !sameJSON(sourceSettings(same[0]), sourceSettings(want)) {
		return false, nil
	}
	sched, err := r.client.ActiveScheduleOf(ctx, same[0].ID)
	return err == nil && sched == nil, err
}

func (r *discoverySourceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state discoverySourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	known, diags := req.Private.GetKey(ctx, sourceDigestKey)
	resp.Diagnostics.Append(diags...)
	got, err := r.client.GetDiscoverySource(ctx, state.ID.ValueString())
	if err != nil {
		if maybeNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read trstctl discovery source", err.Error())
		return
	}
	settings := sourceSettings(got)
	changed := !specUnchanged(state.ConfigJSON, known, settings)
	if changed {
		state.ConfigJSON = types.StringValue(compactJSON(settings))
	}
	state.Name, state.Kind = types.StringValue(got.Name), types.StringValue(got.Kind)
	if err := r.readSchedule(ctx, &state); err != nil {
		resp.Diagnostics.AddError("Read the schedule of trstctl discovery source", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	if changed || known == nil {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, sourceDigestKey, digestValue(settings))...)
	}
}

// readSchedule copies the schedule of the source. A schedule that was retired
// outside Terraform shows as no schedule.
func (r *discoverySourceResource) readSchedule(ctx context.Context, state *discoverySourceModel) error {
	if state.ScheduleID.IsNull() || state.ScheduleID.IsUnknown() {
		return nil
	}
	sched, err := r.client.GetDiscoverySchedule(ctx, state.ScheduleID.ValueString())
	if err != nil && !maybeNotFound(err) {
		return err
	}
	if err != nil || sched.RetiredAt != "" {
		state.ScheduleID, state.ScheduleName, state.ScheduleInterval = types.StringNull(), types.StringNull(), types.StringNull()
		return nil
	}
	want := time.Duration(sched.IntervalSeconds) * time.Second
	if have, perr := time.ParseDuration(state.ScheduleInterval.ValueString()); perr != nil || have != want {
		state.ScheduleInterval = types.StringValue(want.String())
	}
	state.ScheduleEnabled = types.BoolValue(sched.Enabled)
	state.ScheduleName = types.StringValue(sched.Name)
	return nil
}

func (r *discoverySourceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state discoverySourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	plan.ID = state.ID
	plan.ScheduleID, plan.ScheduleName = state.ScheduleID, state.ScheduleName
	if !plan.Name.Equal(state.Name) || !sameJSON([]byte(plan.ConfigJSON.ValueString()), []byte(state.ConfigJSON.ValueString())) {
		key, err := newCallKey("discovery-source", "update", state.ID.ValueString())
		if err != nil {
			resp.Diagnostics.AddError("Update trstctl discovery source", err.Error())
			return
		}
		changed := plan.source()
		changed.ID = state.ID.ValueString()
		got, err := r.client.SaveDiscoverySource(ctx, changed, key)
		if err != nil {
			resp.Diagnostics.AddError("Update trstctl discovery source", err.Error())
			return
		}
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, sourceDigestKey, digestValue(sourceSettings(got)))...)
	}
	if err := r.changeSchedule(ctx, &plan, state); err != nil {
		resp.Diagnostics.AddError("Update the schedule of trstctl discovery source", err.Error())
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

// changeSchedule brings the schedule to the plan: retired when the interval is
// gone, replaced when it changed, paused or resumed when only its switch changed.
func (r *discoverySourceResource) changeSchedule(ctx context.Context, plan *discoverySourceModel, state discoverySourceModel) error {
	hadSchedule := !state.ScheduleID.IsNull()
	switch {
	case plan.ScheduleInterval.IsNull():
		plan.ScheduleID, plan.ScheduleName = types.StringNull(), types.StringNull()
		if hadSchedule {
			return r.stopSchedule(ctx, state.ScheduleID.ValueString())
		}
	case !hadSchedule:
		return r.startSchedule(ctx, plan)
	case !sameInterval(plan.ScheduleInterval, state.ScheduleInterval):
		if err := r.stopSchedule(ctx, state.ScheduleID.ValueString()); err != nil {
			return err
		}
		return r.startSchedule(ctx, plan)
	case !plan.ScheduleEnabled.Equal(state.ScheduleEnabled):
		key, err := newCallKey("discovery-schedule", "switch", state.ScheduleID.ValueString())
		if err != nil {
			return err
		}
		return r.client.SetDiscoveryScheduleRunning(ctx, state.ScheduleID.ValueString(), plan.ScheduleEnabled.ValueBool(), key)
	}
	return nil
}

func sameInterval(a, b types.String) bool {
	da, errA := time.ParseDuration(a.ValueString())
	db, errB := time.ParseDuration(b.ValueString())
	return errA == nil && errB == nil && da == db
}

func (r *discoverySourceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state discoverySourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !state.ScheduleID.IsNull() {
		if err := r.stopSchedule(ctx, state.ScheduleID.ValueString()); err != nil {
			resp.Diagnostics.AddError("Retire the schedule of trstctl discovery source", err.Error())
			return
		}
	}
	resp.Diagnostics.AddWarning("The discovery source "+state.Name.ValueString()+" stays in trstctl",
		"trstctl cannot delete a source. Its schedule is retired, so it is no longer scanned by itself, and its findings stay.")
}

// ImportState takes the id or the name of the source. It also takes over the
// source's schedule when it has exactly one that is still active.
func (r *discoverySourceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if !isUUID(id) {
		found, err := r.client.FindDiscoverySources(ctx, id)
		if err != nil {
			resp.Diagnostics.AddError("Import trstctl discovery source", err.Error())
			return
		}
		if len(found) != 1 {
			resp.Diagnostics.AddError("Import trstctl discovery source", fmt.Sprintf("Found %d sources named %q; import by id instead.", len(found), id))
			return
		}
		id = found[0].ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
	sched, err := r.client.ActiveScheduleOf(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError("Import the schedule of trstctl discovery source", err.Error())
		return
	}
	if sched != nil {
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("schedule_id"), sched.ID)...)
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("schedule_interval"), (time.Duration(sched.IntervalSeconds) * time.Second).String())...)
	}
}
