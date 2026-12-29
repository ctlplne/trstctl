// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                   = (*routingPolicyResource)(nil)
	_ resource.ResourceWithConfigure      = (*routingPolicyResource)(nil)
	_ resource.ResourceWithImportState    = (*routingPolicyResource)(nil)
	_ resource.ResourceWithValidateConfig = (*routingPolicyResource)(nil)
)

type routingPolicyResource struct {
	client *Client
}

type routingPolicyModel struct {
	ID                 types.String `tfsdk:"id"`
	Name               types.String `tfsdk:"name"`
	ScopeKind          types.String `tfsdk:"scope_kind"`
	ScopeRef           types.String `tfsdk:"scope_ref"`
	DefaultChannels    types.Set    `tfsdk:"default_channels"`
	ChannelsBySeverity types.Map    `tfsdk:"channels_by_severity"`
	OwnerRef           types.String `tfsdk:"owner_ref"`
	OwnerEmail         types.String `tfsdk:"owner_email"`
	DigestInterval     types.Int64  `tfsdk:"digest_interval_seconds"`
	DigestTimezone     types.String `tfsdk:"digest_timezone"`
}

func NewNotificationRoutingPolicyResource() resource.Resource {
	return &routingPolicyResource{}
}

func (r *routingPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_notification_routing_policy"
}

var (
	severities  = []string{"low", "informational", "warning", "critical"}
	scopeKinds  = []string{"manual", "global", "workspace", "owner", "asset"}
	workspaces  = []string{"certificate-lifecycle", "machine-workload-trust", "secrets-access", "software-trust", "trust-operations"}
	channelsSet = types.SetType{ElemType: types.StringType}
)

func (r *routingPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "A route for warnings: which channels hear of the alerts of one scope. The channels must exist and be enabled (`trstctl_notification_channel`).",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Policy id.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Policy name, at most 120 characters. It is unique in the tenant.",
			},
			"scope_kind": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "What the policy covers: `global`, `workspace`, `owner`, `asset` or `manual`. The most specific policy wins. Defaults to `manual`.",
			},
			"scope_ref": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Which one of the scope: a workspace name, `owner/<owner id>` or `<kind>/<id>` for an asset. Not for `global` and `manual`.",
			},
			"default_channels": rschema.SetAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Channels that hear of every alert of the scope, for example `[\"slack\"]`. Use the `id` of a `trstctl_notification_channel`.",
			},
			"channels_by_severity": rschema.MapAttribute{
				Optional:            true,
				ElementType:         channelsSet,
				MarkdownDescription: "Channels per severity (`low`, `informational`, `warning`, `critical`), in addition to the default channels.",
			},
			"owner_ref": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Reference of the owner that the policy speaks for.",
			},
			"owner_email": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Email address of the owner, one token without spaces.",
			},
			"digest_interval_seconds": rschema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(86400),
				MarkdownDescription: "Seconds between digests, from 3600 to 604800. Defaults to 86400.",
			},
			"digest_timezone": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString("UTC"),
				MarkdownDescription: "Time zone of the digest, for example `Europe/Berlin`. Defaults to `UTC`.",
			},
		},
	}
}

func (r *routingPolicyResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

// canonicalChannel is the form in which trstctl keeps a channel id.
func canonicalChannel(raw string) string {
	id := strings.ToLower(strings.TrimSpace(raw))
	switch strings.NewReplacer(" ", "", "-", "", "_", "").Replace(id) {
	case "teams", "microsoftteams", "msftteams", "msteams":
		return "msteams"
	}
	return id
}

func canonicalSeverity(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "info" || s == "" {
		return "informational"
	}
	return s
}

// channelList reads a set of channel ids in canonical, sorted form. A value that
// is not known yet at plan time is left out.
func channelList(ctx context.Context, set types.Set) ([]string, diagList) {
	if set.IsNull() || set.IsUnknown() {
		return nil, nil
	}
	var raw []types.String
	diags := set.ElementsAs(ctx, &raw, false)
	out := make([]string, 0, len(raw))
	for _, c := range raw {
		if c.IsUnknown() || c.IsNull() {
			continue
		}
		if id := canonicalChannel(c.ValueString()); id != "" && !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out, diags
}

// severityLists reads the channels per severity in canonical form.
func severityLists(ctx context.Context, m types.Map) (map[string][]string, diagList) {
	if m.IsNull() || m.IsUnknown() {
		return nil, nil
	}
	var raw map[string]types.Set
	diags := m.ElementsAs(ctx, &raw, false)
	out := make(map[string][]string, len(raw))
	for sev, set := range raw {
		list, d := channelList(ctx, set)
		diags.Append(d...)
		if len(list) > 0 {
			out[canonicalSeverity(sev)] = list
		}
	}
	return out, diags
}

// ValidateConfig refuses at plan time what the API would refuse at apply time.
func (r *routingPolicyResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg routingPolicyModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	bad := func(attr, detail string) {
		resp.Diagnostics.AddAttributeError(path.Root(attr), "Invalid "+strings.ReplaceAll(attr, "_", " "), detail)
	}
	known := func(v types.String) bool { return !v.IsNull() && !v.IsUnknown() }
	if known(cfg.Name) {
		if n := strings.TrimSpace(cfg.Name.ValueString()); n == "" || len(n) > 120 {
			bad("name", "The name takes 1 to 120 characters.")
		}
	}
	r.validateScope(cfg, bad)
	if known(cfg.OwnerEmail) && strings.ContainsAny(cfg.OwnerEmail.ValueString(), " \t\r\n") {
		bad("owner_email", "Use one address without spaces.")
	}
	if !cfg.DigestInterval.IsNull() && !cfg.DigestInterval.IsUnknown() {
		if v := cfg.DigestInterval.ValueInt64(); v < 3600 || v > 604800 {
			bad("digest_interval_seconds", "Use a number from 3600 to 604800.")
		}
	}
	if known(cfg.DigestTimezone) {
		if _, err := time.LoadLocation(cfg.DigestTimezone.ValueString()); err != nil {
			bad("digest_timezone", "Use the name of a time zone, for example Europe/Berlin.")
		}
	}
	r.validateChannels(ctx, cfg, bad, resp)
}

func (r *routingPolicyResource) validateScope(cfg routingPolicyModel, bad func(string, string)) {
	if cfg.ScopeKind.IsUnknown() || cfg.ScopeRef.IsUnknown() {
		return
	}
	kind := cfg.ScopeKind.ValueString()
	if cfg.ScopeKind.IsNull() {
		kind = "manual"
	}
	ref := cfg.ScopeRef.ValueString()
	switch {
	case !slices.Contains(scopeKinds, kind):
		bad("scope_kind", "Use manual, global, workspace, owner or asset.")
	case (kind == "manual" || kind == "global") && ref != "":
		bad("scope_ref", "A manual or global policy has no scope_ref.")
	case kind == "workspace" && !slices.Contains(workspaces, ref):
		bad("scope_ref", "Use one of "+strings.Join(workspaces, ", ")+".")
	case kind == "owner" && !strings.HasPrefix(ref, "owner/"):
		bad("scope_ref", "Use owner/<owner id>.")
	case kind == "asset" && (!strings.Contains(ref, "/") || strings.HasSuffix(ref, "/")):
		bad("scope_ref", "Use <kind>/<id>.")
	}
}

func (r *routingPolicyResource) validateChannels(ctx context.Context, cfg routingPolicyModel, bad func(string, string), resp *resource.ValidateConfigResponse) {
	if cfg.DefaultChannels.IsUnknown() || cfg.ChannelsBySeverity.IsUnknown() {
		return
	}
	defaults, diags := channelList(ctx, cfg.DefaultChannels)
	resp.Diagnostics.Append(diags...)
	var raw map[string]types.Set
	resp.Diagnostics.Append(cfg.ChannelsBySeverity.ElementsAs(ctx, &raw, false)...)
	for sev := range raw {
		if !slices.Contains(severities, canonicalSeverity(sev)) {
			bad("channels_by_severity", "The severity "+sev+" is unknown. Use low, informational, warning or critical.")
		}
	}
	bySeverity, diags := severityLists(ctx, cfg.ChannelsBySeverity)
	resp.Diagnostics.Append(diags...)
	if len(defaults) == 0 && len(bySeverity) == 0 && !hasUnknownElements(raw) && !hasUnknownElements(map[string]types.Set{"": cfg.DefaultChannels}) {
		bad("default_channels", "Name at least one channel, in default_channels or channels_by_severity.")
	}
}

func hasUnknownElements(m map[string]types.Set) bool {
	for _, s := range m {
		if s.IsUnknown() {
			return true
		}
		for _, e := range s.Elements() {
			if e.IsUnknown() {
				return true
			}
		}
	}
	return false
}

func (m *routingPolicyModel) policy(ctx context.Context) (RoutingPolicy, diagList) {
	defaults, diags := channelList(ctx, m.DefaultChannels)
	bySeverity, d := severityLists(ctx, m.ChannelsBySeverity)
	diags.Append(d...)
	return RoutingPolicy{
		Name: strings.TrimSpace(m.Name.ValueString()), ScopeKind: optionalString(m.ScopeKind), ScopeRef: optionalString(m.ScopeRef),
		DefaultChannels: defaults, ChannelsBySeverity: bySeverity, OwnerRef: optionalString(m.OwnerRef), OwnerEmail: optionalString(m.OwnerEmail),
		DigestInterval: m.DigestInterval.ValueInt64(), DigestTimezone: m.DigestTimezone.ValueString(),
	}, diags
}

// setFrom copies what the server holds. Channels stay as written when they
// mean what the server holds: it lowercases ids and names the Teams channel msteams.
func (m *routingPolicyModel) setFrom(ctx context.Context, p RoutingPolicy) diagList {
	m.ID, m.Name = types.StringValue(p.ID), types.StringValue(p.Name)
	m.ScopeKind, m.ScopeRef = types.StringValue(p.ScopeKind), nullIfEmpty(p.ScopeRef)
	m.OwnerRef, m.OwnerEmail = nullIfEmpty(p.OwnerRef), nullIfEmpty(p.OwnerEmail)
	m.DigestInterval, m.DigestTimezone = types.Int64Value(p.DigestInterval), types.StringValue(p.DigestTimezone)
	var diags diagList
	mine, d := channelList(ctx, m.DefaultChannels)
	diags.Append(d...)
	if !slices.Equal(mine, sortedCopy(p.DefaultChannels)) || m.DefaultChannels.IsNull() && len(p.DefaultChannels) > 0 {
		m.DefaultChannels, d = stringSet(ctx, p.DefaultChannels)
		diags.Append(d...)
	}
	have, d := severityLists(ctx, m.ChannelsBySeverity)
	diags.Append(d...)
	if !sameSeverityLists(have, p.ChannelsBySeverity) {
		m.ChannelsBySeverity, d = severityMap(ctx, p.ChannelsBySeverity)
		diags.Append(d...)
	}
	return diags
}

func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

func sameSeverityLists(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for sev, list := range b {
		if !slices.Equal(a[canonicalSeverity(sev)], sortedCopy(list)) {
			return false
		}
	}
	return true
}

func stringSet(ctx context.Context, in []string) (types.Set, diagList) {
	if len(in) == 0 {
		return types.SetNull(types.StringType), nil
	}
	return types.SetValueFrom(ctx, types.StringType, in)
}

func severityMap(ctx context.Context, in map[string][]string) (types.Map, diagList) {
	if len(in) == 0 {
		return types.MapNull(channelsSet), nil
	}
	var diags diagList
	elems := make(map[string]attr.Value, len(in))
	for sev, list := range in {
		set, d := types.SetValueFrom(ctx, types.StringType, list)
		diags.Append(d...)
		elems[sev] = set
	}
	m, d := types.MapValue(channelsSet, elems)
	diags.Append(d...)
	return m, diags
}

// review asks trstctl, before anything is saved, whether every channel is ready.
func (r *routingPolicyResource) review(ctx context.Context, p RoutingPolicy) error {
	preview, err := r.client.PreviewRoutingPolicy(ctx, p)
	if err != nil {
		return err
	}
	if !preview.Ready {
		return fmt.Errorf("%s", strings.Join(preview.Blockers, " "))
	}
	return nil
}

func (r *routingPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan routingPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, diags := plan.policy(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	key, err := newCallKey("routing-policy", "create", policy.Name)
	if err == nil {
		if err = r.review(ctx, policy); err == nil {
			var got RoutingPolicy
			if got, err = r.client.CreateRoutingPolicy(ctx, policy, key); err == nil {
				plan.ID, plan.ScopeKind = types.StringValue(got.ID), types.StringValue(got.ScopeKind)
				resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
				return
			}
		}
	}
	resp.Diagnostics.AddError("Create trstctl notification routing policy", err.Error())
}

func (r *routingPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state routingPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.client.GetRoutingPolicy(ctx, state.ID.ValueString())
	if err != nil {
		if maybeNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read trstctl notification routing policy", err.Error())
		return
	}
	resp.Diagnostics.Append(state.setFrom(ctx, got)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *routingPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state routingPolicyModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	policy, diags := plan.policy(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	key, err := newCallKey("routing-policy", "update", state.ID.ValueString())
	if err == nil {
		if err = r.review(ctx, policy); err == nil {
			var got RoutingPolicy
			if got, err = r.client.UpdateRoutingPolicy(ctx, state.ID.ValueString(), policy, key); err == nil {
				plan.ID, plan.ScopeKind = state.ID, types.StringValue(got.ScopeKind)
				resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
				return
			}
		}
	}
	resp.Diagnostics.AddError("Update trstctl notification routing policy", err.Error())
}

func (r *routingPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state routingPolicyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	key, err := newCallKey("routing-policy", "delete", id)
	if err == nil {
		err = r.client.DeleteRoutingPolicy(ctx, id, key)
	}
	if err != nil && !maybeNotFound(err) {
		resp.Diagnostics.AddError("Delete trstctl notification routing policy", err.Error())
	}
}

// ImportState takes the id or the name of the policy.
func (r *routingPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if !isUUID(id) {
		found, err := r.client.FindRoutingPolicies(ctx, id)
		if err != nil {
			resp.Diagnostics.AddError("Import trstctl notification routing policy", err.Error())
			return
		}
		if len(found) != 1 {
			resp.Diagnostics.AddError("Import trstctl notification routing policy", fmt.Sprintf("Found %d policies named %q; import by id instead.", len(found), id))
			return
		}
		id = found[0].ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}
