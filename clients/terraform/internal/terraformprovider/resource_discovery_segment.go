// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64default"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                   = (*discoverySegmentResource)(nil)
	_ resource.ResourceWithConfigure      = (*discoverySegmentResource)(nil)
	_ resource.ResourceWithImportState    = (*discoverySegmentResource)(nil)
	_ resource.ResourceWithValidateConfig = (*discoverySegmentResource)(nil)
)

// defaultStalenessHours is what the API records when no age is given.
const defaultStalenessHours = 168

type discoverySegmentResource struct {
	client *Client
}

type discoverySegmentModel struct {
	ID              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Ranges          types.List   `tfsdk:"ranges"`
	StalenessHours  types.Int64  `tfsdk:"staleness_hours"`
	Excluded        types.Bool   `tfsdk:"excluded"`
	ExclusionReason types.String `tfsdk:"exclusion_reason"`
}

func NewDiscoverySegmentResource() resource.Resource {
	return &discoverySegmentResource{}
}

func (r *discoverySegmentResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_discovery_segment"
}

func (r *discoverySegmentResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "A part of your network that discovery sources scan, declared by name. " +
			"trstctl has no way to delete a segment: destroying this resource leaves it in place.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Segment id.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "Segment name. Sources name the segment by it, and it is unique in the tenant.",
			},
			"ranges": rschema.ListAttribute{
				Required:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "The addresses of the segment, for example `10.0.0.0/24`.",
			},
			"staleness_hours": rschema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				Default:             int64default.StaticInt64(defaultStalenessHours),
				MarkdownDescription: "How old the last sweep may be before the segment counts as not swept, from 1 to 8760. Defaults to 168.",
			},
			"excluded": rschema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(false),
				MarkdownDescription: "Set it to true to leave the segment out of discovery on purpose. Give the reason.",
			},
			"exclusion_reason": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(""),
				MarkdownDescription: "Why the segment is left out. Required when `excluded` is true.",
			},
		},
	}
}

func (r *discoverySegmentResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

// ValidateConfig refuses at plan time what the API would refuse or rewrite at apply time.
func (r *discoverySegmentResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var cfg discoverySegmentModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	trimmed := func(v types.String) bool {
		return v.IsUnknown() || v.IsNull() || v.ValueString() == strings.TrimSpace(v.ValueString())
	}
	if !trimmed(cfg.Name) || (!cfg.Name.IsUnknown() && cfg.Name.ValueString() == "") {
		resp.Diagnostics.AddAttributeError(path.Root("name"), "Invalid name", "The name must not be empty or start or end with a space.")
	}
	if !trimmed(cfg.ExclusionReason) {
		resp.Diagnostics.AddAttributeError(path.Root("exclusion_reason"), "Invalid reason", "The reason must not start or end with a space.")
	}
	if !cfg.Ranges.IsUnknown() && !cfg.Ranges.IsNull() {
		if len(cfg.Ranges.Elements()) == 0 {
			resp.Diagnostics.AddAttributeError(path.Root("ranges"), "Invalid ranges", "Declare at least one range.")
		}
		for _, element := range cfg.Ranges.Elements() {
			if v, ok := element.(types.String); ok && (!trimmed(v) || (!v.IsUnknown() && v.ValueString() == "")) {
				resp.Diagnostics.AddAttributeError(path.Root("ranges"), "Invalid ranges", "A range must not be empty or start or end with a space.")
			}
		}
	}
	if h := cfg.StalenessHours; !h.IsUnknown() && !h.IsNull() && (h.ValueInt64() < 1 || h.ValueInt64() > 8760) {
		resp.Diagnostics.AddAttributeError(path.Root("staleness_hours"), "Invalid age", "Use 1 to 8760 hours.")
	}
	if cfg.Excluded.ValueBool() && !cfg.ExclusionReason.IsUnknown() && cfg.ExclusionReason.ValueString() == "" {
		resp.Diagnostics.AddAttributeError(path.Root("exclusion_reason"), "Missing reason", "Say why the segment is left out.")
	}
}

// save declares the segment, or changes the one with this name, and takes the answer into m.
func (r *discoverySegmentResource) save(ctx context.Context, m *discoverySegmentModel, action string) error {
	var ranges []string
	if diags := m.Ranges.ElementsAs(ctx, &ranges, false); diags.HasError() {
		return fmt.Errorf("ranges must be a list of strings")
	}
	key, err := newCallKey("discovery-segment", action, m.Name.ValueString())
	if err != nil {
		return err
	}
	got, err := r.client.SaveDiscoverySegment(ctx, DiscoverySegment{
		Name: m.Name.ValueString(), Ranges: ranges, StalenessHours: m.StalenessHours.ValueInt64(),
		Excluded: m.Excluded.ValueBool(), ExclusionReason: m.ExclusionReason.ValueString(),
	}, key)
	if err != nil {
		return err
	}
	m.ID = types.StringValue(got.ID)
	return nil
}

func (r *discoverySegmentResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan discoverySegmentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// The API changes a segment that has the name, so a create must not meet one that
	// somebody else declared. One with the same settings is what a destroy leaves.
	same, found, err := r.client.FindDiscoverySegment(ctx, func(s DiscoverySegment) bool { return s.Name == plan.Name.ValueString() })
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl discovery segment", err.Error())
		return
	}
	if found {
		var ranges []string
		resp.Diagnostics.Append(plan.Ranges.ElementsAs(ctx, &ranges, false)...)
		if !slices.Equal(ranges, same.Ranges) || same.StalenessHours != plan.StalenessHours.ValueInt64() ||
			same.Excluded != plan.Excluded.ValueBool() || same.ExclusionReason != plan.ExclusionReason.ValueString() {
			resp.Diagnostics.AddError("Create trstctl discovery segment",
				fmt.Sprintf("A segment named %q exists already with other settings. Import it, or choose another name.", same.Name))
			return
		}
	}
	if err := r.save(ctx, &plan, "create"); err != nil {
		resp.Diagnostics.AddError("Create trstctl discovery segment", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *discoverySegmentResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state discoverySegmentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, found, err := r.client.FindDiscoverySegment(ctx, func(s DiscoverySegment) bool { return s.ID == state.ID.ValueString() })
	if err != nil {
		resp.Diagnostics.AddError("Read trstctl discovery segment", err.Error())
		return
	}
	if !found {
		resp.State.RemoveResource(ctx)
		return
	}
	ranges, diags := types.ListValueFrom(ctx, types.StringType, got.Ranges)
	resp.Diagnostics.Append(diags...)
	state.Name, state.Ranges = types.StringValue(got.Name), ranges
	state.StalenessHours, state.Excluded = types.Int64Value(got.StalenessHours), types.BoolValue(got.Excluded)
	state.ExclusionReason = types.StringValue(got.ExclusionReason)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *discoverySegmentResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan discoverySegmentModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if err := r.save(ctx, &plan, "update"); err != nil {
		resp.Diagnostics.AddError("Update trstctl discovery segment", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *discoverySegmentResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state discoverySegmentModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	resp.Diagnostics.AddWarning("The discovery segment "+state.Name.ValueString()+" stays in trstctl",
		"trstctl cannot delete a segment. To stop discovery from scanning it, set excluded to true before you destroy it.")
}

// ImportState takes the id or the name of the segment.
func (r *discoverySegmentResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	got, found, err := r.client.FindDiscoverySegment(ctx, func(s DiscoverySegment) bool { return s.ID == req.ID || s.Name == req.ID })
	if err != nil || !found {
		detail := fmt.Sprintf("No segment has the id or name %q.", req.ID)
		if err != nil {
			detail = err.Error()
		}
		resp.Diagnostics.AddError("Import trstctl discovery segment", detail)
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), got.ID)...)
}
