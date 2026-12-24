// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = (*notificationChannelResource)(nil)
	_ resource.ResourceWithConfigure   = (*notificationChannelResource)(nil)
	_ resource.ResourceWithImportState = (*notificationChannelResource)(nil)
)

type notificationChannelResource struct {
	client *Client
}

type notificationChannelModel struct {
	ID            types.String `tfsdk:"id"`
	ChannelType   types.String `tfsdk:"channel_type"`
	Label         types.String `tfsdk:"label"`
	EndpointURL   types.String `tfsdk:"endpoint_url"`
	CredentialRef types.String `tfsdk:"credential_ref"`
	Enabled       types.Bool   `tfsdk:"enabled"`
}

func NewNotificationChannelResource() resource.Resource {
	return &notificationChannelResource{}
}

func (r *notificationChannelResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_notification_channel"
}

func (r *notificationChannelResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "Tenant notification channel, one per channel type, for example `slack` or `webhook`. The server never shows the endpoint again, so a changed endpoint outside Terraform is not detected; whether one is set and whether the channel is enabled are.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Channel id, the same as `channel_type`.",
			},
			"channel_type": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "Channel family, for example `slack`, `msteams`, `pagerduty` or `webhook`.",
			},
			"label": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Name shown to operators. Defaults to the channel family's name.",
			},
			"endpoint_url": rschema.StringAttribute{
				Optional:            true,
				Sensitive:           true,
				MarkdownDescription: "HTTPS address that receives notifications. Required while the channel is enabled.",
			},
			"credential_ref": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Reference to a tenant secret that signs or authorizes deliveries.",
			},
			"enabled": rschema.BoolAttribute{
				Optional:            true,
				Computed:            true,
				Default:             booldefault.StaticBool(true),
				MarkdownDescription: "Whether the channel delivers. Defaults to true.",
			},
		},
	}
}

func (r *notificationChannelResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (m *notificationChannelModel) channel() NotificationChannel {
	return NotificationChannel{
		ID: m.ChannelType.ValueString(), ChannelType: m.ChannelType.ValueString(), Label: optionalString(m.Label),
		EndpointURL: optionalString(m.EndpointURL), CredentialRef: optionalString(m.CredentialRef), Enabled: m.Enabled.ValueBool(),
	}
}

func (r *notificationChannelResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan notificationChannelModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	key, err := newCallKey("notification-channel", "create", plan.ChannelType.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl notification channel", err.Error())
		return
	}
	got, err := r.client.CreateNotificationChannel(ctx, plan.channel(), key)
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl notification channel", err.Error())
		return
	}
	plan.ID = types.StringValue(got.ID)
	plan.Label = types.StringValue(got.Label)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *notificationChannelResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state notificationChannelModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.client.GetNotificationChannel(ctx, state.ID.ValueString())
	if err != nil && !maybeNotFound(err) {
		resp.Diagnostics.AddError("Read trstctl notification channel", err.Error())
		return
	}
	if err != nil || got.Source != "tenant" {
		resp.State.RemoveResource(ctx)
		return
	}
	state.ID = types.StringValue(got.ID)
	state.ChannelType = types.StringValue(got.ChannelType)
	state.Label = types.StringValue(got.Label)
	state.Enabled = types.BoolValue(got.Enabled)
	if !got.EndpointConfigured {
		state.EndpointURL = types.StringNull()
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *notificationChannelResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state notificationChannelModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	key, err := newCallKey("notification-channel", "update", plan.ChannelType.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Update trstctl notification channel", err.Error())
		return
	}
	got, err := r.client.UpdateNotificationChannel(ctx, plan.channel(), key)
	if err != nil {
		resp.Diagnostics.AddError("Update trstctl notification channel", err.Error())
		return
	}
	plan.ID = types.StringValue(got.ID)
	plan.Label = types.StringValue(got.Label)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *notificationChannelResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state notificationChannelModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	key, err := newCallKey("notification-channel", "delete", id)
	if err == nil {
		err = r.client.DeleteNotificationChannel(ctx, id, key)
	}
	if err != nil && !maybeNotFound(err) {
		resp.Diagnostics.AddError("Delete trstctl notification channel", err.Error())
	}
}

// ImportState reads the channel on the next refresh; the endpoint cannot be
// read back, so set it in configuration and apply once.
func (r *notificationChannelResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}
