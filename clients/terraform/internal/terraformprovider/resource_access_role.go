// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = (*accessRoleResource)(nil)
	_ resource.ResourceWithConfigure   = (*accessRoleResource)(nil)
	_ resource.ResourceWithImportState = (*accessRoleResource)(nil)
)

type accessRoleResource struct {
	client *Client
}

type accessRoleModel struct {
	ID          types.String `tfsdk:"id"`
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Permissions types.Set    `tfsdk:"permissions"`
}

func NewAccessRoleResource() resource.Resource {
	return &accessRoleResource{}
}

func (r *accessRoleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_access_role"
}

func (r *accessRoleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "Tenant custom role: a named set of permissions. The token that applies it must hold every permission it grants.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Role name.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
				MarkdownDescription: "Role name.",
			},
			"description": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "What the role is for, up to 512 characters.",
			},
			"permissions": rschema.SetAttribute{
				Required:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Permissions the role grants, for example `certificates:read`.",
			},
		},
	}
}

func (r *accessRoleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (m *accessRoleModel) role(ctx context.Context) (AccessRole, diagList) {
	var perms []string
	diags := m.Permissions.ElementsAs(ctx, &perms, false)
	sort.Strings(perms)
	return AccessRole{Name: m.Name.ValueString(), Description: optionalString(m.Description), Permissions: perms}, diags
}

func (r *accessRoleResource) define(ctx context.Context, plan accessRoleModel) (accessRoleModel, diagList) {
	role, diags := plan.role(ctx)
	if diags.HasError() {
		return plan, diags
	}
	key, err := newCallKey("access-role", "define", role.Name)
	if err == nil {
		_, err = r.client.DefineAccessRole(ctx, role, key)
	}
	if err != nil {
		diags.AddError("Define trstctl access role", err.Error())
		return plan, diags
	}
	plan.ID = plan.Name
	return plan, diags
}

func (r *accessRoleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan accessRoleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, diags := r.define(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
	}
}

func (r *accessRoleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state accessRoleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.client.GetCustomRole(ctx, state.ID.ValueString())
	if err != nil {
		if maybeNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read trstctl access role", err.Error())
		return
	}
	state.Name = types.StringValue(got.Name)
	state.Description = nullIfEmpty(got.Description)
	perms, diags := types.SetValueFrom(ctx, types.StringType, got.Permissions)
	resp.Diagnostics.Append(diags...)
	state.Permissions = perms
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *accessRoleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan accessRoleModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	out, diags := r.define(ctx, plan)
	resp.Diagnostics.Append(diags...)
	if !resp.Diagnostics.HasError() {
		resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
	}
}

func (r *accessRoleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state accessRoleModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := state.ID.ValueString()
	key, err := newCallKey("access-role", "delete", name)
	if err == nil {
		err = r.client.DeleteAccessRole(ctx, name, key)
	}
	if err != nil && !maybeNotFound(err) {
		resp.Diagnostics.AddError("Delete trstctl access role", err.Error())
	}
}

func (r *accessRoleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID)...)
}
