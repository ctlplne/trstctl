// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = (*ownerResource)(nil)
	_ resource.ResourceWithConfigure   = (*ownerResource)(nil)
	_ resource.ResourceWithImportState = (*ownerResource)(nil)
)

type ownerResource struct {
	client *Client
}

type ownerResourceModel struct {
	ID              types.String `tfsdk:"id"`
	Kind            types.String `tfsdk:"kind"`
	Name            types.String `tfsdk:"name"`
	Email           types.String `tfsdk:"email"`
	ApplicationID   types.String `tfsdk:"application_id"`
	Service         types.String `tfsdk:"service"`
	BusinessUnit    types.String `tfsdk:"business_unit"`
	Environment     types.String `tfsdk:"environment"`
	EscalationChain types.List   `tfsdk:"escalation_chain"`
}

func NewOwnerResource() resource.Resource {
	return &ownerResource{}
}

func (r *ownerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_owner"
}

func (r *ownerResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	optional := func(desc string) rschema.StringAttribute {
		return rschema.StringAttribute{Optional: true, MarkdownDescription: desc}
	}
	resp.Schema = rschema.Schema{
		MarkdownDescription: "Owner of certificates and secrets. Use its `id` wherever a resource asks for an owner. Deleting an owner that still owns identities fails until they move to another owner.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Owner id.",
			},
			"kind": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "One of `user`, `team`, `workload`, `service` or `vendor`.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Owner name.",
			},
			"email":          optional("Contact address for expiry notices."),
			"application_id": optional("Application the owner is responsible for."),
			"service":        optional("Service the owner is responsible for."),
			"business_unit":  optional("Business unit."),
			"environment":    optional("Environment, for example `production`."),
			"escalation_chain": rschema.ListAttribute{
				Optional:            true,
				ElementType:         types.StringType,
				MarkdownDescription: "Who to tell next, in order, when this owner does not answer.",
			},
		},
	}
}

func (r *ownerResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (r *ownerResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan ownerResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, diags := plan.owner(ctx)
	resp.Diagnostics.Append(diags...)
	key, err := newCallKey("owner", "create", body.Name)
	if err != nil || resp.Diagnostics.HasError() {
		if err != nil {
			resp.Diagnostics.AddError("Create trstctl owner", err.Error())
		}
		return
	}
	created, err := r.client.CreateOwner(ctx, body, key)
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl owner", err.Error())
		return
	}
	plan.ID = types.StringValue(created.ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ownerResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state ownerResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := r.client.GetOwner(ctx, state.ID.ValueString())
	if err != nil {
		if maybeNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read trstctl owner", err.Error())
		return
	}
	resp.Diagnostics.Append(state.setFromOwner(ctx, got)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *ownerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state ownerResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body, diags := plan.owner(ctx)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	key, err := newCallKey("owner", "update", id)
	if err == nil {
		_, err = r.client.UpdateOwner(ctx, id, body, key)
	}
	if err != nil {
		resp.Diagnostics.AddError("Update trstctl owner", err.Error())
		return
	}
	plan.ID = state.ID
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *ownerResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state ownerResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := state.ID.ValueString()
	key, err := newCallKey("owner", "delete", id)
	if err == nil {
		err = r.client.DeleteOwner(ctx, id, key)
	}
	if keptForHistory(err) {
		resp.Diagnostics.AddWarning("The owner "+state.Name.ValueString()+" stays in trstctl",
			"Its sites are closed, and their history names it. Terraform forgets the owner; import it by its name to manage it again.")
		return
	}
	if err != nil && !maybeNotFound(err) {
		resp.Diagnostics.AddError("Delete trstctl owner", err.Error())
	}
}

// keptForHistory is true when trstctl keeps an owner only because closed identities name it.
func keptForHistory(err error) bool {
	var refused *Error
	return errors.As(err, &refused) && refused.Code == "owner_has_identities" && refused.OpenIdentities != nil && *refused.OpenIdentities == 0
}

func (r *ownerResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id := req.ID
	if !isUUID(id) {
		found, err := r.client.FindOwners(ctx, id, "")
		if err != nil {
			resp.Diagnostics.AddError("Import trstctl owner", err.Error())
			return
		}
		if len(found) != 1 {
			resp.Diagnostics.AddError("Import trstctl owner", fmt.Sprintf("Found %d owners named %q; import by id instead.", len(found), id))
			return
		}
		id = found[0].ID
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id)...)
}

func (m *ownerResourceModel) owner(ctx context.Context) (Owner, diagList) {
	var chain []string
	var diags diagList
	if !m.EscalationChain.IsNull() && !m.EscalationChain.IsUnknown() {
		diags = m.EscalationChain.ElementsAs(ctx, &chain, false)
	}
	return Owner{
		Kind: m.Kind.ValueString(), Name: m.Name.ValueString(), Email: optionalString(m.Email),
		ApplicationID: optionalString(m.ApplicationID), Service: optionalString(m.Service),
		BusinessUnit: optionalString(m.BusinessUnit), Environment: optionalString(m.Environment),
		EscalationChain: chain,
	}, diags
}

func (m *ownerResourceModel) setFromOwner(ctx context.Context, o Owner) diagList {
	m.ID = types.StringValue(o.ID)
	m.Kind = types.StringValue(o.Kind)
	m.Name = types.StringValue(o.Name)
	m.Email = nullIfEmpty(o.Email)
	m.ApplicationID = nullIfEmpty(o.ApplicationID)
	m.Service = nullIfEmpty(o.Service)
	m.BusinessUnit = nullIfEmpty(o.BusinessUnit)
	m.Environment = nullIfEmpty(o.Environment)
	if len(o.EscalationChain) == 0 {
		m.EscalationChain = types.ListNull(types.StringType)
		return nil
	}
	list, diags := types.ListValueFrom(ctx, types.StringType, o.EscalationChain)
	m.EscalationChain = list
	return diags
}
