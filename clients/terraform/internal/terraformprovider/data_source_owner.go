// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSource              = (*ownerDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*ownerDataSource)(nil)
)

type ownerDataSource struct {
	client *Client
}

type ownerDataSourceModel struct {
	ID              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Kind            types.String `tfsdk:"kind"`
	Email           types.String `tfsdk:"email"`
	ApplicationID   types.String `tfsdk:"application_id"`
	Service         types.String `tfsdk:"service"`
	BusinessUnit    types.String `tfsdk:"business_unit"`
	Environment     types.String `tfsdk:"environment"`
	EscalationChain types.List   `tfsdk:"escalation_chain"`
}

func NewOwnerDataSource() datasource.DataSource {
	return &ownerDataSource{}
}

func (d *ownerDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_owner"
}

func (d *ownerDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	computed := func(desc string) dschema.StringAttribute {
		return dschema.StringAttribute{Computed: true, MarkdownDescription: desc}
	}
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Finds an owner by name, so certificates and secrets can use its `id`. Fails when no owner or more than one owner has the name; set `kind` to tell two apart.",
		Attributes: map[string]dschema.Attribute{
			"name":             dschema.StringAttribute{Required: true, MarkdownDescription: "Exact owner name."},
			"kind":             dschema.StringAttribute{Optional: true, Computed: true, MarkdownDescription: "Owner kind. Set it to choose between owners with the same name."},
			"id":               computed("Owner id."),
			"email":            computed("Contact address."),
			"application_id":   computed("Application."),
			"service":          computed("Service."),
			"business_unit":    computed("Business unit."),
			"environment":      computed("Environment."),
			"escalation_chain": dschema.ListAttribute{Computed: true, ElementType: types.StringType, MarkdownDescription: "Escalation chain."},
		},
	}
}

func (d *ownerDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &d.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (d *ownerDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg ownerDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	name := cfg.Name.ValueString()
	found, err := d.client.FindOwners(ctx, name, optionalString(cfg.Kind))
	if err != nil {
		resp.Diagnostics.AddError("Read trstctl owner", err.Error())
		return
	}
	if len(found) != 1 {
		resp.Diagnostics.AddError("Find trstctl owner", fmt.Sprintf("Found %d owners named %q; expected exactly one. Create it, or set kind to choose one.", len(found), name))
		return
	}
	model := ownerResourceModel{}
	resp.Diagnostics.Append(model.setFromOwner(ctx, found[0])...)
	out := ownerDataSourceModel{
		ID: model.ID, Name: model.Name, Kind: model.Kind, Email: model.Email, ApplicationID: model.ApplicationID,
		Service: model.Service, BusinessUnit: model.BusinessUnit, Environment: model.Environment, EscalationChain: model.EscalationChain,
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
}
