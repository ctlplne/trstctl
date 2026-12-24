// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSource              = (*profileDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*profileDataSource)(nil)
)

type profileDataSource struct {
	client *Client
}

type profileDataSourceModel struct {
	ID       types.String `tfsdk:"id"`
	Name     types.String `tfsdk:"name"`
	Version  types.Int64  `tfsdk:"version"`
	SpecJSON types.String `tfsdk:"spec_json"`
}

func NewProfileDataSource() datasource.DataSource {
	return &profileDataSource{}
}

func (d *profileDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_profile"
}

func (d *profileDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Reads the active version of a certificate profile by name.",
		Attributes: map[string]dschema.Attribute{
			"name":      dschema.StringAttribute{Required: true, MarkdownDescription: "Profile name."},
			"id":        dschema.StringAttribute{Computed: true, MarkdownDescription: "Id of the active version."},
			"version":   dschema.Int64Attribute{Computed: true, MarkdownDescription: "Active version."},
			"spec_json": dschema.StringAttribute{Computed: true, MarkdownDescription: "Active specification as JSON."},
		},
	}
}

func (d *profileDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &d.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (d *profileDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg profileDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	got, err := d.client.GetActiveProfile(ctx, cfg.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Read trstctl profile", err.Error())
		return
	}
	out := profileDataSourceModel{ID: types.StringValue(got.ID), Name: cfg.Name, Version: types.Int64Value(got.Version), SpecJSON: types.StringValue(compactJSON(got.Spec))}
	resp.Diagnostics.Append(resp.State.Set(ctx, &out)...)
}
