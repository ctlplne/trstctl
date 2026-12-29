// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	dschema "github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSourceWithConfigure      = (*certificateAuthorityDataSource)(nil)
	_ datasource.DataSourceWithConfigure      = (*agentDataSource)(nil)
	_ datasource.DataSourceWithConfigure      = (*deploymentTargetDataSource)(nil)
	_ datasource.DataSourceWithConfigure      = (*endpointCertificateDataSource)(nil)
	_ datasource.DataSourceWithValidateConfig = (*endpointCertificateDataSource)(nil)
)

func computedString(desc string) dschema.StringAttribute {
	return dschema.StringAttribute{Computed: true, MarkdownDescription: desc}
}

// exactlyOne is the error for a lookup by name that found none or several.
func exactlyOne(what, name string, n int) error {
	return fmt.Errorf("found %d %s named %q, expected exactly one", n, what, name)
}

type certificateAuthorityDataSource struct{ client *Client }

type certificateAuthorityModel struct {
	Name   types.String `tfsdk:"name"`
	Source types.String `tfsdk:"source"`
	ID     types.String `tfsdk:"id"`
}

func NewCertificateAuthorityDataSource() datasource.DataSource {
	return &certificateAuthorityDataSource{}
}

func (d *certificateAuthorityDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_certificate_authority"
}

func (d *certificateAuthorityDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Finds a certificate authority that a site can name: the built-in CA, a CA created in trstctl or a registered external CA. The token needs `certs:request`.",
		Attributes: map[string]dschema.Attribute{
			"name":   dschema.StringAttribute{Required: true, MarkdownDescription: "Exact name of the CA, as the console shows it."},
			"source": computedString("`platform`, `private` or `external`. Use it as `issuer_source` of a site."),
			"id":     computedString("Id of the CA. Use it as `issuer_id` of a site."),
		},
	}
}

func (d *certificateAuthorityDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &d.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (d *certificateAuthorityDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg certificateAuthorityModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	found, err := d.client.FindIssuers(ctx, cfg.Name.ValueString())
	if err == nil && len(found) != 1 {
		err = exactlyOne("certificate authorities", cfg.Name.ValueString(), len(found))
	}
	if err != nil {
		resp.Diagnostics.AddError("Find trstctl certificate authority", err.Error())
		return
	}
	cfg.Source, cfg.ID = types.StringValue(found[0].Source), types.StringValue(found[0].ID)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

type agentDataSource struct{ client *Client }

type agentModel struct {
	Name   types.String `tfsdk:"name"`
	ID     types.String `tfsdk:"id"`
	Status types.String `tfsdk:"status"`
}

func NewAgentDataSource() datasource.DataSource {
	return &agentDataSource{}
}

func (d *agentDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_agent"
}

func (d *agentDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Finds an enrolled agent by name, so a destination can name the host it installs on. The token needs `agents:read`.",
		Attributes: map[string]dschema.Attribute{
			"name":   dschema.StringAttribute{Required: true, MarkdownDescription: "Exact name that you gave the agent."},
			"id":     computedString("Id of the agent. Use it as `required_agent_id` in the settings of a destination."),
			"status": computedString("State of the agent, for example `active`."),
		},
	}
}

func (d *agentDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &d.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (d *agentDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg agentModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	found, err := d.client.FindAgents(ctx, cfg.Name.ValueString())
	if err == nil && len(found) != 1 {
		err = exactlyOne("agents", cfg.Name.ValueString(), len(found))
	}
	if err != nil {
		resp.Diagnostics.AddError("Find trstctl agent", err.Error())
		return
	}
	cfg.ID, cfg.Status = types.StringValue(found[0].ID), types.StringValue(found[0].Status)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

type deploymentTargetDataSource struct{ client *Client }

type deploymentTargetDataModel struct {
	Name       types.String `tfsdk:"name"`
	ID         types.String `tfsdk:"id"`
	Connector  types.String `tfsdk:"connector"`
	ConfigJSON types.String `tfsdk:"config_json"`
	Enabled    types.Bool   `tfsdk:"enabled"`
}

func NewDeploymentTargetDataSource() datasource.DataSource {
	return &deploymentTargetDataSource{}
}

func (d *deploymentTargetDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_deployment_target"
}

func (d *deploymentTargetDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "Finds a destination that something else created, by name, so a site can use its `id`. The token needs `connectors:read`.",
		Attributes: map[string]dschema.Attribute{
			"name":        dschema.StringAttribute{Required: true, MarkdownDescription: "Exact name of the destination."},
			"id":          computedString("Id of the destination. Use it as `target_id` of a site."),
			"connector":   computedString("Connector type."),
			"config_json": computedString("Settings of the connector as JSON."),
			"enabled":     dschema.BoolAttribute{Computed: true, MarkdownDescription: "Whether trstctl may deploy to the destination."},
		},
	}
}

func (d *deploymentTargetDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &d.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (d *deploymentTargetDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg deploymentTargetDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	found, err := d.client.FindDeploymentTargets(ctx, cfg.Name.ValueString())
	if err == nil && len(found) != 1 {
		err = exactlyOne("destinations", cfg.Name.ValueString(), len(found))
	}
	if err != nil {
		resp.Diagnostics.AddError("Find trstctl deployment target", err.Error())
		return
	}
	t := found[0]
	cfg.ID, cfg.Connector, cfg.Enabled = types.StringValue(t.ID), types.StringValue(t.Connector), types.BoolValue(t.Enabled)
	cfg.ConfigJSON = types.StringValue(compactJSON(settingsOf(t)))
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}

type endpointCertificateDataSource struct{ client *Client }

type endpointCertificateModel struct {
	Name            types.String `tfsdk:"name"`
	EndpointID      types.String `tfsdk:"endpoint_id"`
	Serial          types.String `tfsdk:"serial"`
	NotAfter        types.String `tfsdk:"not_after"`
	Issuer          types.String `tfsdk:"issuer"`
	Status          types.String `tfsdk:"status"`
	InventoryState  types.String `tfsdk:"inventory_state"`
	Placement       types.String `tfsdk:"placement"`
	ServedMatchesIt types.Bool   `tfsdk:"served_matches_current"`
}

func NewEndpointCertificateDataSource() datasource.DataSource {
	return &endpointCertificateDataSource{}
}

func (d *endpointCertificateDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_endpoint_certificate"
}

func (d *endpointCertificateDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = dschema.Schema{
		MarkdownDescription: "The certificate that a site serves now: serial, end and issuer. It never returns a key. Name the site with `endpoint_id` or `name`. The token needs `identities:read`.",
		Attributes: map[string]dschema.Attribute{
			"endpoint_id":            dschema.StringAttribute{Optional: true, Computed: true, MarkdownDescription: "Id of the site (`trstctl_endpoint`). Set this or `name`."},
			"name":                   dschema.StringAttribute{Optional: true, Computed: true, MarkdownDescription: "Name of the site. It must belong to exactly one site that is in service."},
			"serial":                 computedString("Serial number of the current certificate, in hexadecimal. Empty until the first certificate is issued."),
			"not_after":              computedString("End of the current certificate, in RFC 3339 form."),
			"issuer":                 computedString("Name of the CA that signed the certificate."),
			"status":                 computedString("State of the identity in trstctl."),
			"inventory_state":        computedString("How far the certificate got: `issued`, `delivered`, `served` and so on."),
			"placement":              computedString("`on_server` when the host presents this certificate, `waiting` when it still presents an older one."),
			"served_matches_current": dschema.BoolAttribute{Computed: true, MarkdownDescription: "Whether the last check of the host saw the current certificate."},
		},
	}
}

func (d *endpointCertificateDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &d.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (d *endpointCertificateDataSource) ValidateConfig(ctx context.Context, req datasource.ValidateConfigRequest, resp *datasource.ValidateConfigResponse) {
	var id, name types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("endpoint_id"), &id)...)
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("name"), &name)...)
	if id.IsNull() && name.IsNull() {
		resp.Diagnostics.AddError("Name the site", "Set endpoint_id or name.")
	}
}

func (d *endpointCertificateDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var cfg endpointCertificateModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	id := cfg.EndpointID.ValueString()
	if id == "" {
		found, err := d.client.FindEndpoints(ctx, cfg.Name.ValueString())
		if err == nil && len(found) != 1 {
			err = exactlyOne("sites in service", cfg.Name.ValueString(), len(found))
		}
		if err != nil {
			resp.Diagnostics.AddError("Find trstctl site", err.Error())
			return
		}
		id = found[0].ID
	}
	view, err := d.client.GetEndpoint(ctx, id)
	if err != nil {
		resp.Diagnostics.AddError("Read the certificate of the trstctl site", err.Error())
		return
	}
	cfg.EndpointID, cfg.Name = types.StringValue(id), types.StringValue(view.Identity.Name)
	cfg.Serial, cfg.Issuer = types.StringValue(view.Certificate.Serial), types.StringValue(view.Issuer.CertificateIssuer)
	cfg.NotAfter = types.StringValue("")
	if view.Certificate.NotAfter != nil {
		cfg.NotAfter = types.StringValue(view.Certificate.NotAfter.UTC().Format(time.RFC3339))
	}
	cfg.Status, cfg.InventoryState = types.StringValue(view.Identity.Status), types.StringValue(view.InventoryState)
	cfg.Placement = types.StringValue(view.Certificate.Placement)
	cfg.ServedMatchesIt = types.BoolValue(view.Served != nil && view.Served.MatchesCurrent)
	resp.Diagnostics.Append(resp.State.Set(ctx, &cfg)...)
}
