// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/hashicorp/terraform-plugin-framework/path"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ resource.Resource                = (*profileResource)(nil)
	_ resource.ResourceWithConfigure   = (*profileResource)(nil)
	_ resource.ResourceWithImportState = (*profileResource)(nil)
)

// specDigestKey names the private state that holds the digest of the spec the
// server returned at the last apply, so a server that adds defaults to a spec
// does not show as drift.
const specDigestKey = "spec_digest"

type profileResource struct {
	client *Client
}

type profileResourceModel struct {
	ID             types.String `tfsdk:"id"`
	Name           types.String `tfsdk:"name"`
	SpecJSON       types.String `tfsdk:"spec_json"`
	Version        types.Int64  `tfsdk:"version"`
	Active         types.Bool   `tfsdk:"active"`
	CreatedBy      types.String `tfsdk:"created_by"`
	IdempotencyKey types.String `tfsdk:"idempotency_key"`
}

func NewProfileResource() resource.Resource {
	return &profileResource{}
}

func (r *profileResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_profile"
}

func (r *profileResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "Certificate profile version managed through `POST /api/v1/profiles`.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "trstctl profile-version id.",
			},
			"name": rschema.StringAttribute{
				Required:            true,
				MarkdownDescription: "Profile name.",
			},
			"spec_json": rschema.StringAttribute{
				Required:            true,
				PlanModifiers:       []planmodifier.String{keepEquivalentJSON()},
				MarkdownDescription: "Profile specification JSON. trstctl validates the domain shape server-side. When someone saves another version outside Terraform, `plan` shows this attribute as the active spec and `apply` saves a new version with the configured spec.",
			},
			"version": rschema.Int64Attribute{
				Computed:            true,
				MarkdownDescription: "Profile version created by trstctl.",
			},
			"active": rschema.BoolAttribute{
				Computed:            true,
				MarkdownDescription: "Whether this version is the active profile version.",
			},
			"created_by": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Authenticated principal recorded by trstctl.",
			},
			"idempotency_key": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				PlanModifiers:       []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
				MarkdownDescription: "Stable seed for mutation idempotency. When omitted, the provider derives one from the resource identity and desired JSON.",
			},
		},
	}
}

func (r *profileResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (r *profileResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan profileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	created, seed, err := r.apply(ctx, plan, "create", 0)
	if err != nil {
		resp.Diagnostics.AddError("Create trstctl profile", err.Error())
		return
	}
	plan.apply(created, seed)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, specDigestKey, digestValue(created.Spec))...)
}

// Read reports the active version of the profile, whoever made it. The spec
// stays as written unless the active spec differs from what the last apply
// saw, so a version made in the console or the CLI shows as a plan difference.
func (r *profileResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state profileResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	known, diags := req.Private.GetKey(ctx, specDigestKey)
	resp.Diagnostics.Append(diags...)
	got, changed, err := r.refresh(ctx, &state, known)
	if err != nil {
		if maybeNotFound(err) {
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError("Read trstctl profile", err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
	if changed || known == nil {
		resp.Diagnostics.Append(resp.Private.SetKey(ctx, specDigestKey, digestValue(got.Spec))...)
	}
}

// refresh copies the active version into state. changed is true when the
// active spec is not the one the state describes.
func (r *profileResource) refresh(ctx context.Context, state *profileResourceModel, knownDigest []byte) (Profile, bool, error) {
	name := optionalString(state.Name)
	if name == "" {
		return Profile{}, false, &Error{StatusCode: http.StatusNotFound, Detail: "profile has no name"}
	}
	got, err := r.client.GetActiveProfile(ctx, name)
	if err != nil {
		return Profile{}, false, err
	}
	changed := !specUnchanged(state.SpecJSON, knownDigest, got.Spec)
	if changed {
		state.SpecJSON = types.StringValue(compactJSON(got.Spec))
	}
	state.ID = types.StringValue(got.ID)
	state.Name = types.StringValue(got.Name)
	state.Version = types.Int64Value(got.Version)
	state.Active = types.BoolValue(got.Active)
	state.CreatedBy = types.StringValue(got.CreatedBy)
	return got, changed, nil
}

func (r *profileResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state profileResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	created, seed, err := r.apply(ctx, plan, "update", state.Version.ValueInt64())
	if err != nil {
		resp.Diagnostics.AddError("Update trstctl profile", err.Error())
		return
	}
	plan.apply(created, seed)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
	resp.Diagnostics.Append(resp.Private.SetKey(ctx, specDigestKey, digestValue(created.Spec))...)
}

func (r *profileResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Profile versions are immutable in trstctl",
		"Destroy removes the Terraform state binding only; trstctl keeps the event-sourced profile version for audit/replay.",
	)
	resp.State.RemoveResource(ctx)
}

// ImportState takes the profile name. The next refresh reads the active
// version.
func (r *profileResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
}

// apply saves the desired spec as a new version, unless the active version
// already has it. expectedActive is the version being edited, or zero for a new
// profile.
func (r *profileResource) apply(ctx context.Context, plan profileResourceModel, operation string, expectedActive int64) (Profile, string, error) {
	if r.client == nil {
		return Profile{}, "", fmt.Errorf("provider is not configured")
	}
	name, err := requiredString(plan.Name, "name")
	if err != nil {
		return Profile{}, "", err
	}
	spec, err := parseRawJSON(plan.SpecJSON.ValueString())
	if err != nil {
		return Profile{}, "", err
	}
	seed := idempotencySeed(plan.IdempotencyKey, "profile", name)
	if active, err := r.client.GetActiveProfile(ctx, name); err == nil && sameJSON(active.Spec, spec) {
		return active, seed, nil
	}
	key := stableIdempotencyKey(seed, "profile", operation, name, string(spec), strconv.FormatInt(expectedActive, 10))
	created, pending, err := r.client.CreateProfile(ctx, name, spec, expectedActive, key)
	if err != nil || pending == nil {
		return created, seed, err
	}
	if r.client.approvalWait <= 0 {
		return Profile{}, seed, &Error{StatusCode: http.StatusForbidden, Detail: "approval_required:profile request_id=" + pending.ApprovalID}
	}
	if err := r.client.WaitProfileApproval(ctx, pending.ApprovalID); err != nil {
		return Profile{}, seed, err
	}
	created, err = r.client.GetActiveProfile(ctx, name)
	return created, seed, err
}

func (m *profileResourceModel) apply(p Profile, seed string) {
	m.ID = types.StringValue(p.ID)
	m.Name = types.StringValue(p.Name)
	m.Version = types.Int64Value(p.Version)
	m.Active = types.BoolValue(p.Active)
	m.CreatedBy = types.StringValue(p.CreatedBy)
	m.IdempotencyKey = types.StringValue(seed)
}
