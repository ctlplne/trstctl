// SPDX-License-Identifier: MPL-2.0

package terraformprovider

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	rschema "github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

const defaultPKITTLSeconds int64 = 3600

var (
	_ resource.Resource              = (*pkiCertificateResource)(nil)
	_ resource.ResourceWithConfigure = (*pkiCertificateResource)(nil)
)

type pkiCertificateResource struct {
	client *Client
}

type pkiCertificateResourceModel struct {
	ID             types.String `tfsdk:"id"`
	CommonName     types.String `tfsdk:"common_name"`
	CSRPEM         types.String `tfsdk:"csr_pem"`
	Role           types.String `tfsdk:"role"`
	OwnerID        types.String `tfsdk:"owner_id"`
	ServerSideKey  types.Bool   `tfsdk:"server_side_key"`
	CertificateID  types.String `tfsdk:"certificate_id"`
	TTLSeconds     types.Int64  `tfsdk:"ttl_seconds"`
	ReissueNonce   types.String `tfsdk:"reissue_nonce"`
	Serial         types.String `tfsdk:"serial"`
	CertificatePEM types.String `tfsdk:"certificate_pem"`
	PrivateKeyPEM  types.String `tfsdk:"private_key_pem"`
	IdempotencyKey types.String `tfsdk:"idempotency_key"`
}

func NewPKICertificateResource() resource.Resource {
	return &pkiCertificateResource{}
}

func (r *pkiCertificateResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_pki_certificate"
}

func (r *pkiCertificateResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = rschema.Schema{
		MarkdownDescription: "Short-lived certificate issued through `POST /api/v1/secrets/pki`. You make the key, for example with the `tls` provider, and send only the signing request. A certificate that was revoked or has ended is issued again.",
		Attributes: map[string]rschema.Attribute{
			"id": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Issued certificate serial.",
			},
			"common_name": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Certificate common name. Set it only with `server_side_key`; otherwise the request names it.",
			},
			"csr_pem": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "PEM certificate signing request for a key that stays with you.",
			},
			"role": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The certificate rule to issue under.",
			},
			"owner_id": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "The owner that answers for the certificate. Needs `owners:write`.",
			},
			"server_side_key": rschema.BoolAttribute{
				Optional:            true,
				MarkdownDescription: "Deprecated: let the control plane make the key. It must allow server-side key generation.",
			},
			"certificate_id": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The certificate in the inventory.",
			},
			"ttl_seconds": rschema.Int64Attribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Requested certificate TTL in seconds. Defaults to 3600.",
			},
			"reissue_nonce": rschema.StringAttribute{
				Optional:            true,
				MarkdownDescription: "Change this value to intentionally force a fresh idempotency identity for a reissue.",
			},
			"serial": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Issued certificate serial.",
			},
			"certificate_pem": rschema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "Issued leaf certificate PEM.",
			},
			"private_key_pem": rschema.StringAttribute{
				Computed:            true,
				Sensitive:           true,
				MarkdownDescription: "Issued private key PEM. Terraform stores sensitive values in state; protect the backend accordingly.",
			},
			"idempotency_key": rschema.StringAttribute{
				Optional:            true,
				Computed:            true,
				MarkdownDescription: "Stable seed for mutation idempotency. When omitted, the provider derives one from common name, TTL, and nonce.",
			},
		},
	}
}

func (r *pkiCertificateResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if err := configureClient(req.ProviderData, &r.client); err != nil {
		resp.Diagnostics.AddError("Invalid provider data", err.Error())
	}
}

func (r *pkiCertificateResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan pkiCertificateResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	issued, seed, ttl, err := r.issue(ctx, plan, "create")
	if err != nil {
		resp.Diagnostics.AddError("Issue trstctl PKI certificate", err.Error())
		return
	}
	plan.apply(issued, seed, ttl)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *pkiCertificateResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state pkiCertificateResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if state.Serial.IsNull() || state.Serial.IsUnknown() || state.Serial.ValueString() == "" {
		resp.State.RemoveResource(ctx)
		return
	}
	// A revoked or ended certificate is a difference: the next apply issues
	// another. State from an earlier provider has no certificate_id to read.
	if id := optionalString(state.CertificateID); id != "" && r.client != nil {
		current, err := r.client.GetCertificateState(ctx, id)
		switch {
		case maybeNotFound(err):
			resp.State.RemoveResource(ctx)
			return
		case err != nil:
			resp.Diagnostics.AddWarning("The certificate could not be checked", "Grant certs:read to the token so that a revoked certificate shows as a difference. "+err.Error())
		case current.Status == "revoked" || (current.NotAfter != nil && !time.Now().Before(*current.NotAfter)):
			resp.State.RemoveResource(ctx)
			return
		}
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *pkiCertificateResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan pkiCertificateResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	issued, seed, ttl, err := r.issue(ctx, plan, "update")
	if err != nil {
		resp.Diagnostics.AddError("Reissue trstctl PKI certificate", err.Error())
		return
	}
	plan.apply(issued, seed, ttl)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *pkiCertificateResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.Diagnostics.AddWarning(
		"Issued certificates are immutable in trstctl",
		"Destroy removes the Terraform state binding only; revocation is handled by trstctl lifecycle or incident APIs, not by deleting this issued artifact.",
	)
	resp.State.RemoveResource(ctx)
}

func (r *pkiCertificateResource) issue(ctx context.Context, plan pkiCertificateResourceModel, operation string) (PKISecret, string, int64, error) {
	if r.client == nil {
		return PKISecret{}, "", 0, fmt.Errorf("provider is not configured")
	}
	csr, commonName := optionalString(plan.CSRPEM), optionalString(plan.CommonName)
	switch {
	case plan.ServerSideKey.ValueBool() && (csr != "" || commonName == ""):
		return PKISecret{}, "", 0, fmt.Errorf("with server_side_key set common_name, and no csr_pem")
	case !plan.ServerSideKey.ValueBool() && csr == "":
		return PKISecret{}, "", 0, fmt.Errorf("set csr_pem, a signing request for a key that stays with you (the tls provider's tls_cert_request makes one); server_side_key = true asks the control plane for the key instead, which is deprecated")
	}
	ttl := defaultPKITTLSeconds
	if !plan.TTLSeconds.IsNull() && !plan.TTLSeconds.IsUnknown() {
		ttl = plan.TTLSeconds.ValueInt64()
	}
	if ttl <= 0 {
		return PKISecret{}, "", 0, fmt.Errorf("ttl_seconds must be positive")
	}
	nonce := optionalString(plan.ReissueNonce)
	seed := idempotencySeed(plan.IdempotencyKey, "pki_certificate", commonName+csr)
	var err error
	if operation == "create" {
		if seed, err = createIdempotencySeed(plan.IdempotencyKey); err != nil {
			return PKISecret{}, "", 0, err
		}
	}
	role, owner := optionalString(plan.Role), optionalString(plan.OwnerID)
	key := stableIdempotencyKey(seed, "pki_certificate", operation, commonName, strconv.FormatInt(ttl, 10), nonce, role, csr)
	issued, err := r.client.IssuePKISecret(ctx, PKIRequest{CommonName: commonName, CSRPEM: csr, Role: role, TTLSeconds: ttl}, key)
	if err != nil {
		return PKISecret{}, "", 0, err
	}
	if owner != "" {
		if err := r.client.AssignCertificateOwner(ctx, issued.ID, owner, stableIdempotencyKey(key, "owner", owner)); err != nil {
			return PKISecret{}, "", 0, fmt.Errorf("the certificate %s was issued but has no owner: %w", issued.ID, err)
		}
	}
	return issued, seed, ttl, nil
}

func (m *pkiCertificateResourceModel) apply(p PKISecret, seed string, ttl int64) {
	m.ID = types.StringValue(p.Serial)
	m.CertificateID = types.StringValue(p.ID)
	if p.CommonName != "" || m.CommonName.IsUnknown() {
		m.CommonName = types.StringValue(p.CommonName)
	}
	m.TTLSeconds = types.Int64Value(ttl)
	m.Serial = types.StringValue(p.Serial)
	m.CertificatePEM = types.StringValue(p.Certificate)
	m.PrivateKeyPEM = types.StringValue(p.PrivateKey)
	m.IdempotencyKey = types.StringValue(seed)
}
