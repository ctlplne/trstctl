import * as fs from "node:fs";
import * as pulumi from "@pulumi/pulumi";
import { Kind, ResourcePlan, createRequest, deleteRequest, idempotencyKey, send, stateSafe } from "./requests.js";

const cfg = new pulumi.Config();
const endpoint = cfg.require("endpoint");
const secretValue = cfg.requireSecret("secretValue");
const plan: ResourcePlan = JSON.parse(fs.readFileSync(new URL("./trstctl.resources.json", import.meta.url), "utf8"));

const secretOutputs: pulumi.CustomResourceOptions = { additionalSecretOutputs: ["result", "secretValue"] };

class TrstctlProvider implements pulumi.dynamic.ResourceProvider {
  private bearer?: string;

  constructor(private readonly kind: Kind) {}

  async configure(request: pulumi.dynamic.ConfigureRequest): Promise<void> {
    // Resolve provider configuration in the provider process. Capturing an
    // Output and calling its private promise API cannot resolve it here.
    this.bearer = request.config.require("token");
  }

  async create(inputs: pulumi.Inputs): Promise<pulumi.dynamic.CreateResult> {
    const bearer = this.bearer;
    if (!bearer) throw new Error("trstctl provider requires configured token");
    const name = String(inputs.name);
    const request = createRequest(this.kind, plan, String(inputs.secretValue ?? ""));
    const out = await send(String(inputs.endpoint), bearer, request, idempotencyKey("create", this.kind, name, request));
    // A change held for a second approver answers with an approval id and no resource.
    // Say so, so the run can be repeated after the approval. The key stays the same.
    if (out.approval_id) {
      throw new Error(`This change waits for a second person to approve ${out.approval_id}; once it is approved, run pulumi up again.`);
    }
    // An owner is addressed by id, a secret by name.
    const id = this.kind === "owner" ? String(out.id) : name;
    return { id, outs: { ...inputs, result: stateSafe(out) } };
  }

  async delete(id: string): Promise<void> {
    const bearer = this.bearer;
    const request = deleteRequest(this.kind, id);
    if (!bearer || !request) return;
    await send(endpoint, bearer, request, idempotencyKey("delete", this.kind, id, request));
  }
}

function resource(kind: Kind, name: string, inputs: Record<string, pulumi.Input<string>>, opts?: pulumi.CustomResourceOptions) {
  return new pulumi.dynamic.Resource(new TrstctlProvider(kind), name, { endpoint, ...inputs }, { ...secretOutputs, ...opts });
}

const owner = resource("owner", "deploy-hook-owner", { name: plan.ownerName });
const profile = resource("profile", "web-server-profile", { name: plan.profileName });
const secret = resource("secret", "deploy-hook-secret", { name: plan.secretName, secretValue }, { dependsOn: owner });

export const ownerName = plan.ownerName;
export const profileName = plan.profileName;
export const secretName = plan.secretName;
export const resourceIds = [owner.id, profile.id, secret.id];
