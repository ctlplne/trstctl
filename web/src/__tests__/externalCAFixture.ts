import type { CapabilityView } from "@/lib/api";
export function externalCAUnavailableRuntime(): CapabilityView {
  const detail = "No external CA service is configured in this deployment.";
  return {
    schema_version: 2,
    contract_schema_version: 3,
    enforcement_note: "The server checks again at execution.",
    license: { tier: "community", state: "community" },
    operations: [],
    items: [
      {
        capability_id: "F4",
        name: "CA-agnostic outbound issuance",
        purpose: "Issue through configured authorities.",
        tool: "certificates",
        classification: "primary",
        console_route: "/ca-hierarchy",
        maturity: "partial_workflow",
        release_blocking: false,
        edition: "core_with_licensed_extensions",
        runtime_state: "partially_available",
        authorization_state: "full",
        dependency_state: "none",
        dependencies: [],
        stages: [{ name: "observe", completion: "complete" }],
        actions: {
          allowed: ["listIssuers"],
          scoped: [],
          denied: [],
          unavailable: [
            { operation_id: "listExternalCAs", code: "dependency_not_configured", detail },
            { operation_id: "issueExternalCA", code: "dependency_not_configured", detail },
          ],
        },
      },
    ],
  };
}
