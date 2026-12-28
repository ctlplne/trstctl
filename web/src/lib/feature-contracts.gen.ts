// Code generated from internal/featureparity/feature-map-backlog.json by
// web/scripts/gen-feature-contracts.mjs. DO NOT EDIT by hand.
// Regenerate with: npm run gen:feature-contracts

export const canonicalTools = ["discover","certificates","workloads_machines","secrets","software_trust","operations","platform_integrations"] as const;
export const capabilityMaturities = ["absent","api_cli_only","observe_only","partial_workflow","complete_vertical_slice"] as const;
export const capabilityStageNames = ["discover","understand","configure","preview","execute","observe","recover","verify","automate"] as const;
export const capabilityStageStatuses = ["complete","not_applicable","intentional_api_only","blocked","missing"] as const;
export const canonicalCapabilityIDs = ["F1","F2","F3","F42","F49","F35","F36","F17","F18","F19","F52","F4","F48","F53","F46","F47","F26","F5","F69","F70","F71","F72","F73","F74","F22","F23","F55","F54","F56","F24","F25","F30","F59","F61","F43","F44","F45","F6","F16","F57","F7","F27","F50","F51","F31","F32","F33","F34","F37","F38","F39","F63","F64","F65","F66","F67","F68","F58","F60","F28","F29","F62","F8","F9","F10","F11","F12","F13","F14","F15","F40","F41","F20","F21","F75","F76","F77","F78","F79","F80"] as const;

export type CanonicalTool = (typeof canonicalTools)[number];
export type CapabilityMaturity = (typeof capabilityMaturities)[number];
export type CapabilityStageName = (typeof capabilityStageNames)[number];
export type CapabilityStageStatus = (typeof capabilityStageStatuses)[number];
export type CanonicalCapabilityID = (typeof canonicalCapabilityIDs)[number];

export interface CapabilityStage {
  readonly status: CapabilityStageStatus;
  readonly reason?: string;
  readonly evidence?: readonly string[];
}

export interface CanonicalCapability {
  readonly featureId: CanonicalCapabilityID;
  readonly feature: string;
  readonly domain: string;
  readonly phase: string;
  readonly priority: number;
  readonly contract: {
    readonly purpose: string;
    readonly tool: CanonicalTool;
    readonly classification: "primary" | "supporting";
    readonly releaseBlocking: boolean;
    readonly consoleRoute: string;
    readonly navigationEntrypoints: readonly string[];
    readonly permissionAuthority: string;
    readonly edition: string;
    readonly dependencies: readonly string[];
    readonly sideEffects: "read_only" | "mutating" | "mixed";
    readonly secretDataHandling: string;
    readonly maturity: CapabilityMaturity;
    readonly stages: Readonly<Record<CapabilityStageName, CapabilityStage>>;
    readonly owner: string;
    readonly targetCheckpoint: string;
    readonly candidateSHA: string;
    readonly freshness: string;
  };
}

export const canonicalCapabilities = [
  {
    "featureId": "F1",
    "feature": "Certificate inventory",
    "domain": "Discovery and inventory",
    "phase": "P0",
    "priority": 1,
    "contract": {
      "purpose": "Lets an operator understand and safely use certificate inventory while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/certificates",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/certificates"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This is an evidence or inventory workflow; configuration is owned by the originating capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only workflow has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "This workflow reads tenant-scoped state and performs no product mutation."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A read-only view cannot leave an external effect that requires rollback."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/discovery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: ingestCertificate",
            "OpenAPI operationId: listCertificates",
            "OpenAPI operationId: getCertificateHealth",
            "OpenAPI operationId: getCertificate",
            "OpenAPI operationId: getCertificateByFingerprint",
            "OpenAPI operationId: getCertificateKeyAttestation",
            "CLI command: certificates ingest",
            "CLI command: certificates list",
            "CLI command: certificates health",
            "CLI command: certificates get",
            "CLI command: certificates key-attestation",
            "CLI command: certificates verify-key-attestation"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "maintain",
      "candidateSHA": "bb11df319da39d41922978c6549f039367fb062b",
      "freshness": "2026-08-27"
    }
  },
  {
    "featureId": "F2",
    "feature": "Network discovery",
    "domain": "Discovery and inventory",
    "phase": "P2",
    "priority": 44,
    "contract": {
      "purpose": "Lets an operator understand and safely use network discovery while tenant, policy, and security authority remain on the server.",
      "tool": "discover",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/discovery",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/discovery"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "internal/server/discovery_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "internal/server/discovery_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery runs retry",
            "internal/server/discovery_recovery_served_test.go",
            "web/src/pages/Discovery.tsx",
            "web/src/__tests__/discovery.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/discovery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: claimDiscoveryFinding",
            "OpenAPI operationId: createDiscoverySchedule",
            "OpenAPI operationId: createDiscoverySegment",
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: dismissDiscoveryFinding",
            "OpenAPI operationId: getADCSPosture",
            "OpenAPI operationId: getADCSTemplateDrift",
            "OpenAPI operationId: getDiscoveryCoverage",
            "OpenAPI operationId: getDiscoveryMonitoring",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: ingestADCSDatabase",
            "OpenAPI operationId: listADCSDatabases",
            "OpenAPI operationId: collectADCSDatabase",
            "OpenAPI operationId: listCertificates",
            "OpenAPI operationId: listDiscoveryFindings",
            "OpenAPI operationId: listDiscoveryCapabilities",
            "OpenAPI operationId: previewDiscoveryPlan",
            "OpenAPI operationId: preflightDiscoverySource",
            "OpenAPI operationId: listDiscoveryRuns",
            "OpenAPI operationId: listDiscoverySchedules",
            "OpenAPI operationId: listDiscoverySources",
            "OpenAPI operationId: retryDiscoveryRun",
            "OpenAPI operationId: startDiscoveryRun",
            "CLI command: discovery segments create",
            "CLI command: discovery capabilities",
            "CLI command: discovery plans preview",
            "CLI command: discovery sources create",
            "CLI command: discovery sources list",
            "CLI command: discovery sources preflight",
            "CLI command: discovery schedules create",
            "CLI command: discovery schedules list",
            "CLI command: discovery runs start",
            "CLI command: discovery runs list",
            "CLI command: discovery runs get",
            "CLI command: discovery runs retry",
            "CLI command: discovery monitoring",
            "CLI command: discovery coverage",
            "CLI command: discovery findings list",
            "CLI command: certificates list",
            "CLI command: discovery findings claim",
            "CLI command: discovery findings dismiss",
            "CLI command: adcs ca-database ingest",
            "CLI command: adcs ca-database list",
            "CLI command: adcs ca-database collect"
          ]
        }
      },
      "owner": "discovery",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F3",
    "feature": "Agent-based discovery",
    "domain": "Discovery and inventory",
    "phase": "P1",
    "priority": 20,
    "contract": {
      "purpose": "Lets an operator understand and safely use agent-based discovery while tenant, policy, and security authority remain on the server.",
      "tool": "discover",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/agents",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/agents"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Wizard.tsx",
            "web/src/pages/Agents.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewEnrollmentToken",
            "internal/projections/agents_api_test.go",
            "web/src/pages/Agents.tsx",
            "web/src/__tests__/agents.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createEnrollmentToken",
            "web/src/pages/Agents.tsx",
            "web/src/__tests__/agents.test.tsx",
            "internal/server/agentchannel_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: revokeAgentCertificate",
            "OpenAPI operationId: offboardAgent",
            "web/src/pages/Agents.tsx",
            "web/src/__tests__/agents.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/agentchannel_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listAgents",
            "OpenAPI operationId: previewEnrollmentToken",
            "OpenAPI operationId: createEnrollmentToken",
            "OpenAPI operationId: revokeAgentCertificate",
            "OpenAPI operationId: offboardAgent",
            "OpenAPI operationId: listDiscoveryFindings",
            "OpenAPI operationId: getGraph",
            "OpenAPI operationId: getAgentJobPosture",
            "CLI command: agents list",
            "CLI command: agents enroll-token-preview",
            "CLI command: agents enroll-token",
            "CLI command: agents revoke-cert",
            "CLI command: agents offboard",
            "CLI command: discovery findings list",
            "CLI command: graph nodes"
          ]
        }
      },
      "owner": "discovery",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "e3fc8229ecfcf4ba2fe7e0e0727d5f17682669b8",
      "freshness": "2026-08-27"
    }
  },
  {
    "featureId": "F42",
    "feature": "SSH credential discovery and inventory",
    "domain": "Discovery and inventory",
    "phase": "P2",
    "priority": 45,
    "contract": {
      "purpose": "Lets an operator understand and safely use ssh credential discovery and inventory while tenant, policy, and security authority remain on the server.",
      "tool": "discover",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/discovery",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/discovery"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/discovery/SourceSetup.tsx",
            "internal/server/discovery_recovery_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "internal/server/discovery_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery runs retry",
            "internal/server/discovery_recovery_served_test.go",
            "web/src/pages/Discovery.tsx",
            "web/src/__tests__/discovery.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/discovery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createDiscoverySchedule",
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: getSSHFleet",
            "OpenAPI operationId: listDiscoveryFindings",
            "OpenAPI operationId: listDiscoveryRuns",
            "OpenAPI operationId: listDiscoverySchedules",
            "OpenAPI operationId: listDiscoverySources",
            "OpenAPI operationId: startDiscoveryRun",
            "CLI command: discovery findings list",
            "CLI command: discovery runs get",
            "CLI command: discovery runs list",
            "CLI command: discovery runs start",
            "CLI command: discovery schedules create",
            "CLI command: discovery schedules list",
            "CLI command: discovery sources create",
            "CLI command: discovery sources list",
            "CLI command: ssh fleet"
          ]
        }
      },
      "owner": "discovery",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F49",
    "feature": "Agentless cloud certificate discovery",
    "domain": "Discovery and inventory",
    "phase": "P2",
    "priority": 46,
    "contract": {
      "purpose": "Lets an operator understand and safely use agentless cloud certificate discovery while tenant, policy, and security authority remain on the server.",
      "tool": "discover",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/discovery",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/discovery"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "internal/server/discovery_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "internal/server/discovery_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery runs retry",
            "internal/server/discovery_recovery_served_test.go",
            "web/src/pages/Discovery.tsx",
            "web/src/__tests__/discovery.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/discovery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: listDiscoverySources",
            "OpenAPI operationId: createDiscoverySchedule",
            "OpenAPI operationId: listDiscoverySchedules",
            "OpenAPI operationId: startDiscoveryRun",
            "OpenAPI operationId: listDiscoveryRuns",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: listDiscoveryFindings",
            "CLI command: discovery sources create",
            "CLI command: discovery sources list",
            "CLI command: discovery schedules create",
            "CLI command: discovery schedules list",
            "CLI command: discovery runs start",
            "CLI command: discovery runs list",
            "CLI command: discovery runs get",
            "CLI command: discovery findings list"
          ]
        }
      },
      "owner": "discovery",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F35",
    "feature": "Secret store discovery",
    "domain": "Discovery and inventory",
    "phase": "P2",
    "priority": 47,
    "contract": {
      "purpose": "Lets an operator understand and safely use secret store discovery while tenant, policy, and security authority remain on the server.",
      "tool": "discover",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/discovery",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/discovery"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/discovery/SourceSetup.tsx",
            "web/src/__tests__/discovery.test.tsx",
            "internal/server/discovery_recovery_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "internal/discovery/cloudsecret/vaultkv/vaultkv_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery runs retry",
            "internal/server/discovery_recovery_served_test.go",
            "web/src/pages/Discovery.tsx",
            "web/src/__tests__/discovery.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/discovery_served_test.go",
            "internal/server/secrets_sync_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: listDiscoverySources",
            "OpenAPI operationId: createDiscoverySchedule",
            "OpenAPI operationId: listDiscoverySchedules",
            "OpenAPI operationId: startDiscoveryRun",
            "OpenAPI operationId: listDiscoveryRuns",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: listDiscoveryFindings",
            "CLI command: discovery sources create",
            "CLI command: discovery sources list",
            "CLI command: discovery schedules create",
            "CLI command: discovery schedules list",
            "CLI command: discovery runs start",
            "CLI command: discovery runs list",
            "CLI command: discovery runs get",
            "CLI command: discovery findings list"
          ]
        }
      },
      "owner": "discovery",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F36",
    "feature": "API key / token inventory",
    "domain": "Discovery and inventory",
    "phase": "P2",
    "priority": 48,
    "contract": {
      "purpose": "Lets an operator understand and safely use api key / token inventory while tenant, policy, and security authority remain on the server.",
      "tool": "discover",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/discovery",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/discovery"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "web/src/__tests__/discovery.test.tsx",
            "internal/server/discovery_recovery_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "internal/api/discovery_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery runs retry",
            "internal/server/discovery_recovery_served_test.go",
            "web/src/pages/Discovery.tsx",
            "web/src/__tests__/discovery.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/discovery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: listDiscoverySources",
            "OpenAPI operationId: createDiscoverySchedule",
            "OpenAPI operationId: listDiscoverySchedules",
            "OpenAPI operationId: startDiscoveryRun",
            "OpenAPI operationId: listDiscoveryRuns",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: listDiscoveryFindings",
            "OpenAPI operationId: listAPITokens",
            "OpenAPI operationId: createAPIToken",
            "OpenAPI operationId: revokeAPIToken",
            "CLI command: discovery sources create",
            "CLI command: discovery sources list",
            "CLI command: discovery schedules create",
            "CLI command: discovery schedules list",
            "CLI command: discovery runs start",
            "CLI command: discovery runs list",
            "CLI command: discovery runs get",
            "CLI command: discovery findings list",
            "CLI command: access tokens list",
            "CLI command: access tokens create",
            "CLI command: access tokens revoke"
          ]
        }
      },
      "owner": "discovery",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F17",
    "feature": "Certificate Transparency monitoring",
    "domain": "Observability and risk",
    "phase": "P2",
    "priority": 49,
    "contract": {
      "purpose": "Lets an operator understand and safely use certificate transparency monitoring while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/discovery",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/discovery"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/components/discovery/CTMonitoringPanel.tsx",
            "web/src/pages/Discovery.tsx",
            "web/src/pages/Posture.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewDiscoveryPlan",
            "internal/api/discovery.go",
            "internal/server/ct_drift_served_test.go",
            "web/src/components/discovery/CTMonitoringPanel.tsx",
            "web/src/__tests__/ct_monitoring_surface.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/ct_drift_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "internal/api/ct_monitoring.go",
            "web/src/components/discovery/CTMonitoringPanel.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: preflightDiscoverySource",
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery sources preflight",
            "CLI command: discovery runs retry",
            "internal/server/discovery_recovery_served_test.go",
            "web/src/components/discovery/CTMonitoringPanel.tsx",
            "web/src/__tests__/ct_monitoring_surface.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/ct_drift_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: listDiscoverySources",
            "OpenAPI operationId: createDiscoverySchedule",
            "OpenAPI operationId: listDiscoverySchedules",
            "OpenAPI operationId: startDiscoveryRun",
            "OpenAPI operationId: listDiscoveryRuns",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: listDiscoveryFindings",
            "OpenAPI operationId: getCTMonitoring",
            "OpenAPI operationId: updateCTMonitoring",
            "OpenAPI operationId: previewDiscoveryPlan",
            "OpenAPI operationId: preflightDiscoverySource",
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery sources create",
            "CLI command: discovery sources list",
            "CLI command: discovery schedules create",
            "CLI command: discovery schedules list",
            "CLI command: discovery runs start",
            "CLI command: discovery runs list",
            "CLI command: discovery runs get",
            "CLI command: discovery findings list",
            "CLI command: discovery ct-monitoring get",
            "CLI command: discovery ct-monitoring update",
            "CLI command: discovery plans preview",
            "CLI command: discovery sources preflight",
            "CLI command: discovery runs retry"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "1a16099b24dbf5f3e57ed7006ad090e2dcd0dd21",
      "freshness": "2026-08-27"
    }
  },
  {
    "featureId": "F18",
    "feature": "Drift detection",
    "domain": "Observability and risk",
    "phase": "P2",
    "priority": 50,
    "contract": {
      "purpose": "Lets an operator understand and safely use drift detection while tenant, policy, and security authority remain on the server.",
      "tool": "discover",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/posture",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/posture"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Discovery.tsx",
            "web/src/pages/Posture.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewDiscoveryPlan",
            "OpenAPI operationId: preflightDiscoverySource",
            "internal/discovery/driftplan/plan.go",
            "internal/server/ct_drift_served_test.go",
            "web/src/pages/posture/DriftRecoveryWorkflow.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/ct_drift_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: retryDiscoveryRun",
            "CLI command: discovery runs retry",
            "internal/server/discovery_recovery_served_test.go",
            "web/src/pages/posture/DriftRecoveryWorkflow.tsx",
            "web/src/__tests__/posture.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/ct_drift_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: listDiscoverySources",
            "OpenAPI operationId: createDiscoverySchedule",
            "OpenAPI operationId: listDiscoverySchedules",
            "OpenAPI operationId: startDiscoveryRun",
            "OpenAPI operationId: listDiscoveryRuns",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: listDiscoveryFindings",
            "OpenAPI operationId: previewDiscoveryPlan",
            "OpenAPI operationId: preflightDiscoverySource",
            "OpenAPI operationId: retryDiscoveryRun",
            "OpenAPI operationId: getDriftRemediation",
            "OpenAPI operationId: decideDriftRemediation",
            "CLI command: discovery sources create",
            "CLI command: discovery sources list",
            "CLI command: discovery schedules create",
            "CLI command: discovery schedules list",
            "CLI command: discovery runs start",
            "CLI command: discovery runs list",
            "CLI command: discovery runs get",
            "CLI command: discovery findings list",
            "CLI command: discovery plans preview",
            "CLI command: discovery sources preflight",
            "CLI command: discovery runs retry",
            "CLI command: discovery drift-remediation",
            "CLI command: discovery drift-remediation decide"
          ]
        }
      },
      "owner": "discovery",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "4c710ece1ab63de9ac6ce3c2ab72ee993ff6c2db",
      "freshness": "2026-08-27"
    }
  },
  {
    "featureId": "F19",
    "feature": "Credential risk scoring",
    "domain": "Observability and risk",
    "phase": "P0",
    "priority": 8,
    "contract": {
      "purpose": "Lets an operator understand and safely use credential risk scoring while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/risk",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/risk"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This is an evidence or inventory workflow; configuration is owned by the originating capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only workflow has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "This workflow reads tenant-scoped state and performs no product mutation."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A read-only view cannot leave an external effect that requires rollback."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/nhi_posture_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listRiskScores",
            "OpenAPI operationId: listContextualRiskPriorities",
            "OpenAPI operationId: listNHIOverPrivilegePosture",
            "OpenAPI operationId: listNHIStalePosture",
            "OpenAPI operationId: listNHIStaticPosture",
            "OpenAPI operationId: listNHIExposurePosture",
            "CLI command: risk credentials",
            "CLI command: risk contextual-priorities",
            "CLI command: nhi posture overprivilege",
            "CLI command: nhi posture stale",
            "CLI command: nhi posture static-credentials",
            "CLI command: nhi posture exposure"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F52",
    "feature": "CBOM and cryptographic observability",
    "domain": "Observability and risk",
    "phase": "P2",
    "priority": 51,
    "contract": {
      "purpose": "Lets an operator understand and safely use cbom and cryptographic observability while tenant, policy, and security authority remain on the server.",
      "tool": "software_trust",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/posture",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/posture"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core_with_licensed_extensions",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx",
            "web/src/pages/posture/CBOMScanWorkflow.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewCBOMScan",
            "web/src/pages/posture/CBOMScanWorkflow.tsx",
            "internal/server/cbom_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/posture/CBOMScanWorkflow.tsx",
            "web/src/__tests__/accept/WIRE-03.test.tsx",
            "internal/server/cbom_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/posture/CBOMScanWorkflow.tsx",
            "web/src/__tests__/accept/WIRE-03.test.tsx",
            "internal/cbom/scan_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/cbom_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewCBOMScan",
            "OpenAPI operationId: startCBOMScan",
            "OpenAPI operationId: listCBOMAssets",
            "OpenAPI operationId: startPQCMigrationCampaign",
            "OpenAPI operationId: listPQCMigrationCampaigns",
            "OpenAPI operationId: getPQCMigrationCampaign",
            "OpenAPI operationId: updatePQCMigrationCampaign",
            "OpenAPI operationId: setPQCMigrationCampaignReadiness",
            "OpenAPI operationId: dispositionPQCMigrationFinding",
            "OpenAPI operationId: closePQCMigrationCampaign",
            "OpenAPI operationId: getPQCMigrationCampaignEvidence",
            "CLI command: cbom preview",
            "CLI command: cbom scan",
            "CLI command: cbom assets",
            "CLI command: pqc campaigns create",
            "CLI command: pqc campaigns list",
            "CLI command: pqc campaigns get",
            "CLI command: pqc campaigns update",
            "CLI command: pqc campaigns readiness",
            "CLI command: pqc campaigns disposition",
            "CLI command: pqc campaigns close",
            "CLI command: pqc campaigns evidence"
          ]
        }
      },
      "owner": "software-trust",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "9623b07fe17419064daa054b06ee32b890590a76",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F4",
    "feature": "CA-agnostic outbound issuance",
    "domain": "Issuance and CAs",
    "phase": "P0",
    "priority": 4,
    "contract": {
      "purpose": "Lets an operator understand and safely use ca-agnostic outbound issuance while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/request",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/request"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/RequestCredential.tsx",
            "web/src/__tests__/self_service.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewIssuanceRequest",
            "CLI command: issuance-requests preview",
            "internal/server/issuance_request_served_test.go",
            "web/src/pages/RequestCredential.tsx",
            "web/src/__tests__/self_service.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/self_service_issuance_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/components/IssuanceRequestsPanel.tsx",
            "web/src/__tests__/issuance_requests_panel.test.tsx",
            "internal/server/issuance_request_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/self_service_issuance_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createIssuer",
            "OpenAPI operationId: listIssuerCapabilities",
            "OpenAPI operationId: listIssuers",
            "OpenAPI operationId: getIssuer",
            "OpenAPI operationId: createIdentity",
            "OpenAPI operationId: transitionIdentity",
            "OpenAPI operationId: approveIdentityAction",
            "OpenAPI operationId: listExternalCAs",
            "OpenAPI operationId: issueExternalCA",
            "OpenAPI operationId: previewIssuanceRequest",
            "OpenAPI operationId: getKubernetesCSRSupport",
            "OpenAPI operationId: getKubernetesTrustBundleDistribution",
            "OpenAPI operationId: startKubernetesTrustRollout",
            "OpenAPI operationId: listKubernetesTrustRollouts",
            "OpenAPI operationId: getKubernetesTrustRollout",
            "OpenAPI operationId: pauseKubernetesTrustRollout",
            "OpenAPI operationId: resumeKubernetesTrustRollout",
            "CLI command: issuers create",
            "CLI command: issuers capabilities",
            "CLI command: issuers list",
            "CLI command: issuers get",
            "CLI command: identities create",
            "CLI command: identities transition",
            "CLI command: identities approve",
            "CLI command: external-cas list",
            "CLI command: external-cas issue",
            "CLI command: issuance-requests preview",
            "CLI command: kubernetes csr",
            "CLI command: kubernetes trust-bundles",
            "CLI command: kubernetes trust-rollouts start",
            "CLI command: kubernetes trust-rollouts list",
            "CLI command: kubernetes trust-rollouts get",
            "CLI command: kubernetes trust-rollouts pause",
            "CLI command: kubernetes trust-rollouts resume"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "7171340342f0f04d3c42a7faa9b3552d9930a7bf",
      "freshness": "2026-08-27"
    }
  },
  {
    "featureId": "F48",
    "feature": "Private/enterprise CA hierarchy management",
    "domain": "Issuance and CAs",
    "phase": "P2",
    "priority": 52,
    "contract": {
      "purpose": "Lets an operator understand and safely use private/enterprise ca hierarchy management while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/ca-hierarchy",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/ca-hierarchy"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/CAHierarchy.tsx",
            "web/src/pages/Migration.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewCACeremony",
            "OpenAPI operationId: previewCAAuthorityRotation",
            "internal/server/ca_hierarchy_served_test.go",
            "web/src/pages/cahierarchy/CAHierarchyCeremonyParts.tsx",
            "web/src/__tests__/ca_hierarchy.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/ca_hierarchy_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/ca_hierarchy_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/ca_hierarchy_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewCACeremony",
            "OpenAPI operationId: createCACeremony",
            "OpenAPI operationId: getCACeremony",
            "OpenAPI operationId: approveCACeremony",
            "OpenAPI operationId: listCADiscoveryInventory",
            "OpenAPI operationId: listCAAuthorities",
            "OpenAPI operationId: createRootCA",
            "OpenAPI operationId: importOfflineRootCA",
            "OpenAPI operationId: importExistingCA",
            "OpenAPI operationId: prepareExistingImportCSR",
            "OpenAPI operationId: getExistingImportCSR",
            "OpenAPI operationId: createIntermediateCA",
            "OpenAPI operationId: createOfflineIntermediateCSR",
            "OpenAPI operationId: importOfflineIntermediateCA",
            "OpenAPI operationId: issueIntermediateCAFromCSR",
            "OpenAPI operationId: issueHierarchyLeaf",
            "OpenAPI operationId: previewCAAuthorityRotation",
            "OpenAPI operationId: rotateCAAuthority",
            "OpenAPI operationId: rekeyCAAuthority",
            "OpenAPI operationId: crossSignCAAuthority",
            "OpenAPI operationId: rekeyOfflineRoot",
            "OpenAPI operationId: importOfflineRootCrossSign",
            "OpenAPI operationId: listEdgeSegmentPolicies",
            "OpenAPI operationId: putEdgeSegmentPolicy",
            "OpenAPI operationId: mintEdgeDelegation",
            "OpenAPI operationId: listEdgeDelegations",
            "OpenAPI operationId: getEdgeDelegation",
            "OpenAPI operationId: revokeEdgeDelegation",
            "OpenAPI operationId: reconcileEdgeDelegation",
            "OpenAPI operationId: startMigrationRun",
            "OpenAPI operationId: listMigrationRuns",
            "OpenAPI operationId: getMigrationRun",
            "OpenAPI operationId: pauseMigrationRun",
            "OpenAPI operationId: resumeMigrationRun",
            "OpenAPI operationId: rollbackMigrationRun",
            "CLI command: ca ceremonies preview",
            "CLI command: ca ceremonies start",
            "CLI command: ca ceremonies get",
            "CLI command: ca ceremonies approve",
            "CLI command: ca discovery list",
            "CLI command: ca authorities list",
            "CLI command: ca authorities create-root",
            "CLI command: ca authorities import-offline-root",
            "CLI command: ca authorities import-existing",
            "CLI command: ca authorities prepare-import-csr",
            "CLI command: ca authorities get-import-csr",
            "CLI command: ca authorities create-intermediate",
            "CLI command: ca authorities offline-intermediate-csr",
            "CLI command: ca authorities import-offline-intermediate",
            "CLI command: ca authorities issue-intermediate-csr",
            "CLI command: ca authorities rotate-preview",
            "CLI command: ca authorities rotate",
            "CLI command: ca authorities rekey",
            "CLI command: ca authorities issue",
            "CLI command: ca authorities cross-sign",
            "CLI command: ca authorities rekey-offline-root",
            "CLI command: ca authorities import-offline-cross-sign",
            "CLI command: edge segments list",
            "CLI command: edge segments set",
            "CLI command: edge delegations mint",
            "CLI command: edge delegations list",
            "CLI command: edge delegations show",
            "CLI command: edge delegations revoke",
            "CLI command: edge delegations reconcile",
            "CLI command: migrations start",
            "CLI command: migrations list",
            "CLI command: migrations show",
            "CLI command: migrations pause",
            "CLI command: migrations resume",
            "CLI command: migrations rollback"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "cac3bff34eb351a64d52e9cf597b0781b6096e37",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F53",
    "feature": "Certificate profiles and registration-authority model",
    "domain": "Issuance and CAs",
    "phase": "P0",
    "priority": 5,
    "contract": {
      "purpose": "Lets an operator understand and safely use certificate profiles and registration-authority model while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/profiles",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/profiles"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/projections/profile_e2e_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/projections/profile_e2e_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx",
            "internal/api/profiles.go",
            "internal/server/profile_restore_served_test.go",
            "internal/orchestrator/profile_restore_approval_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/projections/profile_e2e_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createProfile",
            "OpenAPI operationId: listProfiles",
            "OpenAPI operationId: getProfileVersion",
            "OpenAPI operationId: previewProfileRestore",
            "OpenAPI operationId: restoreProfileVersion",
            "CLI command: profiles create",
            "CLI command: profiles list",
            "CLI command: profiles get-version",
            "CLI command: profiles restore-preview",
            "CLI command: profiles restore"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "6c5542a48241327bbe498ecadaee8929bcbd4095",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F46",
    "feature": "ACME Renewal Information (ARI)",
    "domain": "Issuance and CAs",
    "phase": "P2",
    "priority": 53,
    "contract": {
      "purpose": "Lets an operator understand and safely use acme renewal information (ari) while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ARIPosturePanel.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ARIPosturePanel.tsx"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This is an evidence or inventory workflow; configuration is owned by the originating capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only workflow has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "This workflow reads tenant-scoped state and performs no product mutation."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ARIPosturePanel.tsx"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A read-only view cannot leave an external effect that requires rollback."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getACMEARIPosture",
            "CLI command: acme ari posture"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F47",
    "feature": "X.509 revocation infrastructure",
    "domain": "Issuance and CAs",
    "phase": "P1",
    "priority": 21,
    "contract": {
      "purpose": "Lets an operator understand and safely use x.509 revocation infrastructure while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/certificates",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/certificates"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/certificates/RevocationCenter.tsx",
            "web/src/__tests__/revocation_center.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewIdentityTransition",
            "internal/server/nhi_lifecycle_preview_served_test.go",
            "web/src/pages/certificates/RevocationCenter.tsx",
            "web/src/__tests__/revocation_center.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/certificates/RevocationCenter.tsx",
            "web/src/__tests__/revocation_center.test.tsx",
            "internal/server/revocation_public_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/certificates/RevocationCenter.tsx",
            "web/src/pages/Certificates.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/certificates/RevocationCenter.tsx",
            "web/src/__tests__/revocation_center.test.tsx",
            "internal/server/revocation_public_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/revocation_public_test.go",
            "internal/server/nhi_lifecycle_preview_served_test.go",
            "web/src/__tests__/revocation_center.test.tsx"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewIdentityTransition",
            "OpenAPI operationId: transitionIdentity",
            "OpenAPI operationId: searchAudit",
            "OpenAPI operationId: bulkRevokeIdentities",
            "OpenAPI operationId: bulkRevokeCertificates",
            "OpenAPI operationId: listCRLDistributions",
            "OpenAPI operationId: submitCertificateTransparency",
            "OpenAPI operationId: listRogueCertificates",
            "OpenAPI operationId: listRevocationHealth",
            "OpenAPI operationId: listRevocationCaches",
            "CLI command: identities transition",
            "CLI command: audit events",
            "CLI command: identities bulk-revoke",
            "CLI command: certificates bulk-revoke",
            "CLI command: revocation crls",
            "CLI command: revocation caches",
            "CLI command: revocation health",
            "CLI command: revocation ct-submit",
            "CLI command: revocation rogue-certificates"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "d5f43bd94681595372c8a40aee0772fffc025b4f",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F26",
    "feature": "HSM integration",
    "domain": "Issuance and CAs",
    "phase": "P2",
    "priority": 54,
    "contract": {
      "purpose": "Lets an operator understand and safely use hsm integration while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/ca-hierarchy",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/ca-hierarchy"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core_with_licensed_extensions",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "GET /api/v1/managed-keys/custody returns the configured provider, lifecycle attachment, exact blockers, and secret-free environment-variable/file-reference requirements for all six providers.",
            "ee/web/src/pages/cahierarchy/CAHierarchyCustodyParts.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "POST /api/v1/managed-keys/preview returns an effect-free plan with empty preview writes/outside effects, later execution effects, permission, blockers, and verification proof.",
            "internal/api/managedkeys_test.go",
            "web/src/__tests__/ca_hierarchy.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "ee/managedkeys/managedkeys_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "ee/managedkeys/managedkeys_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "ee/managedkeys/managedkeys_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getManagedKeyCustody",
            "OpenAPI operationId: previewManagedKeyGeneration",
            "OpenAPI operationId: generateManagedKey",
            "OpenAPI operationId: getManagedKeyOperation",
            "OpenAPI operationId: verifyManagedKeyCustody",
            "OpenAPI operationId: approveManagedKeyAction",
            "OpenAPI operationId: rotateManagedKey",
            "OpenAPI operationId: revokeManagedKey",
            "OpenAPI operationId: zeroizeManagedKey",
            "OpenAPI operationId: getEditions",
            "CLI command: managed-keys custody",
            "CLI command: managed-keys preview",
            "CLI command: managed-keys generate",
            "CLI command: managed-keys operation",
            "CLI command: managed-keys verify-custody",
            "CLI command: managed-keys approve",
            "CLI command: managed-keys rotate",
            "CLI command: managed-keys revoke",
            "CLI command: managed-keys zeroize"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "9518d3ddadab108ed0f89a33e798255decb3d5f9",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F5",
    "feature": "Built-in ACME server",
    "domain": "ACME and DNS validation",
    "phase": "P1",
    "priority": 22,
    "contract": {
      "purpose": "Lets an operator understand and safely use built-in acme server while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/server/acme_operator_plan.go",
            "internal/server/acme_operator_plan_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ACMEOperatorPanel.tsx",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/server/acme_operator_plan.go",
            "web/src/pages/protocols/ACMEOperatorPanel.tsx",
            "docs/features/acme-and-dns.md"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getACMEOperatorPlan",
            "OpenAPI operationId: activateProtocolProfile",
            "OpenAPI operationId: listACMEEABCredentials",
            "OpenAPI operationId: disableACMEEABCredential",
            "OpenAPI operationId: enableACMEEABCredential",
            "CLI command: acme readiness"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F69",
    "feature": "DNS-01 challenge automation",
    "domain": "ACME and DNS validation",
    "phase": "P2",
    "priority": 55,
    "contract": {
      "purpose": "Lets an operator understand and safely use dns-01 challenge automation while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "internal/server/protocols_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01QualificationDialog.tsx",
            "internal/server/acme_dns01_qualification.go",
            "internal/server/protocols_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01QualificationDialog.tsx",
            "internal/server/acme_dns01_qualification.go",
            "internal/server/protocols_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listACMEDNS01Providers",
            "OpenAPI operationId: createACMEDNS01ProviderConfig",
            "OpenAPI operationId: listACMEDNS01ProviderConfigs",
            "OpenAPI operationId: getACMEDNS01ProviderConfig",
            "OpenAPI operationId: updateACMEDNS01ProviderConfig",
            "OpenAPI operationId: deleteACMEDNS01ProviderConfig",
            "OpenAPI operationId: preflightACMEDNS01",
            "OpenAPI operationId: previewACMEDNS01Qualification",
            "OpenAPI operationId: runACMEDNS01Qualification",
            "OpenAPI operationId: listACMEDNS01QualificationRuns",
            "OpenAPI operationId: retryACMEDNS01QualificationCleanup",
            "OpenAPI operationId: listACMEUpstreamAuthorizations",
            "CLI command: acme dns-01 providers",
            "CLI command: acme dns-01 provider-configs create",
            "CLI command: acme dns-01 upstream-authorizations",
            "CLI command: acme dns-01 provider-configs list",
            "CLI command: acme dns-01 provider-configs get",
            "CLI command: acme dns-01 provider-configs update",
            "CLI command: acme dns-01 provider-configs delete",
            "CLI command: acme dns-01 provider-configs qualification preview",
            "CLI command: acme dns-01 provider-configs qualification run",
            "CLI command: acme dns-01 provider-configs qualification history",
            "CLI command: acme dns-01 qualification retry-cleanup",
            "CLI command: acme dns-01 preflight"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "dbef6eafbb684c702ef02656bde8e9cf4b30b68b",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F70",
    "feature": "DNS-provider plugin framework",
    "domain": "ACME and DNS validation",
    "phase": "P2",
    "priority": 56,
    "contract": {
      "purpose": "Lets an operator understand and safely use dns-provider plugin framework while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01QualificationDialog.tsx",
            "internal/server/protocols_served_test.go",
            "OpenAPI operationId: previewACMEDNS01Qualification"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01QualificationDialog.tsx",
            "internal/server/protocols_served_test.go",
            "OpenAPI operationId: runACMEDNS01Qualification"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01ProviderTrustPanel.tsx",
            "web/src/pages/protocols/DNS01QualificationDialog.tsx",
            "internal/server/protocols_served_test.go",
            "OpenAPI operationId: retryACMEDNS01QualificationCleanup"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listACMEDNS01Providers",
            "OpenAPI operationId: createACMEDNS01ProviderConfig",
            "OpenAPI operationId: listACMEDNS01ProviderConfigs",
            "OpenAPI operationId: getACMEDNS01ProviderConfig",
            "OpenAPI operationId: updateACMEDNS01ProviderConfig",
            "OpenAPI operationId: deleteACMEDNS01ProviderConfig",
            "OpenAPI operationId: preflightACMEDNS01",
            "OpenAPI operationId: previewACMEDNS01Qualification",
            "OpenAPI operationId: runACMEDNS01Qualification",
            "OpenAPI operationId: listACMEDNS01QualificationRuns",
            "OpenAPI operationId: retryACMEDNS01QualificationCleanup",
            "CLI command: acme dns-01 providers",
            "CLI command: acme dns-01 provider-configs create",
            "CLI command: acme dns-01 provider-configs list",
            "CLI command: acme dns-01 provider-configs get",
            "CLI command: acme dns-01 provider-configs update",
            "CLI command: acme dns-01 provider-configs delete",
            "CLI command: acme dns-01 preflight",
            "CLI command: acme dns-01 provider-configs qualification preview",
            "CLI command: acme dns-01 provider-configs qualification run",
            "CLI command: acme dns-01 provider-configs qualification history",
            "CLI command: acme dns-01 qualification retry-cleanup"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "6123a89504029a739cd0bd6fde85c27346637a4b",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F71",
    "feature": "CNAME delegation for validation isolation",
    "domain": "ACME and DNS validation",
    "phase": "P2",
    "priority": 57,
    "contract": {
      "purpose": "Lets an operator understand and safely use cname delegation for validation isolation while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "internal/server/protocols_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01DelegationIsolationPanel.tsx",
            "web/src/pages/protocols/DNS01QualificationDialog.tsx",
            "internal/server/protocols_served_test.go",
            "OpenAPI operationId: runACMEDNS01Qualification"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01DelegationIsolationPanel.tsx",
            "web/src/pages/protocols/DNS01QualificationDialog.tsx",
            "web/src/__tests__/protocols.test.tsx",
            "internal/server/protocols_served_test.go",
            "OpenAPI operationId: retryACMEDNS01QualificationCleanup"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: preflightACMEDNS01",
            "CLI command: acme dns-01 preflight"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "09f7ea4e924e22db0cafd9580d09ed5c87d4f8da",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F72",
    "feature": "CAA policy enforcement and management",
    "domain": "ACME and DNS validation",
    "phase": "P2",
    "priority": 58,
    "contract": {
      "purpose": "Lets an operator understand and safely use caa policy enforcement and management while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "internal/server/protocols_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01PreflightDialog.tsx",
            "web/src/pages/protocols/DNS01CAAPolicyPanel.tsx",
            "internal/server/protocols_served_test.go",
            "OpenAPI operationId: preflightACMEDNS01"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01CAAPolicyPanel.tsx",
            "web/src/pages/protocols/DNS01PreflightResultPanel.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/DNS01CAAPolicyPanel.tsx",
            "web/src/pages/protocols/DNS01PreflightDialog.tsx",
            "web/src/__tests__/dns01_caa_policy.test.tsx",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_test.go",
            "internal/api/acme_dns01_caa_test.go",
            "internal/protocols/acme/caa_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: preflightACMEDNS01",
            "CLI command: acme dns-01 preflight"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "a6abfc04b38f6c10447c80ce41930b1a673ac11c",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F73",
    "feature": "Multi-method domain-validation policy",
    "domain": "ACME and DNS validation",
    "phase": "P2",
    "priority": 59,
    "contract": {
      "purpose": "Lets an operator understand and safely use multi-method domain-validation policy while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "internal/server/protocols_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ACMEOperatorPanel.tsx",
            "internal/server/acme_operator_plan_served_test.go",
            "internal/server/protocols_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ACMEOperatorPanel.tsx",
            "web/src/pages/Protocols.tsx",
            "internal/api/enrollment_diagnostics.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/protocols/acme/activity.go",
            "internal/protocols/acme/state_restart_test.go",
            "internal/server/acme_operator_plan_served_test.go",
            "web/src/pages/protocols/ACMEOperatorPanel.tsx"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createACMEDNS01ProviderConfig",
            "OpenAPI operationId: updateACMEDNS01ProviderConfig",
            "OpenAPI operationId: preflightACMEDNS01",
            "OpenAPI operationId: getACMEOperatorPlan",
            "CLI command: acme dns-01 provider-configs create",
            "CLI command: acme dns-01 provider-configs update",
            "CLI command: acme dns-01 preflight",
            "CLI command: acme readiness"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "c306f132d5fbb94247212c4cd2af3cede510b72d",
      "freshness": "2026-08-30"
    }
  },
  {
    "featureId": "F74",
    "feature": "Automated wildcard issuance and renewal",
    "domain": "ACME and DNS validation",
    "phase": "P2",
    "priority": 60,
    "contract": {
      "purpose": "Lets an operator understand and safely use automated wildcard issuance and renewal while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/identities"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "web/src/pages/identities/LifecycleAutomationPanel.tsx",
            "web/src/__tests__/lifecycle.test.tsx",
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "web/src/pages/identities/LifecycleAutomationPanel.tsx",
            "web/src/__tests__/lifecycle.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "web/src/__tests__/lifecycle.test.tsx",
            "internal/server/journey_delivery_served_test.go",
            "internal/projections/projections.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createIdentity",
            "OpenAPI operationId: transitionIdentity",
            "OpenAPI operationId: preflightACMEDNS01",
            "CLI command: acme dns-01 preflight"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "624298b0259b9ceddc64062c4523693d8e073fa0",
      "freshness": "2026-08-30"
    }
  },
  {
    "featureId": "F22",
    "feature": "EST server",
    "domain": "Enrollment protocols",
    "phase": "P1",
    "priority": 23,
    "contract": {
      "purpose": "Lets an operator understand and safely use est server while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ESTOperatorPanel.tsx",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/api.ts",
            "web/src/pages/protocols/ESTOperatorPanel.tsx",
            "web/src/__tests__/est_qualification.test.ts"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/ESTOperatorPanel.tsx",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_enroll_test.go"
          ]
        },
        "automate": {
          "status": "not_applicable",
          "reason": "The catalog declares no supported API or CLI automation surface for this capability."
        }
      },
      "owner": "pki",
      "targetCheckpoint": "maintain",
      "candidateSHA": "ef9efa99fb2c26387309e6ecb06801b50c85b407",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F23",
    "feature": "SCEP server",
    "domain": "Enrollment protocols",
    "phase": "P1",
    "priority": 24,
    "contract": {
      "purpose": "Lets an operator understand and safely use scep server while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/SCEPOperatorPanel.tsx",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/api.ts",
            "web/src/pages/protocols/SCEPOperatorPanel.tsx",
            "web/src/__tests__/scep_qualification.test.ts"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/SCEPOperatorPanel.tsx",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_enroll_test.go"
          ]
        },
        "automate": {
          "status": "not_applicable",
          "reason": "The catalog declares no supported API or CLI automation surface for this capability."
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "0b3ceb7dacc7b44412c0e68a0abd7bdf219ca73a",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F55",
    "feature": "CMP server",
    "domain": "Enrollment protocols",
    "phase": "P1",
    "priority": 25,
    "contract": {
      "purpose": "Lets an operator understand and safely use cmp server while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/CMPOperatorPanel.tsx",
            "internal/api/cmp_qualification.go",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/api.ts",
            "web/src/pages/protocols/CMPOperatorPanel.tsx",
            "internal/server/protocols_served_stock_clients_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/CMPOperatorPanel.tsx",
            "internal/protocols/cmp/diagnosis_test.go",
            "web/src/__tests__/protocols.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_enroll_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "internal/api/cmp_qualification.go",
            "internal/cli/command.go"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "e58ad4ed538426d06e54c77579da4499e39d138c",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F54",
    "feature": "Embedded / IoT enrollment agent",
    "domain": "Enrollment protocols",
    "phase": "P1",
    "priority": 26,
    "contract": {
      "purpose": "Lets an operator safely enroll, renew, observe, replace, revoke, and offboard an embedded or IoT machine without moving tenant, policy, signer, or private-key authority into the browser.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/agents",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/agents"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "agent_channel.enabled is true for this deployment",
        "a public agent address and TLS server name are configured",
        "the isolated signer has the agent CA and the dedicated verified-mTLS renewal listener is attached"
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Agents.tsx",
            "web/src/__tests__/agents.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/agents.go",
            "internal/projections/agents_api_test.go",
            "web/src/pages/Agents.tsx",
            "web/src/__tests__/agents.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/api/enroll_routes_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Agents.tsx",
            "web/src/__tests__/agents.test.tsx",
            "internal/api/agents.go",
            "internal/api/enroll_routes_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/projections/agents_api_test.go",
            "internal/api/enroll_routes_test.go",
            "internal/server/agent_http_renewal_served_test.go",
            "internal/server/agentchannel_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listAgents",
            "OpenAPI operationId: previewEnrollmentToken",
            "OpenAPI operationId: createEnrollmentToken",
            "OpenAPI operationId: revokeAgentCertificate",
            "OpenAPI operationId: offboardAgent",
            "CLI command: agents list",
            "CLI command: agents enroll-token-preview",
            "CLI command: agents enroll-token",
            "CLI command: agents revoke-cert",
            "CLI command: agents offboard"
          ]
        }
      },
      "owner": "workloads",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "baf5ae53af350517f50a9b7c69c89a3cb4ce1b13",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F56",
    "feature": "Intune / MDM enrollment integration",
    "domain": "Enrollment protocols",
    "phase": "P2",
    "priority": 61,
    "contract": {
      "purpose": "Lets an operator understand and safely use intune / mdm enrollment integration while tenant, policy, and security authority remain on the server.",
      "tool": "certificates",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "web/src/pages/protocols/MDMSCEPPolicyDialog.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewMDMSCEPPolicy",
            "OpenAPI operationId: previewMDMSCEPPolicyUpdate",
            "OpenAPI operationId: previewMDMSCEPChallengeRotation",
            "web/src/pages/protocols/MDMSCEPPolicyDialog.tsx",
            "internal/server/protocols_served_enroll_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "internal/server/protocols_served_enroll_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "web/src/pages/protocols/MDMSCEPPolicyDialog.tsx",
            "web/src/components/MDMDevicesPanel.tsx",
            "web/src/__tests__/protocols.test.tsx",
            "web/src/__tests__/mdm_devices_panel.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_enroll_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getMDMSCEPStatus",
            "OpenAPI operationId: previewMDMSCEPPolicy",
            "OpenAPI operationId: previewMDMSCEPPolicyUpdate",
            "OpenAPI operationId: createMDMSCEPPolicy",
            "OpenAPI operationId: listMDMSCEPPolicies",
            "OpenAPI operationId: getMDMSCEPPolicy",
            "OpenAPI operationId: updateMDMSCEPPolicy",
            "OpenAPI operationId: deleteMDMSCEPPolicy",
            "OpenAPI operationId: previewMDMSCEPChallengeRotation",
            "OpenAPI operationId: rotateMDMSCEPChallenge",
            "OpenAPI operationId: listMDMDevices",
            "OpenAPI operationId: getMDMDeviceTrace",
            "OpenAPI operationId: putMDMPollSchedule",
            "OpenAPI operationId: listMDMPollSchedules",
            "CLI command: mdm scep status",
            "CLI command: mdm scep policies preview-create",
            "CLI command: mdm scep policies preview-update",
            "CLI command: mdm scep policies create",
            "CLI command: mdm scep policies list",
            "CLI command: mdm scep policies get",
            "CLI command: mdm scep policies update",
            "CLI command: mdm scep policies delete",
            "CLI command: mdm scep policies preview-rotation",
            "CLI command: mdm scep policies rotate-challenge",
            "CLI command: mdm devices",
            "CLI command: mdm trace",
            "CLI command: mdm poll-schedule set",
            "CLI command: mdm poll-schedule show"
          ]
        }
      },
      "owner": "pki",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "ae215a6441ceff8c345ed986f23838691d407546",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F24",
    "feature": "SPIFFE Workload API",
    "domain": "Workload identity",
    "phase": "P1",
    "priority": 27,
    "contract": {
      "purpose": "Lets an operator understand and safely use spiffe workload api while tenant, policy, and security authority remain on the server.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/SPIFFEOperatorPanel.tsx",
            "internal/api/spiffe_qualification.go",
            "internal/api/spiffe_qualification_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/SPIFFEOperatorPanel.tsx",
            "internal/server/protocols_served_spiffe_ssh_test.go",
            "internal/server/agent_workload_api_gospiffe_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/protocols/SPIFFEOperatorPanel.tsx",
            "web/src/__tests__/protocols.test.tsx",
            "internal/api/spiffe_qualification_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_spiffe_ssh_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "internal/api/spiffe_qualification.go",
            "internal/cli/command.go"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "77dc18e8e32eb37d2b12a13b460f8c0752bae0b2",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F25",
    "feature": "Ephemeral credential issuance",
    "domain": "Workload identity",
    "phase": "P2",
    "priority": 62,
    "contract": {
      "purpose": "Lets an operator understand and safely use ephemeral credential issuance while tenant, policy, and security authority remain on the server.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/workloads",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/workloads"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "internal/config/config.go",
            "internal/server/run.go",
            "deploy/demo/docker-compose.yml"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewEphemeralCredential",
            "web/src/pages/workloads/EphemeralCredentialWorkflow.tsx",
            "internal/server/ephemeral_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "web/src/pages/workloads/EphemeralCredentialWorkflow.tsx",
            "internal/server/ephemeral_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "web/src/pages/workloads/EphemeralCredentialWorkflow.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "web/src/pages/workloads/EphemeralCredentialWorkflow.tsx",
            "internal/server/ephemeral_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/ephemeral_served_test.go",
            "web/src/__tests__/ephemeral_credential_workflow.test.tsx"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewEphemeralCredential",
            "OpenAPI operationId: issueEphemeralCredential",
            "OpenAPI operationId: approveEphemeralCredential",
            "CLI command: ephemeral preview",
            "CLI command: ephemeral issue",
            "CLI command: ephemeral approve"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "bff7c74749bb4f0fcd987d335fd366b75fc4fd52",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F30",
    "feature": "Workload attestation chain",
    "domain": "Workload identity",
    "phase": "P2",
    "priority": 63,
    "contract": {
      "purpose": "Lets an operator understand and safely use workload attestation chain while tenant, policy, and security authority remain on the server.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/workloads",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/workloads"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "web/src/pages/workloads/AttestedSVIDWorkflow.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "web/src/pages/workloads/AttestedSVIDWorkflow.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/attested_issuance.go",
            "internal/server/attested_issuance.go",
            "internal/server/attested_issuance_served_test.go",
            "web/src/pages/workloads/AttestedSVIDWorkflow.tsx",
            "web/src/__tests__/attested_svid_workflow.test.tsx",
            "OpenAPI operationId: previewAttestedSVID",
            "CLI command: workloads attested-issuance preview"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "internal/server/attested_issuance_served_test.go",
            "web/src/pages/workloads/AttestedSVIDWorkflow.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx",
            "internal/server/attested_issuance_served_test.go",
            "web/src/pages/workloads/AttestedSVIDWorkflow.tsx",
            "web/src/__tests__/attested_svid_workflow.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/attested_issuance_served_test.go",
            "internal/featureparity/f30_contract_test.go",
            "internal/server/workload_attester_trust_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createWorkloadAttesterTrustSource",
            "OpenAPI operationId: listWorkloadAttesterTrustSources",
            "OpenAPI operationId: getWorkloadAttesterTrustSource",
            "OpenAPI operationId: updateWorkloadAttesterTrustSource",
            "OpenAPI operationId: rotateWorkloadAttesterTrustSource",
            "OpenAPI operationId: revokeWorkloadAttesterTrustSource",
            "OpenAPI operationId: deleteWorkloadAttesterTrustSource",
            "OpenAPI operationId: issueAttestedSVID",
            "CLI command: workloads attester-trust-sources create",
            "CLI command: workloads attester-trust-sources list",
            "CLI command: workloads attester-trust-sources get",
            "CLI command: workloads attester-trust-sources update",
            "CLI command: workloads attester-trust-sources rotate",
            "CLI command: workloads attester-trust-sources revoke",
            "CLI command: workloads attester-trust-sources delete",
            "CLI command: workloads attested-issuance",
            "OpenAPI operationId: previewAttestedSVID",
            "CLI command: workloads attested-issuance preview"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "118a25c0e7fd71d4f1d62dd5ee14ef8f002820ca",
      "freshness": "2026-08-30"
    }
  },
  {
    "featureId": "F59",
    "feature": "Non-human identity lifecycle management",
    "domain": "Workload identity",
    "phase": "P0",
    "priority": 6,
    "contract": {
      "purpose": "Lets an operator understand and safely use non-human identity lifecycle management while tenant, policy, and security authority remain on the server.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/identities",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/workloads"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "web/src/__tests__/lifecycle.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewIdentityTransition",
            "internal/api/identity_lifecycle_preview.go",
            "internal/server/nhi_lifecycle_preview_served_test.go",
            "web/src/pages/Identities.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/discovery_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/discovery_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/nhi_lifecycle_preview_served_test.go",
            "web/src/__tests__/lifecycle.test.tsx"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createIdentity",
            "OpenAPI operationId: listIdentities",
            "OpenAPI operationId: getIdentity",
            "OpenAPI operationId: previewIdentityTransition",
            "OpenAPI operationId: transitionIdentity",
            "OpenAPI operationId: approveIdentityAction",
            "OpenAPI operationId: listNHIInventory",
            "OpenAPI operationId: listNHIShadowPosture",
            "OpenAPI operationId: decommissionNHI",
            "CLI command: identities create",
            "CLI command: identities list",
            "CLI command: identities get",
            "CLI command: identities transition",
            "CLI command: identities approve",
            "CLI command: nhi inventory",
            "CLI command: nhi posture shadow",
            "CLI command: nhi decommission"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "87a62d29fd359247e56e6f0f1f6f3f5b05a1466a",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F61",
    "feature": "AI-agent / NHI identity broker",
    "domain": "Workload identity",
    "phase": "P2",
    "priority": 64,
    "contract": {
      "purpose": "Give an agent a short-lived identity only after proof and policy checks, then inspect its durable issuance history and recover uncertain requests without quietly issuing twice.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/workloads",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/workloads"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Issuance: configured broker, enabled tenant attestation trust, scope policy, trust domain and isolated signer-backed CA.",
        "History: certs:read and the shared certificate projection; broker issuance may be disabled independently.",
        "Optional task envelope: attached verification gate; absence refuses the envelope rather than dropping its restriction."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/server/broker_preview_served_test.go",
            "web/src/pages/workloads/BrokerIdentityWorkflow.tsx",
            "web/src/pages/workloads/BrokerPlanReview.tsx",
            "web/src/__tests__/broker_identity_workflow.test.tsx",
            "exact-candidate run: browser qualification"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "internal/server/broker_served_test.go",
            "web/src/pages/workloads/BrokerIdentityWorkflow.tsx",
            "web/src/__tests__/broker_identity_workflow.test.tsx",
            "exact-candidate run: browser qualification",
            "exact-candidate run: CLI readback"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Workloads.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/server/broker_recovery_security_test.go",
            "web/src/pages/workloads/BrokerIdentityWorkflow.tsx",
            "web/src/pages/workloads/BrokerIdentityHistory.tsx",
            "web/src/pages/certificates/RevocationCenter.tsx",
            "web/src/__tests__/broker_identity_workflow.test.tsx",
            "web/src/__tests__/revocation_center.test.tsx",
            "exact-candidate run: browser qualification",
            "exact-candidate run: preserved restart"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/broker_served_test.go",
            "internal/server/broker_history_served_test.go",
            "exact-candidate run: post-browser API",
            "exact-candidate run: responsive browser matrix",
            "exact-candidate run: preserved restart"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: issueBrokerAgentIdentity",
            "CLI command: broker agent-identities issue"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "6bccffc1344ee5125171e926a23276c14d2e3cd3",
      "freshness": "2026-09-01"
    }
  },
  {
    "featureId": "F43",
    "feature": "SSH certificate authority",
    "domain": "SSH",
    "phase": "P1",
    "priority": 28,
    "contract": {
      "purpose": "Lets an operator understand and safely use ssh certificate authority while tenant, policy, and security authority remain on the server.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/ssh",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/ssh"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/ssh/SSHCertificateWorkflow.tsx",
            "internal/api/ssh_workflow.go",
            "internal/server/ssh_certificate_workflow_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx",
            "internal/server/protocols_served_spiffe_ssh_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx",
            "internal/server/protocols_served_spiffe_ssh_test.go",
            "internal/server/protocol_ssh_recovery_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_spiffe_ssh_test.go",
            "internal/server/protocol_ssh_recovery_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getSSHStatus",
            "OpenAPI operationId: previewSSHCertificate",
            "OpenAPI operationId: issueSSHCertificate",
            "OpenAPI operationId: revokeSSHCertificate",
            "OpenAPI operationId: getProtocolProfile",
            "OpenAPI operationId: activateProtocolProfile",
            "CLI command: ssh status",
            "CLI command: ssh preview",
            "CLI command: ssh issue",
            "CLI command: ssh revoke",
            "CLI command: setup protocols status",
            "CLI command: setup protocols activate"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "5f47e43e38beca87f97e80e7725aebe57617befb",
      "freshness": "2026-08-29"
    }
  },
  {
    "featureId": "F44",
    "feature": "SSH deployment and trust configuration agent",
    "domain": "SSH",
    "phase": "P2",
    "priority": 65,
    "contract": {
      "purpose": "Lets an operator understand and safely use ssh deployment and trust configuration agent while tenant, policy, and security authority remain on the server.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/ssh",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/ssh"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx",
            "internal/server/ssh_journey_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx",
            "internal/server/ssh_journey_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx",
            "internal/server/ssh_journey_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/ssh_journey_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: recordSSHTrustRollout",
            "OpenAPI operationId: retireSSHHost",
            "CLI command: ssh trust-rollout",
            "CLI command: ssh retire-host"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F45",
    "feature": "Attestation-gated short-lived SSH user certs",
    "domain": "SSH",
    "phase": "P2",
    "priority": 66,
    "contract": {
      "purpose": "Lets an operator understand and safely use attestation-gated short-lived ssh user certs while tenant, policy, and security authority remain on the server.",
      "tool": "workloads_machines",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/ssh",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/ssh"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "POST /api/v1/ssh/attested-user-certs/preview is an exact, effect-free server oracle.",
            "OpenAPI operationId: previewAttestedSSHUserCert",
            "CLI command: ssh preview-attested-user",
            "web/src/pages/SSHTrust.tsx",
            "Ready-plan UI renders lifetime, permission, fingerprints, signer calls, blockers, and recovery before issuance.",
            "internal/server/ssh_journey_served_test.go",
            "Served journey asserts a ready preview serializes blockers as [] rather than null.",
            "A live run proves preview remains available with the isolated signer physically stopped and creates no audit mutation."
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx",
            "internal/server/ssh_journey_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/SSHTrust.tsx",
            "Console recovery retains the exact request and idempotency key after a retryable signer outage and exposes Retry unchanged request.",
            "internal/server/ssh_workflow_error_test.go",
            "Served recovery separates retryable signer/crypto transport failure from denied requests.",
            "A live browser run proves the live console recovers after a physical signer stop without losing the request.",
            "A live run proves byte-identical same-key replay before and after real signer/control restarts and revokes all qualification certificates."
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/ssh_journey_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewAttestedSSHUserCert",
            "OpenAPI operationId: issueAttestedSSHUserCert",
            "CLI command: ssh preview-attested-user",
            "CLI command: ssh issue-attested-user"
          ]
        }
      },
      "owner": "identity",
      "targetCheckpoint": "maintain",
      "candidateSHA": "6691de6022931d73b8d881706137683365748c93",
      "freshness": "2026-09-01"
    }
  },
  {
    "featureId": "F6",
    "feature": "Lifecycle automation",
    "domain": "Lifecycle and PQC",
    "phase": "P1",
    "priority": 29,
    "contract": {
      "purpose": "Lets an operator understand and safely use lifecycle automation while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/identities",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/identities"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "web/src/pages/Connectors.tsx",
            "web/src/pages/Notifications.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "web/src/pages/Connectors.tsx",
            "web/src/pages/Notifications.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx",
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getLifecycleAutomationPlan",
            "internal/server/lifecycle_automation_plan_served_test.go",
            "web/src/pages/identities/LifecycleAutomationPanel.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/identities/LifecycleAutomationPanel.tsx",
            "internal/api/lifecycle_automation.go",
            "internal/server/lifecycle_automation_plan_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Identities.tsx",
            "web/src/pages/Notifications.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/identities/LifecycleAutomationPanel.tsx",
            "internal/api/lifecycle_automation.go",
            "web/src/__tests__/lifecycle.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listIdentities",
            "OpenAPI operationId: transitionIdentity",
            "OpenAPI operationId: previewEndpointBinding",
            "OpenAPI operationId: createEndpointBinding",
            "OpenAPI operationId: getLifecycleAutomationPlan",
            "OpenAPI operationId: listNotifications",
            "OpenAPI operationId: getNotification",
            "OpenAPI operationId: searchAudit",
            "OpenAPI operationId: listRotationRuns",
            "OpenAPI operationId: getRotationRun",
            "OpenAPI operationId: getRenewalSLO",
            "CLI command: identities list",
            "CLI command: identities transition",
            "CLI command: audit events",
            "CLI command: lifecycle endpoint-bindings preview",
            "CLI command: lifecycle endpoint-bindings create",
            "CLI command: lifecycle automation-plan",
            "CLI command: notifications list",
            "CLI command: notifications get",
            "CLI command: lifecycle rotation-runs list",
            "CLI command: lifecycle rotation-runs get",
            "CLI command: operations renewal-slo"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-30"
    }
  },
  {
    "featureId": "F16",
    "feature": "Crypto-agility and PQC readiness",
    "domain": "Lifecycle and PQC",
    "phase": "P2",
    "priority": 67,
    "contract": {
      "purpose": "Lets an operator understand and safely use crypto-agility and pqc readiness while tenant, policy, and security authority remain on the server.",
      "tool": "software_trust",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/posture",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/posture"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx",
            "internal/server/crypto_agility_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx",
            "internal/server/crypto_agility_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Profiles.tsx",
            "internal/server/crypto_agility_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/pages/posture/CBOMScanWorkflow.tsx",
            "The served workflow performs a separate CBOM inventory read after the reviewed scan and fails closed unless totals, stable IDs, migration targets, standards, and generations are coherent.",
            "web/src/__tests__/posture.test.tsx",
            "The focused UI test proves the saved-evidence receipt and deliberately inconsistent readback that must suppress success and retain exact-plan retry.",
            "internal/server/cbom_served_test.go",
            "The served CBOM test proves cbom.asset.observed append-and-project behavior plus customer-readable migration guidance.",
            "internal/server/crypto_agility_served_test.go",
            "The served crypto-agility test proves unsupported profile algorithms are rejected and classical labels are accepted through the internal crypto boundary.",
            "internal/pqcmigration",
            "Migration tests prove re-issuance and rollback.",
            "A live run proves exact g138 API and native CLI agreement, independent saved-row readback, stable IDs, idempotent replay, controlled restart, and post-restart persistence.",
            "A live browser run proves the live served verification copy, exact saved IDs and migration targets, desktop/mobile rendering, zero console errors, and strict HTTPS persistence after browser cleanup."
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createProfile",
            "OpenAPI operationId: listProfiles",
            "OpenAPI operationId: getProfileVersion",
            "OpenAPI operationId: startCBOMScan",
            "OpenAPI operationId: listCBOMAssets",
            "CLI command: cbom assets",
            "CLI command: cbom scan",
            "CLI command: migration plan",
            "CLI command: migration rollback",
            "CLI command: migration start",
            "CLI command: migration status",
            "CLI command: profiles create",
            "CLI command: profiles get-version",
            "CLI command: profiles list"
          ]
        }
      },
      "owner": "software-trust",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "90921be12671fee121c9bd57810355307ba3d302",
      "freshness": "2026-09-01"
    }
  },
  {
    "featureId": "F57",
    "feature": "PQC migration orchestration",
    "domain": "Lifecycle and PQC",
    "phase": "P2",
    "priority": 68,
    "contract": {
      "purpose": "Lets an operator understand and safely use pqc migration orchestration while tenant, policy, and security authority remain on the server.",
      "tool": "software_trust",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/posture",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/posture"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "One or more lifecycle or console stages remain incomplete and are shown in the stage ledger."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx",
            "internal/server/pqc_migration_campaign_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx",
            "internal/server/pqc_migration_campaign_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Posture.tsx",
            "internal/server/pqc_migration_campaign_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/pqc_migration_campaign_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: startPQCMigrationCampaign",
            "OpenAPI operationId: listPQCMigrationCampaigns",
            "OpenAPI operationId: getPQCMigrationCampaign",
            "OpenAPI operationId: updatePQCMigrationCampaign",
            "OpenAPI operationId: setPQCMigrationCampaignReadiness",
            "OpenAPI operationId: dispositionPQCMigrationFinding",
            "OpenAPI operationId: closePQCMigrationCampaign",
            "OpenAPI operationId: getPQCMigrationCampaignEvidence",
            "CLI command: pqc campaigns create",
            "CLI command: pqc campaigns list",
            "CLI command: pqc campaigns get",
            "CLI command: pqc campaigns update",
            "CLI command: pqc campaigns readiness",
            "CLI command: pqc campaigns disposition",
            "CLI command: pqc campaigns close",
            "CLI command: pqc campaigns evidence"
          ]
        }
      },
      "owner": "software-trust",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F7",
    "feature": "Deployment connectors initial set",
    "domain": "Deployment connectors",
    "phase": "P2",
    "priority": 69,
    "contract": {
      "purpose": "Lets an operator understand and safely use deployment connectors initial set while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/connectors",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/connectors"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: testConnectorTarget",
            "CLI command: connector target test",
            "internal/api/connectors_lifecycle.go",
            "internal/agent/relay/hostexec.go",
            "internal/server/agent_roles_served_test.go",
            "web/src/pages/Connectors.tsx",
            "web/src/__tests__/connectors.test.tsx",
            "Exact g188 target-vantage preview issued zero certificate or key bytes and made zero target writes before returning dry_run_planned."
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx",
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: rollbackConnectorTarget",
            "CLI command: connector target rollback",
            "internal/api/connectors_lifecycle.go",
            "internal/agent/relay/hostexec.go",
            "internal/orchestrator/connector_rollback_privacy_test.go",
            "internal/server/journey_delivery_served_test.go",
            "web/src/pages/Connectors.tsx",
            "web/src/__tests__/connectors.test.tsx",
            "Exact g188 restored the encrypted Apache predecessor, preserved private-key mode, proved the key matches the certificate, and served the predecessor fingerprint over independent TLS readback."
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listConnectorCatalog",
            "OpenAPI operationId: createConnectorTarget",
            "OpenAPI operationId: listConnectorTargets",
            "OpenAPI operationId: getConnectorTarget",
            "OpenAPI operationId: updateConnectorTarget",
            "OpenAPI operationId: deleteConnectorTarget",
            "OpenAPI operationId: testConnectorTarget",
            "OpenAPI operationId: deployConnectorTarget",
            "OpenAPI operationId: rollbackConnectorTarget",
            "OpenAPI operationId: bindIdentityConnectorTarget",
            "OpenAPI operationId: listConnectorDeliveries",
            "OpenAPI operationId: getConnectorDelivery",
            "OpenAPI operationId: retryHostDelivery",
            "OpenAPI operationId: listOutboxCircuits",
            "OpenAPI operationId: listEndpointVerifications",
            "OpenAPI operationId: getEndpointVerification",
            "OpenAPI operationId: listEndpointKeyCustody",
            "OpenAPI operationId: listEnrollmentDiagnostics",
            "OpenAPI operationId: getEnrollmentDiagnosticsSupportAddendum",
            "OpenAPI operationId: proveEnrollmentDiagnosticFixed",
            "OpenAPI operationId: getDRPosture",
            "OpenAPI operationId: getUpgradePreflight",
            "OpenAPI operationId: getRestoreNotice",
            "OpenAPI operationId: acknowledgeRestoreNotice",
            "CLI command: connectors catalog",
            "CLI command: connector target list",
            "CLI command: connector target get",
            "CLI command: connector target create",
            "CLI command: connector target update",
            "CLI command: connector target delete",
            "CLI command: connector target bind",
            "CLI command: connector target test",
            "CLI command: connector target deploy",
            "CLI command: connector target rollback",
            "CLI command: connectors deliveries list",
            "CLI command: connectors deliveries get",
            "CLI command: connectors deliveries retry",
            "CLI command: connectors outbox-circuits",
            "CLI command: endpoints verifications",
            "CLI command: endpoints verifications get",
            "CLI command: endpoints key-custody",
            "CLI command: enrollment diagnostics",
            "CLI command: enrollment diagnostics support-addendum",
            "CLI command: enrollment diagnostics prove-fixed",
            "CLI command: platform dr-posture",
            "CLI command: platform upgrade-preflight",
            "CLI command: platform restore-notice",
            "CLI command: platform restore-notice acknowledge",
            "CLI command: revocation compare"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "f451d533903eb4e1158aafd0c0861359915f9f32",
      "freshness": "2026-09-03"
    }
  },
  {
    "featureId": "F27",
    "feature": "Additional deployment connectors",
    "domain": "Deployment connectors",
    "phase": "P2",
    "priority": 70,
    "contract": {
      "purpose": "Lets an operator understand and safely use additional deployment connectors while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/connectors",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/connectors"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx",
            "internal/api/connectors_lifecycle.go",
            "internal/server/connector_test_job.go",
            "internal/connector/preview.go",
            "internal/server/dod_connector_runtime_test.go",
            "OpenAPI operationId: testConnectorTarget",
            "CLI command: connector target test",
            "Exact g191 all-connector source proof and installed AWS ACM API/CLI zero-write qualification"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx",
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx",
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/journey_delivery_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listConnectorCatalog",
            "OpenAPI operationId: createConnectorTarget",
            "OpenAPI operationId: listConnectorTargets",
            "OpenAPI operationId: getConnectorTarget",
            "OpenAPI operationId: updateConnectorTarget",
            "OpenAPI operationId: deleteConnectorTarget",
            "OpenAPI operationId: testConnectorTarget",
            "OpenAPI operationId: deployConnectorTarget",
            "OpenAPI operationId: rollbackConnectorTarget",
            "OpenAPI operationId: bindIdentityConnectorTarget",
            "OpenAPI operationId: listConnectorDeliveries",
            "OpenAPI operationId: getConnectorDelivery",
            "OpenAPI operationId: listOutboxCircuits",
            "CLI command: connector target list",
            "CLI command: connector target get",
            "CLI command: connector target create",
            "CLI command: connector target update",
            "CLI command: connector target delete",
            "CLI command: connector target bind",
            "CLI command: connector target test",
            "CLI command: connector target deploy",
            "CLI command: connector target rollback"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "900b88d3a051afb23c634fdfc42b8ce477252fc5",
      "freshness": "2026-09-04"
    }
  },
  {
    "featureId": "F50",
    "feature": "Code-signing service",
    "domain": "Code signing and timestamping",
    "phase": "P2",
    "priority": 71,
    "contract": {
      "purpose": "Lets an operator understand and safely use code-signing service while tenant, policy, and security authority remain on the server.",
      "tool": "software_trust",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/codesign",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/codesign"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/CodeSigning.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/codesign.go",
            "internal/server/codesign.go",
            "web/src/pages/codesigning/CodeSigningWorkflow.tsx",
            "web/src/__tests__/codesign.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "internal/api/codesign.go",
            "internal/server/codesign.go",
            "web/src/pages/codesigning/CodeSigningWorkflow.tsx",
            "internal/server/dod_code_signing_runtime_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/codesigning/CodeSigningWorkflow.tsx",
            "web/src/__tests__/codesign.test.tsx",
            "internal/server/codesign_durable_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/codesign/codesign_test.go",
            "internal/server/dod_code_signing_runtime_test.go",
            "internal/store/code_signing_rls_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listCodeSigningIdentities",
            "OpenAPI operationId: signCodeArtifact",
            "OpenAPI operationId: signCodeArtifactKeyless",
            "CLI command: code-signing identities",
            "CLI command: code-signing keyless",
            "CLI command: code-signing sign"
          ]
        }
      },
      "owner": "software-trust",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "66082f980a13da91f14d1383ff7b2e041e16707a",
      "freshness": "2026-09-03"
    }
  },
  {
    "featureId": "F51",
    "feature": "Timestamping authority",
    "domain": "Code signing and timestamping",
    "phase": "P1",
    "priority": 30,
    "contract": {
      "purpose": "Lets an operator understand and safely use timestamping authority while tenant, policy, and security authority remain on the server.",
      "tool": "software_trust",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/protocols",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/protocols"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/tsa_qualification.go",
            "web/src/pages/protocols/TSAOperatorPanel.tsx",
            "internal/api/tsa_qualification_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx",
            "web/src/pages/protocols/TSAOperatorPanel.tsx",
            "internal/server/protocols_served_tsa_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Protocols.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/api/tsa_qualification.go",
            "web/src/pages/protocols/TSAOperatorPanel.tsx",
            "web/src/pages/protocols/TSAOperatorPanel.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/protocols_served_tsa_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: qualifyTSA",
            "CLI command: protocols tsa qualify",
            "internal/api/tsa_qualification.go",
            "docs/features/code-signing-and-timestamping.md"
          ]
        }
      },
      "owner": "software-trust",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "76adf7864fb92334c4b5ab6a902a6c13f3414343",
      "freshness": "2026-08-30"
    }
  },
  {
    "featureId": "F31",
    "feature": "Credential compromise workflow",
    "domain": "Incident and JIT",
    "phase": "P2",
    "priority": 72,
    "contract": {
      "purpose": "Lets an operator understand and safely use credential compromise workflow while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/incidents",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/incidents"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Incidents.tsx",
            "web/src/pages/incidents/OutboxRecoveryPanel.tsx",
            "web/src/pages/Discovery.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/incident_execution_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/incident_execution_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/incident_execution_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/incident_execution_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: executeIncident",
            "OpenAPI operationId: dispatchResponseIntegrations",
            "OpenAPI operationId: createServiceNowTicket",
            "OpenAPI operationId: listIncidentExecutions",
            "OpenAPI operationId: getIncidentExecution",
            "OpenAPI operationId: listOwnerRemediationActions",
            "OpenAPI operationId: acceptOwnerRemediationAction",
            "OpenAPI operationId: listRemediationPlaybooks",
            "OpenAPI operationId: runRemediationPlaybook",
            "OpenAPI operationId: listRemediationPlaybookRuns",
            "OpenAPI operationId: getRemediationPlaybookRun",
            "OpenAPI operationId: listOutboxReconciliationConflicts",
            "OpenAPI operationId: createDiscoverySource",
            "OpenAPI operationId: startDiscoveryRun",
            "OpenAPI operationId: getDiscoveryRun",
            "OpenAPI operationId: listDiscoveryFindings",
            "CLI command: incidents executions execute",
            "CLI command: incidents response-integrations dispatch",
            "CLI command: itsm servicenow tickets create",
            "CLI command: incidents executions list",
            "CLI command: incidents executions get",
            "CLI command: incidents outbox-reconciliation-conflicts list",
            "CLI command: remediation owner-actions list",
            "CLI command: remediation owner-actions accept",
            "CLI command: remediation playbooks",
            "CLI command: remediation playbooks run",
            "CLI command: remediation playbook-runs list",
            "CLI command: remediation playbook-runs get",
            "CLI command: discovery sources create",
            "CLI command: discovery runs start",
            "CLI command: discovery runs get",
            "CLI command: discovery findings list"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F32",
    "feature": "Fleet re-issuance for CA compromise",
    "domain": "Incident and JIT",
    "phase": "P2",
    "priority": 73,
    "contract": {
      "purpose": "Lets an operator understand and safely use fleet re-issuance for ca compromise while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/incidents",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/incidents"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/incidents/FleetReissuanceParts.tsx",
            "web/src/__tests__/incidents.test.tsx",
            "docs/features/incident-and-jit.md",
            "exact-candidate run: source qualification",
            "exact-candidate run: live browser qualification"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/incident_fleet_reissuance_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/incident_fleet_reissuance_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/incident_fleet_reissuance_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/incident_fleet_reissuance_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: startFleetReissuance",
            "OpenAPI operationId: listFleetReissuanceRuns",
            "OpenAPI operationId: getFleetReissuanceRun",
            "OpenAPI operationId: pauseFleetReissuance",
            "OpenAPI operationId: resumeFleetReissuance",
            "OpenAPI operationId: rollbackFleetReissuance",
            "OpenAPI operationId: takeBackFleetReissuance",
            "OpenAPI operationId: removeFleetReissuanceAnchors",
            "OpenAPI operationId: revokeReplacedFleetReissuance",
            "OpenAPI operationId: exportFleetReissuanceEvidence",
            "CLI command: incidents fleet-reissuance start",
            "CLI command: incidents fleet-reissuance list",
            "CLI command: incidents fleet-reissuance get",
            "CLI command: incidents fleet-reissuance pause",
            "CLI command: incidents fleet-reissuance resume",
            "CLI command: incidents fleet-reissuance rollback",
            "CLI command: incidents fleet-reissuance take-back",
            "CLI command: incidents fleet-reissuance remove-anchors",
            "CLI command: incidents fleet-reissuance revoke-replaced",
            "CLI command: incidents fleet-reissuance evidence"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "3daab5833cfaca39b1285335a6224a1211122dae",
      "freshness": "2026-09-04"
    }
  },
  {
    "featureId": "F33",
    "feature": "Just-in-time issuance with approval flows",
    "domain": "Incident and JIT",
    "phase": "P1",
    "priority": 31,
    "contract": {
      "purpose": "Lets an operator understand and safely use just-in-time issuance with approval flows while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/request",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/request"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/RequestCredential.tsx",
            "web/src/pages/Approvals.tsx",
            "web/src/pages/Identities.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewIssuanceRequest",
            "CLI command: issuance-requests preview",
            "internal/server/issuance_request_served_test.go",
            "web/src/pages/RequestCredential.tsx",
            "web/src/__tests__/self_service.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/self_service_issuance_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/server/issuance_request_served_test.go",
            "web/src/pages/Approvals.tsx",
            "web/src/components/IssuanceRequestsPanel.tsx",
            "web/src/__tests__/approvals.test.tsx",
            "web/src/__tests__/issuance_requests_panel.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/self_service_issuance_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listProfiles",
            "OpenAPI operationId: listIdentities",
            "OpenAPI operationId: createIdentity",
            "OpenAPI operationId: listApprovalRequests",
            "OpenAPI operationId: approveApprovalRequest",
            "OpenAPI operationId: denyApprovalRequest",
            "OpenAPI operationId: withdrawApprovalRequest",
            "OpenAPI operationId: approveIdentityAction",
            "OpenAPI operationId: transitionIdentity",
            "OpenAPI operationId: issueEphemeralCredential",
            "OpenAPI operationId: approveEphemeralCredential",
            "OpenAPI operationId: requestPAMSession",
            "OpenAPI operationId: getPAMRequestProgress",
            "OpenAPI operationId: listPAMOwnRequests",
            "OpenAPI operationId: withdrawPAMRequest",
            "OpenAPI operationId: openPAMSession",
            "OpenAPI operationId: listPAMSessions",
            "OpenAPI operationId: getPAMSession",
            "CLI command: profiles list",
            "CLI command: identities list",
            "CLI command: identities create",
            "CLI command: approval-requests list",
            "CLI command: approval-requests approve",
            "CLI command: approval-requests deny",
            "CLI command: approval-requests withdraw",
            "CLI command: identities approve",
            "CLI command: identities approve issue",
            "CLI command: identities approve rotate",
            "CLI command: identities approve revoke",
            "CLI command: identities transition",
            "CLI command: ephemeral issue",
            "CLI command: ephemeral approve",
            "CLI command: access sessions request",
            "CLI command: access sessions request-status",
            "CLI command: access sessions requests",
            "CLI command: access sessions withdraw",
            "CLI command: access sessions open",
            "CLI command: access sessions list",
            "CLI command: access sessions get"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "6f5cb9e4abffa7350f3cdbb8e0c7fa12df0305c8",
      "freshness": "2026-08-30"
    }
  },
  {
    "featureId": "F34",
    "feature": "Break-glass procedures",
    "domain": "Incident and JIT",
    "phase": "P2",
    "priority": 74,
    "contract": {
      "purpose": "Lets an operator understand and safely use break-glass procedures while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/incidents",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/incidents"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/components/breakglass/index.tsx",
            "web/src/components/breakglass/index.test.tsx",
            "docs/features/incident-and-jit.md",
            "exact-candidate run: source qualification",
            "exact-candidate run: live browser qualification"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "POST /api/v1/breakglass/issue-ceremonies/preview",
            "CLI command: breakglass issue-preview",
            "web/src/components/breakglass/index.tsx",
            "internal/server/breakglass_served_test.go",
            "exact-candidate run: live browser qualification"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/breakglass_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/breakglass_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/breakglass_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewBreakglassIssue",
            "OpenAPI operationId: startBreakglassIssueCeremony",
            "OpenAPI operationId: issueBreakglass",
            "OpenAPI operationId: listBreakglassIssues",
            "OpenAPI operationId: getBreakglassIssue",
            "OpenAPI operationId: startBreakglassRotationCeremony",
            "OpenAPI operationId: rotateBreakglass",
            "OpenAPI operationId: startBreakglassCrossSignCeremony",
            "OpenAPI operationId: crossSignBreakglass",
            "OpenAPI operationId: reconcileBreakglass",
            "CLI command: breakglass issue-preview",
            "CLI command: breakglass issue-ceremony",
            "CLI command: breakglass issue",
            "CLI command: breakglass issues list",
            "CLI command: breakglass issues get",
            "CLI command: breakglass rotation-ceremony",
            "CLI command: breakglass rotate",
            "CLI command: breakglass cross-sign-ceremony",
            "CLI command: breakglass cross-sign",
            "CLI command: breakglass reconcile"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "e58e74b4017d164c50bd17b41fc3256df8000aa3",
      "freshness": "2026-09-04"
    }
  },
  {
    "featureId": "F37",
    "feature": "Secret rotation engine",
    "domain": "Secrets",
    "phase": "P1",
    "priority": 32,
    "contract": {
      "purpose": "Lets an operator understand and safely use secret rotation engine while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "POST /api/v1/secrets/rotations/preview returns the exact effect-free server plan without an Idempotency-Key.",
            "OpenAPI operationId: previewStaticSecretRotation",
            "CLI command: secrets rotations preview",
            "web/src/pages/Secrets.tsx",
            "Ready and blocked plans render before execution; changed inputs invalidate the stale review and remove its execution action.",
            "internal/server/secrets_rotation_served_test.go",
            "TestServedConnectorSecretRotationPreviewF37IsExactAndEffectFree proves preview causes zero events, version changes, or connector calls.",
            "A live run proves strict pinned-CA API/CLI parity and unchanged audit, secret version, and receiver count after ready and blocked previews.",
            "A live browser run proves exact-plan rendering, stale-review invalidation, one reviewed execution, v2 readback, recovery history, and zero browser errors/warnings."
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "internal/server/secrets_rotation_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "internal/server/secrets_rotation_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/secrets_rotation_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: rotateSecret",
            "OpenAPI operationId: previewStaticSecretRotation",
            "OpenAPI operationId: rotateStaticSecret",
            "OpenAPI operationId: createSecretRotationSchedule",
            "OpenAPI operationId: listSecretRotationSchedules",
            "OpenAPI operationId: getSecretRotationSchedule",
            "OpenAPI operationId: pauseSecretRotationSchedule",
            "OpenAPI operationId: resumeSecretRotationSchedule",
            "OpenAPI operationId: retireSecretRotationSchedule",
            "OpenAPI operationId: runDueSecretRotationSchedules",
            "CLI command: secrets store update",
            "CLI command: secrets rotations preview",
            "CLI command: secrets rotations run",
            "CLI command: secrets rotation-schedules create",
            "CLI command: secrets rotation-schedules list",
            "CLI command: secrets rotation-schedules get",
            "CLI command: secrets rotation-schedules pause",
            "CLI command: secrets rotation-schedules resume",
            "CLI command: secrets rotation-schedules retire",
            "CLI command: secrets rotation-schedules run-due"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "ea418340d85b45473a419077fb4a8053471a6ce8",
      "freshness": "2026-09-01"
    }
  },
  {
    "featureId": "F38",
    "feature": "Ephemeral API key issuance",
    "domain": "Secrets",
    "phase": "P2",
    "priority": 75,
    "contract": {
      "purpose": "Lets an operator understand and safely use ephemeral api key issuance while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/sharing",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/sharing"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/EphemeralAPIKeyWorkflow.tsx",
            "web/src/__tests__/accept/WIRE-06.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/ephemeral_api_key_preview.go",
            "internal/server/ephemeral_served_test.go",
            "web/src/pages/secrets/EphemeralAPIKeyWorkflow.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "internal/api/ephemeral.go",
            "web/src/pages/secrets/EphemeralAPIKeyWorkflow.tsx",
            "web/src/__tests__/accept/WIRE-06.test.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/server/ephemeral_served_test.go",
            "web/src/__tests__/accept/WIRE-06.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/ephemeral_served_test.go",
            "web/src/__tests__/accept/WIRE-06.test.tsx",
            "web/src/lib/api.test.ts"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewEphemeralAPIKey",
            "OpenAPI operationId: issueEphemeralAPIKey",
            "CLI command: ephemeral api-keys preview",
            "CLI command: ephemeral api-keys issue"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "ba851262ff3f5d0444ff80ef4f65e2804de93026",
      "freshness": "2026-09-02"
    }
  },
  {
    "featureId": "F39",
    "feature": "Code/CI secret scanning bridge",
    "domain": "Secrets",
    "phase": "P2",
    "priority": 76,
    "contract": {
      "purpose": "Lets an operator understand and safely use code/ci secret scanning bridge while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/scanning",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/scanning"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/pages/secrets/SecretScanningWorkflow.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretScanningWorkflow.tsx",
            "internal/api/secrets_scanning.go"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretScanningWorkflow.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewSecretScan",
            "internal/api/secrets_scanning.go",
            "internal/secretscan/gitleaks.go",
            "internal/server/secrets_scan_served_test.go",
            "web/src/pages/secrets/SecretScanningWorkflow.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretScanningWorkflow.tsx",
            "internal/server/secrets_scan_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretScanningWorkflow.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/server/secrets_scan_served_test.go",
            "web/src/pages/secrets/SecretScanningWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx",
            "web/src/__tests__/accept/WIRE-09.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/secrets_scan_served_test.go",
            "web/src/pages/secrets/SecretScanningWorkflow.tsx"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getSecretRepositoryScanning",
            "OpenAPI operationId: receiveSecretRepositoryWebhook",
            "OpenAPI operationId: getThirdPartySecretScanning",
            "OpenAPI operationId: ingestThirdPartySecretScan",
            "OpenAPI operationId: previewSecretScan",
            "OpenAPI operationId: scanSecrets",
            "CLI command: secrets scans pre-commit install",
            "CLI command: secrets scans repositories",
            "CLI command: secrets scans repositories webhook",
            "CLI command: secrets scans third-party",
            "CLI command: secrets scans third-party ingest",
            "CLI command: secrets scans preview",
            "CLI command: secrets scans run",
            "CLI command: secrets scans staged-diff"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "a37d8519a9dfa1d3acdf3e7beb5ed1ae4e836b12",
      "freshness": "2026-09-03"
    }
  },
  {
    "featureId": "F63",
    "feature": "Native secret store",
    "domain": "Secrets",
    "phase": "P1",
    "priority": 33,
    "contract": {
      "purpose": "Lets an operator understand and safely use native secret store while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "POST /api/v1/secrets/store/preview returns the exact effect-free server plan without an Idempotency-Key.",
            "OpenAPI operationId: previewSecretCreate",
            "CLI command: secrets store preview",
            "web/src/pages/secrets/SecretsPageParts.tsx",
            "The Secrets create journey renders the server plan in a separate review step and removes execution when name, owner, or value changes.",
            "web/src/components/secrets/index.tsx",
            "The version-history journey explicitly dismisses historical reveals and clears them before every recovery attempt.",
            "internal/server/secret_store_preview_served_test.go",
            "TestServedSecretStoreCreatePreviewIsExactAndEffectFree proves ready/blocked plans, tenant isolation, stable keyed fingerprints, changed-input invalidation, zero writes/events, and no value echo.",
            "A live run proves strict pinned-CA API/CLI parity and unchanged store, audit, event, and idempotency projections after preview.",
            "A live browser run proves review-first execution, stale-plan invalidation, create/rotate/history/recovery, explicit reveal dismissal, automatic reveal clearing, mobile fit, and zero browser errors/warnings."
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "internal/server/secrets_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "internal/server/secrets_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/secrets_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewSecretCreate",
            "OpenAPI operationId: createSecret",
            "OpenAPI operationId: listSecrets",
            "OpenAPI operationId: getSecret",
            "OpenAPI operationId: getSecretVersion",
            "OpenAPI operationId: recoverSecretAt",
            "OpenAPI operationId: rotateSecret",
            "OpenAPI operationId: deleteSecret",
            "CLI command: secrets store preview",
            "CLI command: secrets store put",
            "CLI command: secrets store list",
            "CLI command: secrets store get",
            "CLI command: secrets store history",
            "CLI command: secrets store recover",
            "CLI command: secrets store update",
            "CLI command: secrets store delete"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "bfd587aacb01690f69b79fb366e652ab9ebb0da8",
      "freshness": "2026-09-02"
    }
  },
  {
    "featureId": "F64",
    "feature": "Developer secrets experience",
    "domain": "Secrets",
    "phase": "P1",
    "priority": 34,
    "contract": {
      "purpose": "Lets an operator understand and safely use developer secrets experience while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/developer",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "The plan, UI receipt, logs, and retained evidence contain metadata only. Preview opens and wipes bytes server-side; execute returns the value only through the authorized read path and the UI neither renders nor stores it.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/secret_access_preview.go",
            "internal/server/secret_access_preview_served_test.go",
            "OpenAPI operationId: previewSecretAccess",
            "CLI command: secrets access preview"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/__tests__/secrets.test.tsx",
            "internal/secretscli/secretscli.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/__tests__/secrets.test.tsx",
            "internal/server/secret_access_preview_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/__tests__/secrets.test.tsx",
            "internal/server/secret_access_preview_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewSecretAccess",
            "OpenAPI operationId: createSecret",
            "OpenAPI operationId: listSecrets",
            "OpenAPI operationId: importSecrets",
            "OpenAPI operationId: getSecret",
            "OpenAPI operationId: rotateSecret",
            "OpenAPI operationId: deleteSecret",
            "CLI command: secrets access preview",
            "CLI command: secrets store put",
            "CLI command: secrets store list",
            "CLI command: secrets store get",
            "CLI command: secrets store update",
            "CLI command: secrets store delete",
            "CLI command: run"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "8e09c6061a8b9fb2db2d0d48d605f76b5c365ad2",
      "freshness": "2026-09-02"
    }
  },
  {
    "featureId": "F65",
    "feature": "Dynamic secrets",
    "domain": "Secrets",
    "phase": "P2",
    "priority": 77,
    "contract": {
      "purpose": "Lets an operator understand and safely use dynamic secrets while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/engines",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/engines"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/pages/secrets/DynamicSecretWorkflow.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/DynamicSecretWorkflow.tsx",
            "docs/features/secrets.md"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listDynamicSecretProviders",
            "web/src/pages/secrets/DynamicSecretWorkflow.tsx",
            "internal/server/dynamic_secret_preview_served_test.go",
            "docs/features/secrets.md"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewDynamicSecretLease",
            "web/src/pages/secrets/DynamicSecretWorkflow.tsx",
            "internal/server/dynamic_secret_preview_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/DynamicSecretWorkflow.tsx",
            "internal/server/dod_secret_integrations_runtime_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/DynamicSecretWorkflow.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/DynamicSecretWorkflow.tsx",
            "internal/server/dod_secret_integrations_runtime_test.go",
            "internal/server/dynamic_secret_preview_served_test.go",
            "web/src/__tests__/accept/WIRE-07.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/dod_secret_integrations_runtime_test.go",
            "web/src/__tests__/accept/WIRE-07.test.tsx"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listDynamicSecretProviders",
            "OpenAPI operationId: previewDynamicSecretLease",
            "OpenAPI operationId: issueDynamicSecretLease",
            "OpenAPI operationId: listMyDynamicSecretLeases",
            "OpenAPI operationId: getDynamicSecretLease",
            "OpenAPI operationId: renewDynamicSecretLease",
            "OpenAPI operationId: revokeDynamicSecretLease",
            "OpenAPI operationId: replaceTOTPProviderSeed",
            "CLI command: secrets leases providers",
            "CLI command: secrets leases preview",
            "CLI command: secrets leases issue",
            "CLI command: secrets leases get",
            "CLI command: secrets leases renew",
            "CLI command: secrets leases revoke",
            "CLI command: secrets leases totp-seed"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "d3072f969c4429c2f5c9e18095dd06d10d53f45a",
      "freshness": "2026-09-03"
    }
  },
  {
    "featureId": "F66",
    "feature": "Encryption-as-a-service and KMIP",
    "domain": "Secrets",
    "phase": "P2",
    "priority": 78,
    "contract": {
      "purpose": "Lets an operator understand and safely use encryption-as-a-service and kmip while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/engines",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/engines"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/TransitOperations.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/TransitOperations.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/TransitOperations.tsx",
            "internal/server/transit_served_test.go"
          ]
        },
        "preview": {
          "status": "not_applicable",
          "reason": "Transit operations are explicit bounded requests; incompatible keys are prevented before submission rather than simulated."
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/__tests__/secrets.test.tsx",
            "internal/server/transit_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/TransitOperations.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/TransitOperations.tsx",
            "web/src/__tests__/secrets.test.tsx",
            "internal/server/transit_wiring_test.go",
            "OpenAPI operationId: getTransitPosture"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/TransitOperations.tsx",
            "web/src/__tests__/secrets.test.tsx",
            "internal/api/transit_posture_test.go",
            "internal/server/transit_served_test.go",
            "OpenAPI operationId: listTransitKeyVersions",
            "OpenAPI operationId: getTransitPosture",
            "OpenAPI operationId: verifyTransit"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listTransitKeys",
            "OpenAPI operationId: listTransitKeyVersions",
            "OpenAPI operationId: getTransitPosture",
            "CLI command: transit keys list",
            "CLI command: transit keys versions",
            "CLI command: transit status"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "2cfd187a777d9249c58998b9a87691630abf98ad",
      "freshness": "2026-09-03"
    }
  },
  {
    "featureId": "F67",
    "feature": "PKI as a secrets engine",
    "domain": "Secrets",
    "phase": "P1",
    "priority": 35,
    "contract": {
      "purpose": "Lets an operator understand and safely use pki as a secrets engine while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/engines",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/engines"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/pages/secrets/PKISecretWorkflow.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/PKISecretWorkflow.tsx",
            "internal/api/pki_secret_preview.go"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/PKISecretWorkflow.tsx",
            "internal/api/pki_secret_preview.go",
            "internal/server/pki_secret_preview_served_test.go",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/pki_secret_preview.go",
            "internal/server/pki_secret_preview_served_test.go",
            "web/src/pages/secrets/PKISecretWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/PKISecretWorkflow.tsx",
            "internal/server/pki_secret_preview_served_test.go",
            "internal/server/pki_secret_csr_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/PKISecretWorkflow.tsx",
            "internal/server/pki_secret_preview_served_test.go"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/PKISecretWorkflow.tsx",
            "internal/server/pki_secret_preview_served_test.go",
            "internal/server/pki_secret_csr_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/PKISecretWorkflow.tsx",
            "internal/server/pki_secret_preview_served_test.go",
            "internal/server/pki_secret_csr_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewPKISecret",
            "OpenAPI operationId: issuePKISecret",
            "CLI command: secrets pki preview",
            "CLI command: secrets pki"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F68",
    "feature": "Secret sync / platform integrations",
    "domain": "Secrets",
    "phase": "P2",
    "priority": 79,
    "contract": {
      "purpose": "Lets an operator understand and safely use secret sync / platform integrations while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/sync",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/sync"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretSyncWorkflow.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "POST /api/v1/secrets/syncs/preview (previewSecretSync)",
            "internal/api/secrets_posture.go",
            "internal/api/secret_sync_preview_contract_test.go",
            "internal/server/secrets_sync_served_test.go",
            "internal/cli/command.go",
            "web/src/pages/secrets/SecretSyncWorkflow.tsx",
            "web/src/lib/api.test.ts",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretSyncWorkflow.tsx",
            "internal/server/dod_secret_integrations_runtime_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretSyncWorkflow.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretSyncWorkflow.tsx",
            "internal/server/secrets_sync_served_test.go",
            "internal/server/dod_secret_integrations_runtime_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/dod_secret_integrations_runtime_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getCloudSecretManagerIntegration",
            "OpenAPI operationId: listSecretSyncTargets",
            "OpenAPI operationId: previewSecretSync",
            "OpenAPI operationId: createSecretSyncWorkloadIdentitySource",
            "OpenAPI operationId: listSecretSyncWorkloadIdentitySources",
            "OpenAPI operationId: getSecretSyncWorkloadIdentitySource",
            "OpenAPI operationId: updateSecretSyncWorkloadIdentitySource",
            "OpenAPI operationId: deleteSecretSyncWorkloadIdentitySource",
            "OpenAPI operationId: syncSecret",
            "OpenAPI operationId: getKubernetesSecretOperator",
            "OpenAPI operationId: getSecretWorkloadInjection",
            "OpenAPI operationId: getUnvaultedSecretPosture",
            "CLI command: secrets cloud-secret-managers",
            "CLI command: secrets syncs preview",
            "CLI command: secrets syncs run",
            "CLI command: secrets syncs targets",
            "CLI command: secrets syncs workload-identities create",
            "CLI command: secrets syncs workload-identities list",
            "CLI command: secrets syncs workload-identities get",
            "CLI command: secrets syncs workload-identities update",
            "CLI command: secrets syncs workload-identities delete",
            "CLI command: secrets kubernetes-operator",
            "CLI command: secrets workload-injection",
            "CLI command: secrets unvaulted"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "b1308921543656a5516e6a93243bada0eda2f33b",
      "freshness": "2026-09-03"
    }
  },
  {
    "featureId": "F58",
    "feature": "Platform auth-method framework",
    "domain": "Secrets",
    "phase": "P1",
    "priority": 36,
    "contract": {
      "purpose": "Lets an operator understand and safely use platform auth-method framework while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/access",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/access"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "secrets.enable_api is true and the secrets KEK/server-keyed command digest is available.",
        "At least one tenant-scoped machine auth method has its required verifier and non-empty scopes configured; JWT-family methods require trusted JWKS, AWS IAM requires an account or ARN allowlist, and the builtin HMAC method requires an explicit tenant UUID and least-privilege scopes."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Preview never receives a credential. Execution holds the presented credential and new bearer in wipeable bytes, binds idempotency with a server-keyed digest, never echoes or logs the presented credential, and stores only the new bearer's one-way hash plus a protected idempotency result. The browser clears the presented credential after every attempt and forgets the bearer when its one-time reveal is dismissed. Reports contain metadata and fingerprints only.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "web/src/pages/Secrets.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/MachineAuthWorkflow.tsx",
            "internal/api/machine_login_preview.go",
            "docs/features/secrets.md"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/MachineAuthWorkflow.tsx",
            "web/src/pages/Secrets.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/machine_login_preview.go",
            "internal/api/machine_sessions_served_test.go",
            "web/src/pages/secrets/MachineAuthWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "internal/api/secrets_identity.go",
            "internal/api/mutation.go",
            "internal/api/machine_sessions_served_test.go",
            "internal/server/secrets_served_test.go",
            "web/src/pages/secrets/MachineAuthWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "internal/api/machine_sessions_served_test.go",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/api/machine_login_preview.go",
            "internal/api/machine_sessions_served_test.go",
            "web/src/pages/secrets/MachineAuthWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/api/machine_sessions_served_test.go",
            "internal/server/secrets_served_test.go",
            "web/src/pages/secrets/MachineAuthWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewMachineLogin",
            "OpenAPI operationId: machineLogin",
            "OpenAPI operationId: listMachineAuthMethods",
            "OpenAPI operationId: listMachineSessions",
            "OpenAPI operationId: revokeMachineSession",
            "OpenAPI operationId: revokeOwnMachineSession",
            "OpenAPI operationId: disableMachineAuthMethod",
            "OpenAPI operationId: enableMachineAuthMethod",
            "CLI command: secrets login preview",
            "CLI command: secrets login",
            "CLI command: secrets auth-methods list",
            "CLI command: secrets auth-methods disable",
            "CLI command: secrets auth-methods enable",
            "CLI command: secrets sessions list",
            "CLI command: secrets sessions revoke",
            "CLI command: secrets sessions end"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "760350f8c7f2975802a5d9284e990d7da7040834",
      "freshness": "2026-09-02"
    }
  },
  {
    "featureId": "F60",
    "feature": "Secret sharing and secret-change approvals",
    "domain": "Secrets",
    "phase": "P1",
    "priority": 37,
    "contract": {
      "purpose": "Lets an operator understand and safely use secret sharing and secret-change approvals while tenant, policy, and security authority remain on the server.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/secrets/sharing",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/sharing"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The parity contract contains metadata only. Product workflows may reveal a value once, but reports and evidence never contain the value.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretSharingWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/secret_share_preview.go",
            "internal/server/secret_share_preview_served_test.go",
            "web/src/pages/secrets/SecretSharingWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "web/src/pages/secrets/SecretSharingWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretSharingWorkflow.tsx",
            "internal/server/secret_share_preview_served_test.go"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/SecretSharingWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx",
            "internal/server/secret_share_preview_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/__tests__/secrets.test.tsx",
            "web/src/lib/api.test.ts",
            "internal/server/secret_share_preview_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewShare",
            "OpenAPI operationId: createShare",
            "OpenAPI operationId: redeemShare",
            "OpenAPI operationId: approveSecretChange",
            "CLI command: secrets shares preview",
            "CLI command: secrets shares create",
            "CLI command: secrets shares redeem",
            "CLI command: secrets approvals approve"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "788f297967b9b7d0de018b0e2f9010d39afc85f6",
      "freshness": "2026-09-02"
    }
  },
  {
    "featureId": "F28",
    "feature": "Policy engine",
    "domain": "Policy and governance",
    "phase": "P1",
    "priority": 38,
    "contract": {
      "purpose": "Lets an operator understand and safely use policy engine while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/policy",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/policy"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Policy.tsx",
            "web/src/pages/Identities.tsx",
            "web/src/pages/Risk.tsx",
            "web/src/lib/api.ts"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "web/src/__tests__/route_parity.test.ts"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "web/src/__tests__/route_parity.test.ts"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "web/src/__tests__/route_parity.test.ts"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/__tests__/route_parity.test.ts"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createOwner",
            "OpenAPI operationId: createIssuer",
            "OpenAPI operationId: createIdentity",
            "OpenAPI operationId: transitionIdentity",
            "OpenAPI operationId: approveIdentityAction",
            "OpenAPI operationId: ingestCertificate",
            "OpenAPI operationId: createProfile",
            "OpenAPI operationId: createEnrollmentToken",
            "OpenAPI operationId: createSecret",
            "OpenAPI operationId: rotateSecret",
            "OpenAPI operationId: createShare",
            "OpenAPI operationId: issuePKISecret",
            "OpenAPI operationId: listOwnershipAttribution",
            "OpenAPI operationId: assignOwnership",
            "OpenAPI operationId: getOwnerResponsibility",
            "OpenAPI operationId: answerOwnerRole",
            "OpenAPI operationId: askOwnerRoles",
            "OpenAPI operationId: listOwnerRoleRequests",
            "OpenAPI operationId: getExpiryCoverage",
            "OpenAPI operationId: changeExpiryCoverage",
            "OpenAPI operationId: attestOwner",
            "OpenAPI operationId: listOwnershipExceptions",
            "OpenAPI operationId: grantOwnershipException",
            "OpenAPI operationId: revokeOwnershipException",
            "OpenAPI operationId: dryRunPolicy",
            "OpenAPI operationId: createPolicyVersion",
            "OpenAPI operationId: listPolicyVersions",
            "OpenAPI operationId: activatePolicyVersion",
            "OpenAPI operationId: rollbackPolicyVersion",
            "OpenAPI operationId: listNHIPolicyCompliance",
            "OpenAPI operationId: createAccessChangeRequest",
            "OpenAPI operationId: listAccessChangeRequests",
            "OpenAPI operationId: getAccessChangeRequest",
            "OpenAPI operationId: decideAccessChangeRequest",
            "CLI command: owners create",
            "CLI command: issuers create",
            "CLI command: identities create",
            "CLI command: identities transition",
            "CLI command: identities approve",
            "CLI command: certificates ingest",
            "CLI command: profiles create",
            "CLI command: agents enroll-token",
            "CLI command: secrets store put",
            "CLI command: secrets store update",
            "CLI command: secrets shares create",
            "CLI command: secrets pki",
            "CLI command: owners attribution",
            "CLI command: owners assign",
            "CLI command: owners responsibility",
            "CLI command: owners respond",
            "CLI command: owners ask",
            "CLI command: owners requests",
            "CLI command: owners expiry-coverage show",
            "CLI command: owners expiry-coverage set",
            "CLI command: owners attest",
            "CLI command: owners exceptions list",
            "CLI command: owners exceptions grant",
            "CLI command: owners exceptions revoke",
            "CLI command: policy dry-run",
            "CLI command: policy versions create",
            "CLI command: policy versions list",
            "CLI command: policy versions activate",
            "CLI command: policy versions rollback",
            "CLI command: nhi policy compliance",
            "CLI command: access requests create",
            "CLI command: access requests list",
            "CLI command: access requests get",
            "CLI command: access requests decide"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F29",
    "feature": "Notification integrations",
    "domain": "Policy and governance",
    "phase": "P2",
    "priority": 80,
    "contract": {
      "purpose": "Lets an operator understand and safely use notification integrations while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/notifications",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/notifications"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Notifications.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Notifications.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Notifications.tsx",
            "web/src/__tests__/accept/DESIGN-003.test.tsx",
            "internal/server/notifications_served_test.go"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewNotificationRoutingPolicy",
            "CLI command: notifications routing-policies preview",
            "internal/api/notification_routing_preview_contract_test.go",
            "internal/server/notifications_served_test.go",
            "web/src/pages/Notifications.tsx",
            "web/src/__tests__/accept/DESIGN-003.test.tsx",
            "exact-candidate run: live browser qualification"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Notifications.tsx",
            "internal/server/notifications_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Notifications.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Notifications.tsx",
            "web/src/__tests__/accept/C10-3.test.tsx",
            "internal/server/notifications_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/notifications_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createNotificationChannel",
            "OpenAPI operationId: listNotificationChannels",
            "OpenAPI operationId: getNotificationChannel",
            "OpenAPI operationId: updateNotificationChannel",
            "OpenAPI operationId: deleteNotificationChannel",
            "OpenAPI operationId: testNotificationChannel",
            "OpenAPI operationId: createNotificationRoutingPolicy",
            "OpenAPI operationId: previewNotificationRoutingPolicy",
            "OpenAPI operationId: listNotificationRoutingPolicies",
            "OpenAPI operationId: getNotificationRoutingPolicy",
            "OpenAPI operationId: updateNotificationRoutingPolicy",
            "OpenAPI operationId: deleteNotificationRoutingPolicy",
            "OpenAPI operationId: listNotifications",
            "OpenAPI operationId: getNotification",
            "OpenAPI operationId: markNotificationRead",
            "OpenAPI operationId: acceptExpiryNotice",
            "OpenAPI operationId: handOffExpiryNotice",
            "OpenAPI operationId: resolveExpiryNotice",
            "OpenAPI operationId: requeueNotification",
            "OpenAPI operationId: previewNotificationRouting",
            "CLI command: notifications channels",
            "CLI command: notifications channels create",
            "CLI command: notifications channels get",
            "CLI command: notifications channels update",
            "CLI command: notifications channels delete",
            "CLI command: notifications channels test",
            "CLI command: notifications routing-policies create",
            "CLI command: notifications routing-policies preview",
            "CLI command: notifications routing-policies list",
            "CLI command: notifications routing-policies get",
            "CLI command: notifications routing-policies update",
            "CLI command: notifications routing-policies delete",
            "CLI command: notifications list",
            "CLI command: notifications get",
            "CLI command: notifications read",
            "CLI command: notifications accept",
            "CLI command: notifications handoff",
            "CLI command: notifications resolve",
            "CLI command: notifications requeue",
            "CLI command: notifications routing-preview"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "8f4ef7afb32e643e766b6a9dd8701dcd648c6d5b",
      "freshness": "2026-09-04"
    }
  },
  {
    "featureId": "F62",
    "feature": "Cryptographic compliance reporting & posture dashboards",
    "domain": "Policy and governance",
    "phase": "P2",
    "priority": 81,
    "contract": {
      "purpose": "Lets an operator understand and safely use cryptographic compliance reporting & posture dashboards while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/policy",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/policy"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Policy.tsx",
            "web/src/pages/policy/ComplianceReportingPanels.tsx",
            "web/src/__tests__/policy.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewComplianceReportSchedule",
            "CLI command: compliance report-schedules preview",
            "internal/api/compliance_report_schedule_contract_test.go",
            "internal/projections/compliance_reporting_api_test.go",
            "web/src/pages/Policy.tsx",
            "web/src/__tests__/policy.test.tsx",
            "exact-candidate run: live",
            "exact-candidate run: browser"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Policy.tsx",
            "internal/projections/compliance_reporting_api_test.go",
            "exact-candidate run: live"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/policy/ComplianceReportingPanels.tsx",
            "OpenAPI operationId: listComplianceReportSchedules",
            "OpenAPI operationId: getComplianceInventoryReport",
            "exact-candidate run: browser"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: pauseComplianceReportSchedule",
            "OpenAPI operationId: resumeComplianceReportSchedule",
            "CLI command: compliance report-schedules pause",
            "CLI command: compliance report-schedules resume",
            "internal/projections/compliance_reporting_api_test.go",
            "web/src/pages/Policy.tsx",
            "web/src/__tests__/policy.test.tsx",
            "exact-candidate run: live",
            "exact-candidate run: browser"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/governance_seam_test.go",
            "internal/projections/compliance_reporting_api_test.go",
            "web/src/pages/policy/ComplianceReportingPanels.tsx",
            "exact-candidate run: live"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getComplianceEvidencePack",
            "OpenAPI operationId: getComplianceInventoryReport",
            "OpenAPI operationId: getNHIComplianceReport",
            "OpenAPI operationId: previewComplianceReportSchedule",
            "OpenAPI operationId: createComplianceReportSchedule",
            "OpenAPI operationId: listComplianceReportSchedules",
            "OpenAPI operationId: pauseComplianceReportSchedule",
            "OpenAPI operationId: resumeComplianceReportSchedule",
            "OpenAPI operationId: startNHIReviewCampaign",
            "OpenAPI operationId: listNHIReviewCampaigns",
            "OpenAPI operationId: getNHIReviewCampaign",
            "OpenAPI operationId: decideNHIReviewItem",
            "OpenAPI operationId: generateNHIReviewCampaign",
            "OpenAPI operationId: erasePrivacySubject",
            "OpenAPI operationId: listPrivacySubjectErasures",
            "OpenAPI operationId: exportPrivacySubject",
            "OpenAPI operationId: getPrivacyCatalog",
            "CLI command: compliance evidence-pack",
            "CLI command: compliance inventory-report",
            "CLI command: compliance nhi-report",
            "CLI command: compliance report-schedules preview",
            "CLI command: compliance report-schedules create",
            "CLI command: compliance report-schedules list",
            "CLI command: compliance report-schedules pause",
            "CLI command: compliance report-schedules resume",
            "CLI command: access reviews start",
            "CLI command: access reviews list",
            "CLI command: access reviews get",
            "CLI command: access reviews decide",
            "CLI command: access reviews generate",
            "CLI command: privacy erasures erase",
            "CLI command: privacy erasures list",
            "CLI command: privacy export",
            "CLI command: privacy catalog"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "8ad04f5aed809bd291072844cc2b008daadd3661",
      "freshness": "2026-09-04"
    }
  },
  {
    "featureId": "F8",
    "feature": "RBAC",
    "domain": "Policy and governance",
    "phase": "P0",
    "priority": 7,
    "contract": {
      "purpose": "Lets an operator understand and safely use rbac while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/admin/access",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/admin/access"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/auth/AuthProvider.tsx",
            "web/src/components/AppShell.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/access/RoleChange.tsx",
            "web/src/pages/access/CustomRoleDialog.tsx",
            "web/src/pages/AdminAccessJourney.tsx",
            "internal/server/access_admin_served_test.go",
            "web/src/__tests__/capability_ways.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/AdminAccessJourney.tsx",
            "web/src/pages/access/CustomRoleDialog.tsx",
            "internal/server/access_admin_served_test.go",
            "web/src/__tests__/capability_ways.test.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/AdminAccessJourney.tsx",
            "web/src/pages/access/CustomRoleDialog.tsx",
            "web/src/__tests__/capability_ways.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/pages/AdminAccessJourney.tsx",
            "internal/server/access_admin_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listOwners",
            "OpenAPI operationId: createOwner",
            "OpenAPI operationId: listCertificates",
            "OpenAPI operationId: createSecret",
            "OpenAPI operationId: aiQuery",
            "OpenAPI operationId: listAccessRoles",
            "OpenAPI operationId: getOIDCMappingStatus",
            "OpenAPI operationId: listMembers",
            "OpenAPI operationId: upsertMember",
            "OpenAPI operationId: updateOwnProfile",
            "OpenAPI operationId: offboardMember",
            "OpenAPI operationId: listCapabilities",
            "CLI command: owners list",
            "CLI command: owners create",
            "CLI command: owners import",
            "CLI command: owners ownership-conflicts",
            "CLI command: owners resolve-conflict",
            "CLI command: owners cmdb-schedule set",
            "CLI command: owners cmdb-schedule show",
            "CLI command: owners cmdb-schedule run",
            "CLI command: issuance-requests open",
            "CLI command: issuance-requests list",
            "CLI command: issuance-requests approve",
            "CLI command: issuance-requests deny",
            "CLI command: issuance-requests cancel",
            "CLI command: issuance-requests prepare",
            "CLI command: issuance-requests complete",
            "CLI command: issuance-requests intake-schedule set",
            "CLI command: issuance-requests intake-schedule show",
            "CLI command: mdm devices",
            "CLI command: mdm trace",
            "CLI command: mdm poll-schedule set",
            "CLI command: mdm poll-schedule show",
            "CLI command: agents upgrade-campaign show",
            "CLI command: agents upgrade-campaign start",
            "CLI command: agents upgrade-campaign pause",
            "CLI command: agents upgrade-campaign resume",
            "CLI command: agents upgrade-ring",
            "CLI command: brand show",
            "CLI command: certificates list",
            "CLI command: secrets store put",
            "CLI command: ai query",
            "CLI command: access roles",
            "CLI command: access oidc-mapping",
            "CLI command: access members list",
            "CLI command: access members upsert",
            "CLI command: access profile set",
            "CLI command: access members offboard",
            "CLI command: access members signed-in",
            "CLI command: access members end-sessions",
            "CLI command: capabilities list"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F9",
    "feature": "Audit log surfaces",
    "domain": "Policy and governance",
    "phase": "P0",
    "priority": 9,
    "contract": {
      "purpose": "Lets an operator understand and safely use audit log surfaces while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/audit",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/audit"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Audit.tsx",
            "web/src/__tests__/audit_feeds.test.tsx",
            "internal/server/audit_feed_served_test.go"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewAuditFeed",
            "internal/api/audit.go",
            "internal/server/audit_feed_served_test.go",
            "web/src/pages/Audit.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/projections/audit_e2e_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/server/audit_feed_served_test.go",
            "web/src/pages/Audit.tsx",
            "web/src/__tests__/audit_feeds.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/projections/audit_e2e_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: searchAudit",
            "OpenAPI operationId: exportAudit",
            "OpenAPI operationId: getAuditVerificationKeys",
            "OpenAPI operationId: previewAuditFeed",
            "OpenAPI operationId: putAuditFeed",
            "OpenAPI operationId: listAuditFeeds",
            "CLI command: audit events",
            "CLI command: audit export",
            "CLI command: audit verification-keys",
            "CLI command: audit verify",
            "CLI command: audit feeds preview",
            "CLI command: audit feeds set",
            "CLI command: audit feeds list"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "21284297a4eecc8d0cdf5c08619594bd83c3af09",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F10",
    "feature": "REST API",
    "domain": "Platform and API",
    "phase": "P0",
    "priority": 10,
    "contract": {
      "purpose": "Lets an operator understand and safely use rest api while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/integrate/api",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/integrate/api"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/ApiExplorer.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/ApiExplorer.tsx"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/ApiExplorer.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/ApiExplorer.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/ApiExplorer.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/ApiExplorer.tsx"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/__tests__/route_parity.test.ts"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/__tests__/route_parity.test.ts"
          ]
        },
        "automate": {
          "status": "not_applicable",
          "reason": "The API playground exposes automation; it is not itself a headless automation target."
        }
      },
      "owner": "platform",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F11",
    "feature": "CLI",
    "domain": "Platform and API",
    "phase": "P3",
    "priority": 82,
    "contract": {
      "purpose": "Lets an operator understand and safely use cli while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/integrate",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/integrate"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Platform.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Platform.tsx"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This is an evidence or inventory workflow; configuration is owned by the originating capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only workflow has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "This workflow reads tenant-scoped state and performs no product mutation."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Platform.tsx"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A read-only view cannot leave an external effect that requires rollback."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/cli/cli_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "CLI command: acme eab disable",
            "CLI command: acme eab enable",
            "CLI command: acme eab list",
            "CLI command: agents enroll-token",
            "CLI command: agents list",
            "CLI command: ai query",
            "CLI command: ai rca",
            "CLI command: audit events",
            "CLI command: audit export",
            "CLI command: certificates get",
            "CLI command: certificates ingest",
            "CLI command: certificates list",
            "CLI command: graph blast-radius",
            "CLI command: graph trust-stores",
            "CLI command: migrations assess",
            "CLI command: ca keys retirement",
            "CLI command: ca keys reprotect",
            "CLI command: ca keys reprotect plan",
            "CLI command: ca keys reprotect plan get",
            "CLI command: ca keys reprotect preview",
            "CLI command: ca keys retire",
            "CLI command: owners unowned",
            "CLI command: graph nodes",
            "CLI command: graph query",
            "CLI command: graph reachable",
            "CLI command: identities approve",
            "CLI command: identities approve issue",
            "CLI command: identities approve revoke",
            "CLI command: identities approve rotate",
            "CLI command: identities create",
            "CLI command: identities get",
            "CLI command: identities list",
            "CLI command: identities transition",
            "CLI command: issuers create",
            "CLI command: issuers get",
            "CLI command: issuers capabilities",
            "CLI command: issuers list",
            "CLI command: mcp call",
            "CLI command: mcp tools",
            "CLI command: operations bulkheads",
            "CLI command: operations jobs",
            "CLI command: owners create",
            "CLI command: owners delete",
            "CLI command: owners get",
            "CLI command: owners list",
            "CLI command: owners update",
            "CLI command: platform system",
            "CLI command: posture adcs",
            "CLI command: posture adcs drift",
            "CLI command: privacy export",
            "CLI command: privacy retention list",
            "CLI command: privacy retention run",
            "CLI command: profiles create",
            "CLI command: profiles get-version",
            "CLI command: profiles list",
            "CLI command: risk credentials",
            "CLI command: scale ha-issuance",
            "CLI command: scale orchestration",
            "CLI command: secrets login",
            "CLI command: secrets pki",
            "CLI command: secrets shares create",
            "CLI command: secrets shares redeem",
            "CLI command: secrets store delete",
            "CLI command: secrets store get",
            "CLI command: secrets store list",
            "CLI command: secrets store put",
            "CLI command: secrets store update"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F12",
    "feature": "Web UI",
    "domain": "Platform and API",
    "phase": "P0",
    "priority": 2,
    "contract": {
      "purpose": "Lets an operator understand and safely use web ui while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/components/AppShell.tsx",
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/components/AppShell.tsx",
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This foundation row describes the served web console itself; feature-specific configuration belongs to each product capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only foundation row has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "Feature-specific console mutations are evaluated on their own capability rows."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/components/AppShell.tsx",
            "internal/webui/served_console_test.go"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "Feature-specific recovery is evaluated on each mutating capability row."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/webui/served_console_test.go"
          ]
        },
        "automate": {
          "status": "not_applicable",
          "reason": "No separate automation surface is required for this read-only product view."
        }
      },
      "owner": "platform",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F13",
    "feature": "SSO/OIDC",
    "domain": "Platform and API",
    "phase": "P0",
    "priority": 11,
    "contract": {
      "purpose": "Lets an operator understand and safely use sso/oidc while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/login",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/login"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Login.tsx",
            "web/src/auth/AuthProvider.tsx",
            "web/src/components/AppShell.tsx",
            "web/src/pages/Platform.tsx",
            "web/src/lib/api.ts"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/components/TenantSignInPanel.tsx",
            "ee/provider/take_on_served_test.go",
            "web/src/__tests__/capability_ways.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/api/auth_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/components/TenantSignInPanel.tsx",
            "ee/provider/take_on_served_test.go",
            "web/src/__tests__/capability_ways.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/api/auth_test.go"
          ]
        },
        "automate": {
          "status": "not_applicable",
          "reason": "The catalog declares no supported API or CLI automation surface for this capability."
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F14",
    "feature": "Single-binary distribution",
    "domain": "Platform and API",
    "phase": "P3",
    "priority": 83,
    "contract": {
      "purpose": "Lets an operator understand and safely use single-binary distribution while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/admin/system",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/admin/system"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This is an evidence or inventory workflow; configuration is owned by the originating capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only workflow has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "This workflow reads tenant-scoped state and performs no product mutation."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A read-only view cannot leave an external effect that requires rollback."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/api/platform_distribution_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getEditions",
            "OpenAPI operationId: getPlatformDistribution",
            "OpenAPI operationId: getPlatformSystem",
            "CLI command: editions status",
            "CLI command: platform distribution"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "maintain",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-08-25"
    }
  },
  {
    "featureId": "F15",
    "feature": "Encrypted control-plane transport",
    "domain": "Platform and API",
    "phase": "P0",
    "priority": 12,
    "contract": {
      "purpose": "Lets an operator understand and safely use encrypted control-plane transport while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/admin/system",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/admin/system"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This is an evidence or inventory workflow; configuration is owned by the originating capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only workflow has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "This workflow reads tenant-scoped state and performs no product mutation."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/components/ConnectionsPanel.tsx",
            "internal/server/system_connections.go",
            "internal/server/system_connections_test.go",
            "web/src/__tests__/capability_ways.test.tsx"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A read-only view cannot leave an external effect that requires rollback."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/config/tls_test.go"
          ]
        },
        "automate": {
          "status": "not_applicable",
          "reason": "No separate automation surface is required for this read-only product view."
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F40",
    "feature": "Multi-tenant deployment topology",
    "domain": "Platform and API",
    "phase": "P0",
    "priority": 13,
    "contract": {
      "purpose": "Lets an operator understand and safely use multi-tenant deployment topology while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/admin/system",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/admin/system"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core_with_licensed_extensions",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/components/AppShell.tsx",
            "web/src/pages/Platform.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "ee/web/src/pages/platform/ManagedTenantProvisioning.tsx",
            "ee/web/src/pages/platform/ManagedTenantProvisioning.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "ee/web/src/pages/platform/ManagedTenantProvisioning.tsx",
            "ee/web/src/pages/platform/ManagedTenantProvisioning.test.tsx",
            "internal/server/managed_offering_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "ee/providerservices/managed_offering_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "ee/providerservices/managed_offering_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listOwners",
            "OpenAPI operationId: listCertificates",
            "OpenAPI operationId: listSecrets",
            "OpenAPI operationId: searchAudit",
            "OpenAPI operationId: getEnterpriseSupportStatus",
            "OpenAPI operationId: getManagedOfferingStatus",
            "OpenAPI operationId: provisionManagedTenant",
            "OpenAPI operationId: getTenantKeyDomain",
            "OpenAPI operationId: migrateTenantKeyDomain",
            "OpenAPI operationId: sealTenantKeyDomain",
            "OpenAPI operationId: unsealTenantKeyDomain",
            "OpenAPI operationId: rotateTenantKeyDomain",
            "CLI command: owners list",
            "CLI command: certificates list",
            "CLI command: secrets store list",
            "CLI command: audit events",
            "CLI command: support enterprise",
            "CLI command: managed-offering status",
            "CLI command: managed-offering tenants provision",
            "CLI command: platform tenant-key-domain status",
            "CLI command: platform tenant-key-domain migrate",
            "CLI command: platform tenant-key-domain seal",
            "CLI command: platform tenant-key-domain unseal",
            "CLI command: platform tenant-key-domain rotate",
            "CLI command: usage evidence"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F41",
    "feature": "Cross-cluster / multi-region federation",
    "domain": "Platform and API",
    "phase": "P3",
    "priority": 84,
    "contract": {
      "purpose": "Lets an operator understand and safely use cross-cluster / multi-region federation while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/admin/system",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/admin/system"
      ],
      "permissionAuthority": "feature-specific served authorization boundary",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "Regions are added and promoted in the settings of each server, followed by a restart. That is a deployment act on the hosts, not a console action; the console says so beside the regional picture."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "Regions are added and promoted in the settings of each server, followed by a restart. That is a deployment act on the hosts, not a console action; the console says so beside the regional picture. The product has no dry run of a promotion."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "Regions are added and promoted in the settings of each server, followed by a restart. That is a deployment act on the hosts, not a console action; the console says so beside the regional picture."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "ee/federation/federation_served_test.go"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Platform.tsx",
            "internal/server/system_readout.go",
            "internal/server/system_connections_test.go"
          ]
        },
        "automate": {
          "status": "not_applicable",
          "reason": "The catalog declares no supported API or CLI automation surface for this capability."
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F20",
    "feature": "Plugin SDK with capability sandboxing",
    "domain": "Extensibility and plugins",
    "phase": "P2",
    "priority": 85,
    "contract": {
      "purpose": "Lets an operator understand and safely use plugin sdk with capability sandboxing while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/admin/system",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/admin/system"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "Extensions are loaded from signed files on the server or relay that runs them, and approved there. A browser session must not be able to add code to a host; the console says where this is done."
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Connectors.tsx",
            "web/src/__tests__/connectors.test.tsx"
          ]
        },
        "execute": {
          "status": "not_applicable",
          "reason": "Extensions are loaded from signed files on the server or relay that runs them, and approved there. A browser session must not be able to add code to a host; the console says where this is done."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "An extension is taken away by deleting its files where it runs and restarting; the console says so under the relay extensions. No browser action removes code from a host."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/plugins_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listExternalCAs",
            "OpenAPI operationId: issueExternalCA",
            "CLI command: external-cas list",
            "CLI command: external-cas issue"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F21",
    "feature": "Credential graph",
    "domain": "Graph, query, and AI",
    "phase": "P0",
    "priority": 14,
    "contract": {
      "purpose": "Lets an operator understand and safely use credential graph while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/graph",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/graph"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "read_only",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Graph.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "internal/graph/graph.go",
            "internal/projections/graph_api_test.go",
            "web/src/pages/Graph.tsx",
            "web/src/pages/GraphExpert.tsx",
            "web/src/__tests__/graph-design.test.tsx"
          ]
        },
        "configure": {
          "status": "not_applicable",
          "reason": "This is an evidence or inventory workflow; configuration is owned by the originating capability."
        },
        "preview": {
          "status": "not_applicable",
          "reason": "This read-only workflow has no external effect to preview."
        },
        "execute": {
          "status": "not_applicable",
          "reason": "This workflow reads tenant-scoped state and performs no product mutation."
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Graph.tsx"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A read-only view cannot leave an external effect that requires rollback."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/projections/graph_api_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getGraph",
            "OpenAPI operationId: graphReachable",
            "OpenAPI operationId: graphBlastRadius",
            "OpenAPI operationId: graphQuery",
            "CLI command: graph nodes",
            "CLI command: graph reachable",
            "CLI command: graph blast-radius",
            "CLI command: graph crypto-readiness",
            "CLI command: graph crypto-readiness actions create",
            "CLI command: graph crypto-readiness export",
            "CLI command: graph query",
            "CLI command: graph who-can-reach",
            "CLI command: graph path"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "0c46a615a0b139c7e360548c14df09a496f04b7a",
      "freshness": "2026-08-28"
    }
  },
  {
    "featureId": "F75",
    "feature": "Unified semantic query layer",
    "domain": "Graph, query, and AI",
    "phase": "P1",
    "priority": 39,
    "contract": {
      "purpose": "Lets an operator understand and safely use unified semantic query layer while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/assistant",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/assistant"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/aisurface_served_test.go"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx",
            "web/src/__tests__/assistant.test.tsx",
            "internal/server/aisurface_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "A question only reads, so there is nothing to undo. A refused or failed question shows why, and can be asked again."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/aisurface_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: aiQuery",
            "OpenAPI operationId: aiRCA",
            "OpenAPI operationId: graphQuery",
            "CLI command: ai query",
            "CLI command: ai rca",
            "CLI command: graph query"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F76",
    "feature": "Pluggable AI model adapter",
    "domain": "Graph, query, and AI",
    "phase": "P1",
    "priority": 40,
    "contract": {
      "purpose": "Lets an operator understand and safely use pluggable ai model adapter while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/assistant",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/assistant"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx",
            "web/src/__tests__/assistant.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx",
            "internal/server/aisurface_served_test.go",
            "web/src/__tests__/assistant.test.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx",
            "web/src/__tests__/assistant.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/aisurface_model_config_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: aiStatus",
            "OpenAPI operationId: aiQuery",
            "OpenAPI operationId: aiRCA",
            "CLI command: ai status",
            "CLI command: ai query",
            "CLI command: ai rca"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F77",
    "feature": "Grounded RCA and natural-language query",
    "domain": "Graph, query, and AI",
    "phase": "P1",
    "priority": 41,
    "contract": {
      "purpose": "Lets an operator understand and safely use grounded rca and natural-language query while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/assistant",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/assistant"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx"
          ]
        },
        "preview": {
          "status": "not_applicable",
          "reason": "An investigation only reads records and changes nothing, so there is no effect to preview. What leaves for a model is shown under the runtime details."
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/server/aisurface_served_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx",
            "web/src/__tests__/assistant.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/server/aisurface_served_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: aiRCA",
            "CLI command: ai rca"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F78",
    "feature": "trstctl MCP server",
    "domain": "Graph, query, and AI",
    "phase": "P1",
    "priority": 42,
    "contract": {
      "purpose": "Lets an operator understand and safely use trstctl mcp server while tenant, policy, and security authority remain on the server.",
      "tool": "platform_integrations",
      "classification": "supporting",
      "releaseBlocking": false,
      "consoleRoute": "/assistant",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/assistant"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "Configuration, deployment, or edition prerequisite is named by the served capability evidence."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Assistant.tsx"
          ]
        },
        "preview": {
          "status": "not_applicable",
          "reason": "The console calls read tools only; a read has no effect to preview. Tools that change something are refused on this page."
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "internal/api/aisurface_contract_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "not_applicable",
          "reason": "The console calls read tools only, so there is nothing to undo. A refused or rate-limited call shows why and when to try again."
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "internal/api/aisurface_contract_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listMCPTools",
            "OpenAPI operationId: callMCPTool",
            "CLI command: mcp tools",
            "CLI command: mcp call"
          ]
        }
      },
      "owner": "platform",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "73b871089f46e4cc9e95ca10473b9ae5872a53cd",
      "freshness": "2026-12-28"
    }
  },
  {
    "featureId": "F79",
    "feature": "Privacy and data-subject controls",
    "domain": "Policy and governance",
    "phase": "P0",
    "priority": 83,
    "contract": {
      "purpose": "Lets an operator understand and safely use privacy and data-subject controls while tenant, policy, and security authority remain on the server.",
      "tool": "operations",
      "classification": "primary",
      "releaseBlocking": false,
      "consoleRoute": "/privacy",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/privacy"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [],
      "sideEffects": "mixed",
      "secretDataHandling": "Tenant-scoped operational metadata only; secret values and private-key bytes never enter this contract or its reports.",
      "maturity": "complete_vertical_slice",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Privacy.tsx",
            "web/src/__tests__/accept/U6-3.test.tsx"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "internal/api/privacy.go",
            "internal/api/privacy_review_contract_test.go",
            "internal/server/privacy_subject_erasure_served_test.go",
            "internal/server/privacy_retention_served_test.go",
            "web/src/pages/Privacy.tsx",
            "web/src/__tests__/accept/U6-3.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts",
            "docs/coverage_test.go"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "web/src/lib/navigation.ts"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "internal/api/privacy.go",
            "internal/api/privacy_review_contract_test.go",
            "internal/orchestrator/privacy_retention.go",
            "internal/server/privacy_subject_erasure_served_test.go",
            "internal/server/privacy_retention_served_test.go",
            "web/src/pages/Privacy.tsx",
            "web/src/__tests__/accept/U6-3.test.tsx"
          ]
        },
        "verify": {
          "status": "complete",
          "evidence": [
            "docs/coverage_test.go"
          ]
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: erasePrivacySubject",
            "OpenAPI operationId: previewPrivacySubjectErasure",
            "OpenAPI operationId: listPrivacySubjectErasures",
            "OpenAPI operationId: previewPrivacyRetention",
            "OpenAPI operationId: enforcePrivacyRetention",
            "OpenAPI operationId: listPrivacyRetentionRuns",
            "OpenAPI operationId: attestPrivacyArchiveErasure",
            "OpenAPI operationId: listPrivacyArchiveErasureAttestations",
            "OpenAPI operationId: exportPrivacySubject",
            "OpenAPI operationId: getPrivacyCatalog",
            "CLI command: privacy erasures erase",
            "CLI command: privacy erasures preview",
            "CLI command: privacy erasures list",
            "CLI command: privacy retention preview",
            "CLI command: privacy retention run",
            "CLI command: privacy retention list",
            "CLI command: privacy archives attest",
            "CLI command: privacy archives list",
            "CLI command: privacy export",
            "CLI command: privacy catalog"
          ]
        }
      },
      "owner": "operations",
      "targetCheckpoint": "frontend-convergence",
      "candidateSHA": "57b52ac2e149078381f137192093838316f8e516",
      "freshness": "2026-09-04"
    }
  },
  {
    "featureId": "F80",
    "feature": "AWS IAM decoy keys",
    "domain": "Secrets",
    "phase": "P1",
    "priority": 84,
    "contract": {
      "purpose": "Plant no-permission IAM decoy keys and detect their use through tenant-scoped CloudTrail evidence and critical alerts.",
      "tool": "secrets",
      "classification": "primary",
      "releaseBlocking": true,
      "consoleRoute": "/secrets/engines",
      "navigationEntrypoints": [
        "tool navigation",
        "task search",
        "/secrets/engines"
      ],
      "permissionAuthority": "internal/api route registry and feature authorization manifest",
      "edition": "core",
      "dependencies": [
        "An operator attaches a tenant-owned AWS account, IAM writer credentials, CloudTrail reader credentials, and monitored Regions."
      ],
      "sideEffects": "mixed",
      "secretDataHandling": "The IAM secret access key is revealed once in the plant response; inventory, incidents, audit, and parity reports contain metadata only.",
      "maturity": "partial_workflow",
      "stages": {
        "discover": {
          "status": "complete",
          "evidence": [
            "web/src/pages/Secrets.tsx",
            "web/src/pages/secrets/AWSHoneyTokenWorkflow.tsx"
          ]
        },
        "understand": {
          "status": "complete",
          "evidence": [
            "web/src/pages/secrets/AWSHoneyTokenWorkflow.tsx",
            "docs/features/secrets.md"
          ]
        },
        "configure": {
          "status": "complete",
          "evidence": [
            "internal/config/secret_integrations.go",
            "docs/features/secrets.md",
            "OpenAPI operationId: listAWSHoneyAccounts"
          ]
        },
        "preview": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: previewAWSHoneyToken",
            "internal/server/aws_honeytoken_served_test.go",
            "web/src/pages/secrets/AWSHoneyTokenWorkflow.tsx",
            "web/src/__tests__/secrets.test.tsx"
          ]
        },
        "execute": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: createAWSHoneyToken",
            "internal/server/aws_honeytoken_served_test.go",
            "web/src/pages/secrets/AWSHoneyTokenWorkflow.tsx"
          ]
        },
        "observe": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: getAWSHoneyToken",
            "web/src/pages/secrets/AWSHoneyTokenWorkflow.tsx",
            "internal/server/aws_honeytoken_served_test.go"
          ]
        },
        "recover": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: rearmAWSHoneyToken",
            "OpenAPI operationId: retireAWSHoneyToken",
            "internal/projections/dynamic_secret_revocation_privacy_test.go",
            "web/src/pages/secrets/AWSHoneyTokenWorkflow.tsx"
          ]
        },
        "verify": {
          "status": "blocked",
          "evidence": [],
          "reason": "Creating, watching and retiring a decoy key is proved against a signed local stand-in for IAM and CloudTrail. How quickly a real AWS account shows the key and its use, and its quotas, can only be checked in an AWS account that the operator owns."
        },
        "automate": {
          "status": "complete",
          "evidence": [
            "OpenAPI operationId: listAWSHoneyAccounts",
            "OpenAPI operationId: previewAWSHoneyToken",
            "OpenAPI operationId: createAWSHoneyToken",
            "OpenAPI operationId: listAWSHoneyTokens",
            "OpenAPI operationId: getAWSHoneyToken",
            "OpenAPI operationId: rearmAWSHoneyToken",
            "OpenAPI operationId: retireAWSHoneyToken",
            "CLI command: secrets honeytokens aws plant",
            "CLI command: secrets honeytokens aws retire",
            "CLI command: secrets honeytokens aws preview"
          ]
        }
      },
      "owner": "secrets",
      "targetCheckpoint": "aws-decoy-completion",
      "candidateSHA": "2984557ed9ffc5b348307641676c10e80b667b4b",
      "freshness": "2026-10-03"
    }
  }
] as const satisfies readonly CanonicalCapability[];
