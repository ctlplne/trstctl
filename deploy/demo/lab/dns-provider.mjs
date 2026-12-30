export async function ensureDNSProvider(api) {
  const listed = await api("GET", "/api/v1/acme/dns-01/provider-configs?limit=100");
  const existing = (listed.items ?? []).find((item) => item.name === "Local Pebble DNS validation");
  if (existing) {
    if (existing.provider === "webhook" && existing.config?.endpoint === "http://127.0.0.1:8056") {
      throw new Error("The retained Local Pebble DNS validation row uses the old loopback webhook. Follow the retained-lab DNS update in deploy/demo/lab/README.md.");
    }
    return existing;
  }
  return api("POST", "/api/v1/acme/dns-01/provider-configs", {
    name: "Local Pebble DNS validation",
    provider: "webhook",
    zone: "partner-lab.example.com",
    config: { endpoint: "http://10.254.235.2:8056", propagation_timeout_seconds: 10 },
    allow_private_endpoint: true,
    private_egress_cidrs: ["10.254.235.2/32"],
    credential_refs: {},
    caa_issuer_domain: "trstctl.partner-lab.example.com",
    allowed_methods: ["dns-01"],
    allow_wildcards: false,
    allow_upstream_dv: true,
  }, "partner-lab-dns-provider-v2-local-propagation");
}
