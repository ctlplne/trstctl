import { describe, expect, it } from "vitest";

import { defaultTargetConfig, defaultTargetConfigObject } from "@/lib/connectorTargetTemplates";

const HOST_FAMILIES = [
  "nginx",
  "apache",
  "caddy",
  "traefik",
  "postgresql",
  "mysql",
  "rabbitmq",
  "elasticsearch",
  "tomcat",
  "haproxy",
  "iis",
  "postfix",
  "java-keystore",
  "k8s_secret",
];
const ALL = [
  ...HOST_FAMILIES,
  "envoy",
  "f5",
  "netscaler",
  "a10",
  "cisco",
  "kemp",
  "fortigate",
  "paloalto",
  "aws-acm",
  "azure-keyvault",
  "gcp-certificate-manager",
  "unknown-plugin",
];

describe("connector target templates", () => {
  it("emits valid JSON for every connector family", () => {
    for (const name of ALL) {
      const parsed = JSON.parse(defaultTargetConfig(name)) as Record<string, unknown>;
      expect(Object.keys(parsed).length).toBeGreaterThan(0);
      for (const value of Object.values(parsed)) {
        const strings = Array.isArray(value) ? value : [value];
        for (const item of strings) expect(typeof item).toBe("string");
      }
    }
  });

  it("seeds host-executed families with host key custody so an external CA can be used", () => {
    for (const name of HOST_FAMILIES) {
      const cfg = defaultTargetConfigObject(name);
      expect(cfg.executor).toBe("agent");
      expect(cfg.required_agent_role).toBe("host");
    }
    expect(defaultTargetConfigObject("apache")).toMatchObject({
      cert_path: "/etc/apache2/tls/server.crt",
      key_path: "/etc/apache2/tls/server.key",
      verify_server_name: "service.example.com",
    });
    expect(defaultTargetConfigObject("haproxy")).toMatchObject({ crt_path: "/etc/haproxy/tls/server.pem", config_path: "/etc/haproxy/haproxy.cfg" });
    // The real host preview refuses Traefik without the file-provider document:
    // changing its referenced cert/key files alone does not activate the leaf.
    expect(defaultTargetConfigObject("traefik")).toMatchObject({
      cert_path: "/etc/traefik/tls/server.crt",
      key_path: "/etc/traefik/tls/server.key",
      config_path: "/etc/traefik/dynamic.yml",
    });
    // A wildcard or named binding, or the "My" spelling, is refused by the agent.
    expect(defaultTargetConfigObject("iis")).toMatchObject({ binding: "10.0.0.14:443", import_dir: "C:/ProgramData/trstctl/iis-service" });
    expect(defaultTargetConfigObject("iis")).not.toHaveProperty("store");
    expect(defaultTargetConfigObject("k8s_secret")).toMatchObject({ namespace: "payments", secret_name: "payments-web-tls" });
    expect(defaultTargetConfigObject("java-keystore")).toMatchObject({
      alias: "server",
      format: "pkcs12",
      reload_action: "java-tls-reload",
      verify_address: "service.example.com:443",
      verify_server_name: "service.example.com",
    });
  });

  it("never seeds a secret value, only references", () => {
    for (const name of ALL) {
      for (const [key, value] of Object.entries(defaultTargetConfigObject(name))) {
        if (key.endsWith("_ref")) expect(typeof value === "string" && value.startsWith("secret://")).toBe(true);
        expect(["password", "token", "api_key", "secret_access_key"]).not.toContain(key);
      }
    }
  });

  it("keeps control-plane-executed families on their documented fields", () => {
    expect(defaultTargetConfigObject("f5")).toMatchObject({ client_ssl_profile: "clientssl-service", password_ref: "secret://connectors/f5-password" });
    expect(defaultTargetConfigObject("aws-acm")).toMatchObject({ region: "us-east-1", secret_access_key_ref: "secret://connectors/aws-secret-access-key" });
    expect(defaultTargetConfigObject("f5").executor).toBeUndefined();
  });
});

describe("cisco template", () => {
  it("seeds the ISE node and certificate roles that make the destination re-bindable", () => {
    expect(defaultTargetConfigObject("cisco")).toMatchObject({ node_hostname: "ise-01", certificate_roles: ["eap"] });
  });
});
