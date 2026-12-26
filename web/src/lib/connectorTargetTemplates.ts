// Connector-aware starting points for the "Add destination" configuration.
//
// The dialog used to seed every connector with the same two-field example
// ({credential_ref, host}), which matches no served connector schema. A cold
// operator then had to discover the real keys from the docs table and, for an
// external CA, the host-custody keys the endpoint preview requires. Each
// template below mirrors the required target config fields the control plane
// validates (see docs/features/deployment-connectors.md) and, for host-executed
// families, the custody and verification keys the enrolled host agent honors.
// Values are placeholders an operator replaces; secret fields are references,
// never values.

const HOST_FILE_PATHS: Record<string, string> = {
  nginx: "/etc/nginx/tls",
  apache: "/etc/apache2/tls",
  caddy: "/etc/caddy/tls",
  traefik: "/etc/traefik/tls",
  postgresql: "/var/lib/postgresql/tls",
  mysql: "/etc/mysql/tls",
  rabbitmq: "/etc/rabbitmq/tls",
  elasticsearch: "/etc/elasticsearch/tls",
  tomcat: "/etc/tomcat/tls",
};

const hostVerification = {
  verify_address: "service.example.com:443",
  verify_server_name: "service.example.com",
};

const hostCustody = { executor: "agent", required_agent_role: "host" };

export function defaultTargetConfigObject(connector: string): Record<string, string | string[]> {
  const name = connector.trim().toLowerCase();
  const filePath = HOST_FILE_PATHS[name];
  if (filePath) {
    return {
      ...hostCustody,
      cert_path: `${filePath}/server.crt`,
      key_path: `${filePath}/server.key`,
      ...(name === "traefik" ? { config_path: "/etc/traefik/dynamic.yml" } : {}),
      ...hostVerification,
    };
  }
  switch (name) {
    case "files":
      // Any service without a connector of its own. chain_path and bundle_path
      // are optional too; the actions are names in the host's profile.
      return {
        ...hostCustody,
        cert_path: "/etc/redis/tls/server.crt",
        key_path: "/etc/redis/tls/server.key",
        test_action: "redis-config-test",
        reload_action: "redis-reload",
        verify_address: "cache.example.com:6379",
        verify_server_name: "cache.example.com",
      };
    case "haproxy":
      return { ...hostCustody, crt_path: "/etc/haproxy/tls/server.pem", config_path: "/etc/haproxy/haproxy.cfg", ...hostVerification };
    case "iis":
      // The agent matches the binding and folder exactly against its host
      // profile: one literal IP and port, and the machine's MY store by default.
      return { ...hostCustody, binding: "10.0.0.14:443", import_dir: "C:/ProgramData/trstctl/iis-service", ...hostVerification };
    case "postfix":
      return {
        ...hostCustody,
        postfix_cert_path: "/etc/postfix/tls/server.crt",
        postfix_key_path: "/etc/postfix/tls/server.key",
        dovecot_cert_path: "/etc/dovecot/tls/server.crt",
        dovecot_key_path: "/etc/dovecot/tls/server.key",
      };
    case "java-keystore":
      return {
        ...hostCustody,
        keystore_path: "/etc/app/tls/keystore.p12",
        keystore_password_ref: "secret://connectors/keystore-password",
        alias: "server",
        format: "pkcs12",
        reload_action: "java-tls-reload",
        ...hostVerification,
      };
    case "k8s_secret":
      // The in-cluster agent generates the key and writes this Secret; the
      // server refuses the target without executor=agent.
      return {
        ...hostCustody,
        namespace: "payments",
        secret_name: "payments-web-tls",
        verify_address: "ingress-nginx-controller.ingress-nginx.svc:443",
        verify_server_name: "service.example.com",
      };
    case "envoy":
      return { endpoint: "http://127.0.0.1:9901", secret_name: "server_cert" };
    case "f5":
      return {
        endpoint: "https://bigip.example.com",
        client_ssl_profile: "clientssl-service",
        username: "trstctl",
        password_ref: "secret://connectors/f5-password",
      };
    case "netscaler":
    case "a10":
      return { endpoint: `https://${name}.example.com`, username: "trstctl", password_ref: `secret://connectors/${name}-password` };
    case "cisco":
      // The ISE node a deploy binds on and the roles its certificate serves
      // make the destination rollback- and readback-capable; without them a
      // deploy imports in place.
      return {
        endpoint: "https://ise.example.com",
        username: "trstctl",
        password_ref: "secret://connectors/cisco-password",
        node_hostname: "ise-01",
        certificate_roles: ["eap"],
      };
    case "kemp":
      return { endpoint: `https://${name}.example.com`, token_ref: `secret://connectors/${name}-token` };
    case "fortigate":
      return { endpoint: "https://fortigate.example.com", token_ref: "secret://connectors/fortigate-token", bind_to: "admin" };
    case "paloalto":
      return {
        endpoint: "https://firewall.example.com",
        api_key_ref: "secret://connectors/paloalto-api-key",
        ssl_tls_profile: "web-tls",
        commit_admin: "trstctl",
      };
    case "aws-acm":
      return {
        endpoint: "https://acm.us-east-1.amazonaws.com",
        region: "us-east-1",
        access_key_id: "AKIA...",
        secret_access_key_ref: "secret://connectors/aws-secret-access-key",
      };
    case "azure-keyvault":
      return { endpoint: "https://vault.vault.azure.net", oauth_credentials_ref: "secret://connectors/azure-application" };
    case "gcp-certificate-manager":
      return {
        endpoint: "https://certificatemanager.googleapis.com",
        project: "my-project",
        location: "global",
        oauth_credentials_ref: "secret://connectors/google-offline",
        certificate_map_entry: "web-map/web-entry",
      };
    default:
      return { credential_ref: `secret://connectors/${name || "connector"}`, host: "edge-1.internal" };
  }
}

export function defaultTargetConfig(connector: string): string {
  return JSON.stringify(defaultTargetConfigObject(connector), null, 2);
}
