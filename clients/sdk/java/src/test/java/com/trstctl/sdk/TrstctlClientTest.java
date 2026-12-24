package com.trstctl.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

public final class TrstctlClientTest {
  public static void main(String[] args) throws Exception {
    testGeneratedSchemaMetadataIsCommitted();
    testIdSegmentRefusesTraversal();
    testIssueAndSecretRoundTripSendsAuthTenantAndIdempotency();
    testProblemErrorParsesRetryAfterAndRetries();
    testRetryPreservesGeneratedMutationIdempotency();
    testWorkloadHandoffPreservesExactSignedIDAndAbsentLegacyField();
    testRevokeCertificatesHonorsRetryAfterAndKeepsItsKey();
    testOwnerProfileCertificateAndApprovalHelpers();
  }

  // The owner, profile, certificate and approval helpers use the served routes, and
  // waiting for an approval polls the pending list until the request leaves it.
  private static void testOwnerProfileCertificateAndApprovalHelpers() throws Exception {
    List<String> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
    AtomicInteger pendingAnswers = new AtomicInteger(2);
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", exchange -> {
      String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
      String query = exchange.getRequestURI().getRawQuery();
      seen.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath() + (query == null ? "" : "?" + query)
          + " key=" + exchange.getRequestHeaders().getFirst("Idempotency-Key") + (body.isEmpty() ? "" : " " + body));
      if (exchange.getRequestURI().getPath().equals("/api/v1/approval-requests")) {
        write(exchange, 200, pendingAnswers.decrementAndGet() >= 0 ? "{\"items\":[{\"id\":\"ap-1\"}]}" : "{\"items\":[]}");
        return;
      }
      if (exchange.getRequestMethod().equals("DELETE")) {
        exchange.sendResponseHeaders(204, -1);
        exchange.close();
        return;
      }
      write(exchange, 200, "{\"items\":[]}");
    });
    server.start();
    try {
      TrstctlClient client = TrstctlClient.builder().baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
          .token("fixture-token").maxAttempts(1).build();
      client.createOwner(Map.of("kind", "team", "name", "sre"), "k-create");
      client.getOwner("o-1");
      client.updateOwner("o-1", Map.of("kind", "team", "name", "sre"), "k-update");
      client.deleteOwner("o-1", "k-delete");
      client.listOwners(5, "c");
      client.createProfile("web", Map.of("max_validity", "24h"), 3, "k-profile");
      client.listProfiles();
      client.getProfileVersion("web", 2);
      client.listCertificates(Map.of("status", "active"));
      client.getCertificate("c-1");
      String all = String.join("\n", seen);
      for (String want : new String[] {
          "POST /api/v1/owners key=k-create", "GET /api/v1/owners/o-1 ", "PUT /api/v1/owners/o-1 key=k-update",
          "DELETE /api/v1/owners/o-1 key=k-delete", "GET /api/v1/owners?limit=5&cursor=c",
          "\"expected_active_version\":3", "GET /api/v1/profiles key=null", "GET /api/v1/profiles/web/versions/2",
          "GET /api/v1/certificates?status=active", "GET /api/v1/certificates/c-1"}) {
        check(all.contains(want), "request seen: " + want + "\n" + all);
      }
      client.waitForApproval("ap-1", java.time.Duration.ofSeconds(5), java.time.Duration.ofMillis(5));
      long polls = seen.stream().filter(line -> line.contains("/api/v1/approval-requests?")).count();
      check(polls == 3, "approval polled until it left the pending list, polls=" + polls);
      check(seen.stream().anyMatch(line -> line.contains("status=pending")), "approval poll asks for pending requests");
      pendingAnswers.set(1_000_000);
      try {
        client.waitForApproval("ap-1", java.time.Duration.ofMillis(30), java.time.Duration.ofMillis(5));
        throw new AssertionError("wait returned for a request that is still pending");
      } catch (IOException expected) {
        check(expected.getMessage().contains("still pending"), "timeout message");
      }
    } finally {
      server.stop(0);
    }
  }

  // A250: revocation goes to the bulk-revoke route with the reason, and a 503
  // with Retry-After: 1 is waited out and retried with the same key.
  private static void testRevokeCertificatesHonorsRetryAfterAndKeepsItsKey() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    AtomicReference<String> firstKey = new AtomicReference<>();
    AtomicReference<String> secondKey = new AtomicReference<>();
    AtomicReference<String> body = new AtomicReference<>();
    long[] firstAt = new long[1];
    long[] secondAt = new long[1];
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/api/v1/certificates/bulk-revoke", exchange -> {
      int n = calls.incrementAndGet();
      String key = exchange.getRequestHeaders().getFirst("Idempotency-Key");
      body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
      if (n == 1) {
        firstKey.set(key);
        firstAt[0] = System.nanoTime();
        exchange.getResponseHeaders().set("Content-Type", "application/problem+json");
        exchange.getResponseHeaders().set("Retry-After", "1");
        write(exchange, 503, "{\"title\":\"temporarily unavailable\"}");
        return;
      }
      secondKey.set(key);
      secondAt[0] = System.nanoTime();
      write(exchange, 200, "{\"total_matched\":1,\"total_revoked\":1,\"total_skipped\":0,\"total_failed\":0,\"items\":[{\"id\":\"c-1\",\"status\":\"revoked\"}]}");
    });
    server.start();
    try {
      String base = "http://127.0.0.1:" + server.getAddress().getPort();
      TrstctlClient client = TrstctlClient.builder().baseUrl(base).token("fixture-token").maxAttempts(3).build();
      Map<String, Object> revoked = client.revokeCertificates(List.of("c-1"), "superseded", null);
      check(((Number) revoked.get("total_revoked")).intValue() == 1, "revocation result parsed");
      check(calls.get() == 2, "revocation retried exactly once");
      check(firstKey.get() != null && firstKey.get().equals(secondKey.get()), "retry reused the Idempotency-Key");
      check(secondAt[0] - firstAt[0] >= 1_000_000_000L, "retry waited out Retry-After: 1");
      check(body.get().contains("\"certificate_ids\":[\"c-1\"]") && body.get().contains("\"reason\":\"superseded\""), "revocation body");
      try {
        client.revokeCertificates(List.of(), "superseded", null);
        throw new AssertionError("revoking nothing was sent");
      } catch (IllegalArgumentException expected) {
        // refused before any request
      }
    } finally {
      server.stop(0);
    }
  }

  // N0013: a single id that could name another path is refused before any request.
  private static void testIdSegmentRefusesTraversal() {
    for (String bad : new String[] {"", ".", "..", "../x", "a/b", "a\\b", "a\u0000"}) {
      try {
        TrstctlClient.idSegment(bad);
        throw new AssertionError("id segment accepted: " + bad);
      } catch (IllegalArgumentException expected) {
        // refused
      }
    }
    check(TrstctlClient.idSegment("id 1").equals("id%201"), "id segment escaped");
  }

  private static void testGeneratedSchemaMetadataIsCommitted() {
    check(!OpenApiSchemas.NAMES.isEmpty(), "OpenApiSchemas names are generated");
    check(OpenApiSchemas.NAMES.contains("Problem"), "OpenApiSchemas includes the Problem schema");
  }

  private static void testWorkloadHandoffPreservesExactSignedIDAndAbsentLegacyField() throws Exception {
    String id = "spiffe://served.test/_trstctl/v1/tenant/11111111-1111-4111-8111-111111111111/attested/method/k8s_sat/subject/ns/QA/sa/Web";
    AtomicReference<Map<String, Object>> response = new AtomicReference<>();
    AtomicReference<String> method = new AtomicReference<>();
    AtomicReference<String> path = new AtomicReference<>();
    AtomicReference<String> key = new AtomicReference<>();
    AtomicInteger calls = new AtomicInteger();
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", exchange -> {
      calls.incrementAndGet();
      method.set(exchange.getRequestMethod());
      path.set(exchange.getRequestURI().getPath());
      key.set(exchange.getRequestHeaders().getFirst("Idempotency-Key"));
      write(exchange, 200, Json.stringify(response.get()));
    });
    server.start();
    try {
      TrstctlClient client = TrstctlClient.builder().baseUrl("http://127.0.0.1:" + server.getAddress().getPort()).maxAttempts(1).build();
      for (String[] route : new String[][] {
          {"POST", "/api/v1/broker/agent-identities"},
          {"POST", "/api/v1/workloads/attested-issuance"},
          {"POST", "/api/v1/ephemeral"},
          {"GET", "/api/v1/broker/agent-identities/certificate-7"},
          {"GET", "/api/v1/broker/agent-identities"}}) {
        for (boolean retained : new boolean[] {false, true}) {
          // Transport fixtures; served tests inspect independently signed leaves.
          Map<String, Object> row = retained ? Map.of("subject", "friendly-label") : Map.of("subject", "friendly-label", "spiffe_id", id);
          boolean list = route[0].equals("GET") && route[1].endsWith("agent-identities");
          response.set(list ? Map.of("items", List.of(row), "next_cursor", "") : row);
          int before = calls.get();
          Object got = client.request(route[0], route[1], route[0].equals("POST") ? Map.of() : null, Map.of(), null);
          check(response.get().equals(got), "signed ID and absent legacy field are unchanged");
          check(calls.get() == before + 1, "one exact request");
          check(route[0].equals(method.get()) && route[1].equals(path.get()), "workload route unchanged");
          check((key.get() != null) == route[0].equals("POST"), "read versus mutation idempotency unchanged");
        }
      }
    } finally {
      server.stop(0);
    }
  }

  private static void testIssueAndSecretRoundTripSendsAuthTenantAndIdempotency() throws Exception {
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.setExecutor(Executors.newCachedThreadPool());
    server.createContext("/", exchange -> {
      try {
        routeRoundTrip(exchange);
      } catch (Throwable t) {
        byte[] body = ("{\"title\":\"test failed\",\"detail\":\"" + escape(t.toString()) + "\"}").getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/problem+json");
        exchange.sendResponseHeaders(500, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(body);
        }
      }
    });
    server.start();
    try {
      String base = "http://127.0.0.1:" + server.getAddress().getPort();
      try {
        TrstctlClient.builder().baseUrl(base).tenant("tenant-a").maxAttempts(1).build().listSecrets();
        throw new AssertionError("unauthenticated listSecrets unexpectedly succeeded");
      } catch (ProblemException exc) {
        check(exc.httpStatus() == 401, "want 401 problem");
      }

      TrstctlClient client = TrstctlClient.builder()
          .baseUrl(base)
          .token("fixture-token")
          .tenant("tenant-a")
          .maxAttempts(1)
          .build();
      PkiSecret issued = client.issuePkiSecret("java-sdk.unit.test", 300, "issue-1");
      check("SERIAL-1".equals(issued.serial()), "serial parsed");
      check("cert-1".equals(issued.certificateId()), "certificate ID parsed");
      check(issued.certificate().contains("BEGIN CERTIFICATE"), "certificate parsed");
      check(issued.privateKey().contains("BEGIN PRIVATE KEY"), "private key parsed");

      Secret created = client.createSecret("sdk/java/password", "initial-fixture-value", "create-1");
      check(created.version() == 1, "created version");
      Secret read = client.getSecret("sdk/java/password");
      check("initial-fixture-value".equals(read.value()), "read secret value");
      Secret rotated = client.rotateSecret("sdk/java/password", "rotated-fixture-value", "rotate-1");
      check(rotated.version() == 2, "rotated version");
      client.deleteSecret("sdk/java/password", "delete-1");
    } finally {
      server.stop(0);
    }
  }

  private static void testProblemErrorParsesRetryAfterAndRetries() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/retry", exchange -> {
      int n = calls.incrementAndGet();
      if (n == 1) {
        exchange.getResponseHeaders().set("Content-Type", "application/problem+json");
        exchange.getResponseHeaders().set("Retry-After", "0");
        write(exchange, 429, "{\"title\":\"rate limited\",\"detail\":\"slow down\"}");
        return;
      }
      write(exchange, 200, "{\"ok\":true}");
    });
    server.start();
    try {
      String base = "http://127.0.0.1:" + server.getAddress().getPort();
      TrstctlClient client = TrstctlClient.builder().baseUrl(base).maxAttempts(2).build();
      Object got = client.request("GET", "/retry", null, Map.of(), null);
      check(Json.asObject(got).containsKey("ok"), "retry response parsed");
      check(calls.get() == 2, "retry attempted exactly once");
    } finally {
      server.stop(0);
    }
  }

  private static void testRetryPreservesGeneratedMutationIdempotency() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    AtomicReference<String> firstIdempotencyKey = new AtomicReference<>();
    AtomicReference<String> secondIdempotencyKey = new AtomicReference<>();
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/api/v1/secrets/store", exchange -> {
      int n = calls.incrementAndGet();
      String key = exchange.getRequestHeaders().getFirst("Idempotency-Key");
      if (n == 1) {
        firstIdempotencyKey.set(key);
        exchange.getResponseHeaders().set("Content-Type", "application/problem+json");
        exchange.getResponseHeaders().set("Retry-After", "0");
        write(exchange, 503, "{\"title\":\"temporarily unavailable\"}");
        return;
      }
      secondIdempotencyKey.set(key);
      write(exchange, 201, "{\"name\":\"sdk/java/retry\",\"version\":1}");
    });
    server.start();
    try {
      String base = "http://127.0.0.1:" + server.getAddress().getPort();
      TrstctlClient client = TrstctlClient.builder().baseUrl(base).token("fixture-token").maxAttempts(2).build();
      Secret created = client.createSecret("sdk/java/retry", "value", null);
      check(created.version() == 1, "retry mutation response parsed");
      check(calls.get() == 2, "mutation retried exactly once");
      check(firstIdempotencyKey.get() != null && !firstIdempotencyKey.get().isBlank(), "generated Idempotency-Key on first attempt");
      check(firstIdempotencyKey.get().equals(secondIdempotencyKey.get()), "retry reused the generated Idempotency-Key");
    } finally {
      server.stop(0);
    }
  }

  private static void routeRoundTrip(HttpExchange exchange) throws Exception {
    String method = exchange.getRequestMethod();
    String path = exchange.getRequestURI().getPath();
    if ("GET".equals(method) && "/api/v1/secrets/store".equals(path)) {
      if (exchange.getRequestHeaders().getFirst("Authorization") == null) {
        exchange.getResponseHeaders().set("Content-Type", "application/problem+json");
        write(exchange, 401, "{\"title\":\"unauthorized\",\"status\":401}");
        return;
      }
      write(exchange, 200, "{\"items\":[]}");
      return;
    }
    requireHeader(exchange, "Authorization", "Bearer fixture-token");
    requireHeader(exchange, "X-Tenant-ID", "tenant-a");
    if ("POST".equals(method) && "/api/v1/secrets/pki".equals(path)) {
      requireHeader(exchange, "Idempotency-Key", "issue-1");
      write(exchange, 201, "{\"certificate_id\":\"cert-1\",\"serial\":\"SERIAL-1\",\"certificate\":\"-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\",\"private_key\":\"-----BEGIN PRIVATE KEY-----\\nMIIB\\n-----END PRIVATE KEY-----\"}");
      return;
    }
    if ("POST".equals(method) && "/api/v1/secrets/store".equals(path)) {
      requireHeader(exchange, "Idempotency-Key", "create-1");
      write(exchange, 201, "{\"name\":\"sdk/java/password\",\"value\":\"initial-fixture-value\",\"version\":1}");
      return;
    }
    if ("GET".equals(method) && "/api/v1/secrets/store/sdk/java/password".equals(path)) {
      write(exchange, 200, "{\"name\":\"sdk/java/password\",\"value\":\"initial-fixture-value\",\"version\":1}");
      return;
    }
    if ("PUT".equals(method) && "/api/v1/secrets/store/sdk/java/password".equals(path)) {
      requireHeader(exchange, "Idempotency-Key", "rotate-1");
      write(exchange, 200, "{\"name\":\"sdk/java/password\",\"value\":\"rotated-fixture-value\",\"version\":2}");
      return;
    }
    if ("DELETE".equals(method) && "/api/v1/secrets/store/sdk/java/password".equals(path)) {
      requireHeader(exchange, "Idempotency-Key", "delete-1");
      exchange.sendResponseHeaders(204, -1);
      exchange.close();
      return;
    }
    write(exchange, 404, "{\"title\":\"not found\"}");
  }

  private static void requireHeader(HttpExchange exchange, String name, String want) {
    String got = exchange.getRequestHeaders().getFirst(name);
    check(want.equals(got), name + " = " + got + ", want " + want);
  }

  private static void write(HttpExchange exchange, int status, String json) throws IOException {
    byte[] body = json.getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type", status >= 400 ? "application/problem+json" : "application/json");
    exchange.sendResponseHeaders(status, body.length);
    try (OutputStream out = exchange.getResponseBody()) {
      out.write(body);
    }
  }

  private static void check(boolean ok, String message) {
    if (!ok) {
      throw new AssertionError(message);
    }
  }

  private static String escape(String value) {
    return value.replace("\\", "\\\\").replace("\"", "\\\"");
  }
}
