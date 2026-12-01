package com.touchque.spring;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.internal.Crypto;
import com.touchque.internal.Json;
import com.touchque.resources.Webhook;
import example.app.TestApp;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The starter in a running app against the shared fake API: guard, relay, webhooks and MCP. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("open")
class StarterTest {
    private static final String RESOURCE = "https://mcp.acme.example/mcp";
    private static final FakeApi API = FakeApi.get();
    private final HttpClient http = HttpClient.newHttpClient();

    @LocalServerPort
    int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry r) {
        r.add("touchque.api-key", () -> "tq_test_key");
        r.add("touchque.api-secret", () -> "test_secret");
        r.add("touchque.base-url", () -> API.baseUrl);
        r.add("touchque.mcp.issuer", () -> API.baseUrl + "/mcp-as");
        r.add("touchque.mcp.resource", () -> RESOURCE);
        r.add("touchque.mcp.tools.search_tickets", () -> "tickets:read");
        r.add("touchque.mcp.tools.delete_ticket", () -> "tickets:delete");
    }

    @BeforeEach
    void reset() throws Exception {
        API.post("/__test/reset", Map.of());
        API.post("/__test/link", Map.of("user", "jane@acme.com"));
        TestApp.EVENTS.clear();
        TestApp.FAIL_NEXT_EVENT.set(false);
        TestApp.ERROR_BODIES.set(0);
        TestApp.ERROR_BODY_THROWS.set(false);
        TestApp.ERROR_BODY_RESULT.set(null);
    }

    private HttpResponse<String> send(String method, String path, Object body, Map<String, String> headers) throws Exception {
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body instanceof String s ? s : Json.write(Json.toNode(body))));
        if (body != null) req.header("Content-Type", "application/json");
        headers.forEach(req::header);
        return http.send(req.build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void requireTouchqueWaitsForThePhoneThenRunsOnce() throws Exception {
        HttpResponse<String> first = send("POST", "/transfer", Map.of("amount", "250 EUR"), Map.of());
        assertEquals(202, first.statusCode());
        assertEquals("no-store", first.headers().firstValue("Cache-Control").orElse(null));
        JsonNode step = Json.parse(first.body());
        assertEquals(List.of("waiting", "47"), List.of(step.get("touchque").get("state").asText(), step.get("touchque").get("number").asText()));
        JsonNode calls = API.get("/__test/calls");
        assertEquals(Json.parse("[{\"label\":\"Amount\",\"value\":\"250 EUR\"}]"), calls.get(calls.size() - 1).get("body").get("details"));
        String token = step.get("token").asText();
        assertEquals(202, send("POST", "/transfer", Map.of("amount", "250 EUR"), Map.of("X-Touchque-Token", token)).statusCode());
        API.post("/__test/approve", Map.of("via", "DEVICE"));
        HttpResponse<String> done = send("POST", "/transfer", Map.of("amount", "250 EUR"), Map.of("X-Touchque-Token", token));
        assertEquals(200, done.statusCode());
        assertEquals(Json.parse("{\"ok\":true,\"amount\":\"250 EUR\",\"via\":\"push\"}"), Json.parse(done.body()));
        int replay = send("POST", "/transfer", Map.of("amount", "250 EUR"), Map.of("X-Touchque-Token", token)).statusCode();
        assertTrue(List.of(403, 408, 409).contains(replay), "replay answered " + replay);
        // A token is bound to the details it was approved with.
        assertEquals(202, send("POST", "/transfer", Map.of("amount", "9999 EUR"), Map.of("X-Touchque-Token", token)).statusCode());

        API.post("/__test/opts", Map.of("frozen", true));
        HttpResponse<String> frozen = send("POST", "/transfer", Map.of("amount", "1 EUR"), Map.of());
        assertEquals(423, frozen.statusCode());
        assertEquals("900", frozen.headers().firstValue("Retry-After").orElse(null));
    }

    @Test
    void requireTouchqueForwardsTheDeviceRiskHeaderNeverTheBody() throws Exception {
        Map<String, Object> withField = Map.of("amount", "250 EUR", "touchque_request_id", "body-1");
        assertEquals(202, send("POST", "/transfer", withField, Map.of("X-Touchque-Device", "hdr-1")).statusCode());
        assertEquals(202, send("POST", "/transfer", withField, Map.of()).statusCode());
        List<JsonNode> pushes = new ArrayList<>();
        for (JsonNode c : API.get("/__test/calls")) {
            if ("/login/request".equals(c.path("path").asText())) pushes.add(c.get("body"));
        }
        assertEquals(2, pushes.size());
        assertEquals("hdr-1", pushes.get(0).path("deviceRiskRequestId").asText());
        // The body belongs to the controller: without the header nothing is sent, and passkeyCapable only when set.
        assertTrue(!pushes.get(1).has("deviceRiskRequestId") && !pushes.get(0).has("passkeyCapable"), pushes.toString());
    }

    @Test
    void errorBodyKeepsTheAppsErrorShapeForRefusalsOnly() throws Exception {
        // The bean's object, with the step under "touchque" (no token): 401 without a signed-in user.
        HttpResponse<String> anonymous = send("POST", "/account", Map.of(), Map.of());
        assertEquals(401, anonymous.statusCode());
        assertEquals("no-store", anonymous.headers().firstValue("Cache-Control").orElse(null));
        assertTrue(anonymous.headers().firstValue("Content-Type").orElse("").startsWith("application/json"));
        assertEquals(Json.parse("{\"message\":\"Sign in first.\",\"code\":\"unauthenticated\",\"touchque\":{\"state\":\"blocked\",\"reason\":\"unauthenticated\"}}"),
                Json.parse(anonymous.body()));
        assertEquals(List.of("blocked", "unauthenticated"), List.of(anonymous.headers().firstValue("X-Touchque-State").orElse(""),
                anonymous.headers().firstValue("X-Touchque-Reason").orElse("")));
        assertEquals(1, TestApp.ERROR_BODIES.get());

        // Never for a 202 step or an approval.
        HttpResponse<String> waiting = send("POST", "/account", Map.of(), Map.of("X-Test-User", "jane@acme.com"));
        assertEquals(202, waiting.statusCode());
        assertTrue(waiting.headers().firstValue("X-Touchque-State").isEmpty());
        String token = Json.parse(waiting.body()).get("token").asText();
        API.post("/__test/approve", Map.of("via", "DEVICE"));
        HttpResponse<String> done = send("POST", "/account", Map.of(), Map.of("X-Test-User", "jane@acme.com", "X-Touchque-Token", token));
        assertEquals(Json.parse("{\"ok\":true,\"via\":\"DEVICE\"}"), Json.parse(done.body()));
        assertEquals(1, TestApp.ERROR_BODIES.get());

        // The status and headers stay.
        API.post("/__test/opts", Map.of("frozen", true));
        HttpResponse<String> frozen = send("POST", "/account", Map.of(), Map.of("X-Test-User", "jane@acme.com"));
        assertEquals(List.of(423, "900", "no-store"), List.of(frozen.statusCode(), frozen.headers().firstValue("Retry-After").orElse(""),
                frozen.headers().firstValue("Cache-Control").orElse("")));
        assertEquals(Json.parse("{\"message\":\"Too many rejected approvals. Try again later.\",\"code\":\"frozen\","
                + "\"touchque\":{\"state\":\"frozen\",\"retryAfter\":900,\"caseCode\":\"REF-USE\"}}"), Json.parse(frozen.body()));

        // An action's own errorBody wins; a value that is not an object is sent as it is.
        HttpResponse<String> transfer = send("POST", "/transfer", Map.of("amount", "1 EUR"), Map.of());
        assertEquals(List.of(423, "900", "\"refused: frozen\""), List.of(transfer.statusCode(), transfer.headers().firstValue("Retry-After").orElse(""), transfer.body()));
        // The state is in a header, since this body has no "touchque".
        assertEquals(List.of("frozen", ""), List.of(transfer.headers().firstValue("X-Touchque-State").orElse(""), transfer.headers().firstValue("X-Touchque-Reason").orElse("")));
        assertTrue(transfer.headers().firstValue("Content-Type").orElse("").startsWith("application/json"));

        // A callback that throws, a checked exception included: the default body.
        TestApp.ERROR_BODY_THROWS.set(true);
        HttpResponse<String> fallback = send("POST", "/account", Map.of(), Map.of("X-Test-User", "jane@acme.com"));
        assertEquals(423, fallback.statusCode());
        JsonNode body = Json.parse(fallback.body());
        assertEquals(List.of("frozen", false, true), List.of(body.get("touchque").get("state").asText(), body.has("message"), body.has("token")));
    }

    @Test
    void anErrorBodyResultTheObjectMapperCannotWriteSendsTheDefaultBody() throws Exception {
        API.post("/__test/opts", Map.of("frozen", true));
        Map<String, Object> cycle = new HashMap<>();
        cycle.put("self", cycle);
        Map<String, Object> deep = new HashMap<>();
        Map<String, Object> level = deep;
        for (int i = 0; i < 1500; i++) {
            Map<String, Object> next = new HashMap<>();
            level.put("n", next);
            level = next;
        }
        // A cycle never ends; 1,500 levels pass a tree conversion but not the 1,000-level limit of the answer written.
        for (Object result : List.of(cycle, deep)) {
            TestApp.ERROR_BODY_RESULT.set(result);
            HttpResponse<String> res = send("POST", "/account", Map.of(), Map.of("X-Test-User", "jane@acme.com"));
            assertEquals(List.of(423, "900", "frozen", "no-store"), List.of(res.statusCode(), res.headers().firstValue("Retry-After").orElse(""),
                    res.headers().firstValue("X-Touchque-State").orElse(""), res.headers().firstValue("Cache-Control").orElse("")));
            JsonNode body = Json.parse(res.body());
            assertEquals(List.of("frozen", true, false), List.of(body.get("touchque").get("state").asText(), body.has("token"), body.has("n")));
        }
        assertEquals(2, TestApp.ERROR_BODIES.get());
    }

    /** What two answers must share: two guard runs differ only in the token and the request's id and expiry. */
    static List<Object> answer(HttpResponse<String> res) {
        JsonNode body = Json.parse(res.body());
        boolean token = body instanceof ObjectNode o && o.has("token");
        if (body instanceof ObjectNode o) {
            o.remove("token");
            if (o.get("touchque") instanceof ObjectNode step) {
                step.remove("requestId");
                step.remove("expiresAt");
            }
        }
        return Arrays.asList(res.statusCode(), res.headers().firstValue("Content-Type").orElse("").startsWith("application/json"),
                res.headers().firstValue("Cache-Control").orElse(null), res.headers().firstValue("Retry-After").orElse(null),
                res.headers().firstValue("X-Touchque-State").orElse(null), res.headers().firstValue("X-Touchque-Reason").orElse(null), token, body);
    }

    @Test
    void aGuardInsideAHandlerAnswersExactlyLikeTheAdapters() throws Exception {
        API.post("/__test/link", Map.of("user", "handler@acme.com"));
        Map<String, String> jane = Map.of("X-Test-User", "jane@acme.com");
        Map<String, String> other = Map.of("X-Test-User", "handler@acme.com");
        List<Integer> statuses = new ArrayList<>();
        for (Map<String, Object> scenario : List.<Map<String, Object>>of(Map.of(), Map.of("blocked", "geo_policy"), Map.of("rateLimited", true), Map.of("frozen", true))) {
            Map<String, Object> opts = new HashMap<>(Map.of("blocked", false, "rateLimited", false, "frozen", false));
            opts.putAll(scenario);
            API.post("/__test/opts", opts);
            // With an errorBody: @RequireTouchque with the app's TouchqueErrorBody bean, and the handler passing that bean to Guard.response.
            List<Object> adapter = answer(send("POST", "/account", Map.of(), jane));
            assertEquals(adapter, answer(send("POST", "/handler/LOGIN?errorBody=true", Map.of(), jane)));
            // Without one: the relay's POST /login, and the handler with Guard.response(r, null).
            List<Object> relay = answer(send("POST", "/touchque/login", Map.of(), other));
            assertEquals(relay, answer(send("POST", "/handler/LOGIN", Map.of(), other)));
            statuses.add((Integer) adapter.get(0));
            statuses.add((Integer) relay.get(0));
        }
        // 500 misconfigured: an action the API does not know.
        API.post("/__test/opts", Map.of("blocked", false, "rateLimited", false, "frozen", false));
        List<Object> misconfigured = answer(send("POST", "/undefined", Map.of(), jane));
        assertEquals(misconfigured, answer(send("POST", "/handler/NOT_DEFINED?errorBody=true", Map.of(), jane)));
        statuses.add((Integer) misconfigured.get(0));
        assertEquals(List.of(202, 202, 403, 403, 429, 429, 423, 423, 500), statuses);
        assertEquals(Json.parse("{\"message\":\"Two-factor approval is not configured correctly.\",\"code\":\"misconfigured\","
                + "\"touchque\":{\"state\":\"blocked\",\"reason\":\"misconfigured\"}}"), misconfigured.get(7));
    }

    @Test
    void relayRoutes() throws Exception {
        HttpResponse<String> login = send("POST", "/touchque/login", Map.of(), Map.of("X-Test-User", "jane@acme.com"));
        assertEquals(202, login.statusCode(), login.body());
        String token = Json.parse(login.body()).get("token").asText();
        API.post("/__test/approve", Map.of("via", "DEVICE"));
        HttpResponse<String> done = send("POST", "/touchque/login", Map.of(), Map.of("X-Test-User", "jane@acme.com", "X-Touchque-Token", token));
        assertEquals(200, done.statusCode(), done.body());
        assertEquals("jane@acme.com", done.headers().firstValue("X-Signed-In").orElse(null));
        assertEquals(404, send("POST", "/touchque/nope", Map.of(), Map.of()).statusCode());
        assertEquals(400, send("POST", "/touchque/login", "{not json", Map.of("X-Test-User", "jane@acme.com")).statusCode());
    }

    /** The bodies the fake API got on {@code path}, in order. */
    static List<JsonNode> bodies(String path) throws Exception {
        List<JsonNode> out = new ArrayList<>();
        for (JsonNode call : API.get("/__test/calls")) {
            if (path.equals(call.get("path").asText())) out.add(call.get("body"));
        }
        return out;
    }

    static final String IPHONE_SAFARI = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
            + "Version/18.1 Mobile/15E148 Safari/604.1";

    @Test
    void aFirstTimeQrIsAskedForWithTheIpAndUserAgentOfThePush() throws Exception {
        // @RequireTouchque for a user with no phone: the push request, then the first-time QR, for the same request.
        HttpResponse<String> guarded = send("POST", "/account", Map.of(), Map.of("X-Test-User", "new-phone@acme.com", "User-Agent", IPHONE_SAFARI,
                "X-Forwarded-For", "203.0.113.99"));
        assertEquals(List.of(202, "enroll"), List.of(guarded.statusCode(), Json.parse(guarded.body()).get("touchque").get("state").asText()));
        // The relay: POST /login for a user with no phone, and /enroll/start for a signed-in one (generate, then reset while that QR is up).
        HttpResponse<String> login = send("POST", "/touchque/login", Map.of(), Map.of("X-Test-User", "relay-new@acme.com", "User-Agent", IPHONE_SAFARI));
        assertEquals(List.of(202, "enroll"), List.of(login.statusCode(), Json.parse(login.body()).get("touchque").get("state").asText()));
        Map<String, String> signedIn = Map.of("X-Test-Signed-In", "enroll@acme.com", "User-Agent", IPHONE_SAFARI, "X-Forwarded-For", "203.0.113.99");
        assertEquals(200, send("POST", "/touchque/enroll/start", Map.of(), signedIn).statusCode());
        HttpResponse<String> renewed = send("POST", "/touchque/enroll/start", Map.of(), signedIn);
        assertEquals(List.of(200, "data:image/png;base64,QR2-enroll@acme.com"), List.of(renewed.statusCode(), Json.parse(renewed.body()).get("qrCodeDataUrl").asText()));
        // Every one with the address the container sees (X-Forwarded-For is not trusted without server.forward-headers-strategy)
        // and the browser's User-Agent: the same pair the push request got.
        List<JsonNode> sent = new ArrayList<>(bodies("/login/request"));
        sent.addAll(bodies("/auth/generate-secret"));
        sent.addAll(bodies("/auth/secret/reset"));
        assertEquals(2 + 4 + 1, sent.size());
        for (JsonNode b : sent) assertEquals(List.of("127.0.0.1", IPHONE_SAFARI), List.of(b.path("clientIp").asText(), b.path("userAgent").asText()), b.toString());
        // Not signed in: no QR.
        assertEquals(401, send("POST", "/touchque/enroll/start", Map.of(), Map.of()).statusCode());
    }

    private static String signed(ObjectNode payload) {
        payload.put("signature", Crypto.hmacHex("test_secret", Webhook.canonicalize(Json.write(payload))));
        return Json.write(payload);
    }

    @Test
    void webhooksAreVerifiedOnce() throws Exception {
        String body = signed(Json.object().put("event", "APPROVAL_REVOKED").put("requestId", "r1").put("timestamp", Instant.now().toString()).put("jti", "j-" + System.nanoTime()));
        HttpResponse<String> ok = send("POST", "/webhooks/touchque", body, Map.of());
        assertEquals(200, ok.statusCode());
        assertEquals(Json.parse("{\"received\":true}"), Json.parse(ok.body()));
        assertEquals("r1", TestApp.EVENTS.get(0).get("requestId").asText());
        assertEquals(Json.parse("{\"received\":true,\"duplicate\":true}"), Json.parse(send("POST", "/webhooks/touchque", body, Map.of()).body()));
        assertEquals(1, TestApp.EVENTS.size());
        assertEquals(401, send("POST", "/webhooks/touchque", body.replace("\"r1\"", "\"r2\""), Map.of()).statusCode());
        assertEquals(405, send("GET", "/webhooks/touchque", null, Map.of()).statusCode());
    }

    @Test
    void aWebhookTheListenerFailedOnRunsAgainWhenRetried() throws Exception {
        String body = signed(Json.object().put("event", "APPROVAL_REVOKED").put("requestId", "r3").put("timestamp", Instant.now().toString()).put("jti", "j-" + System.nanoTime()));
        TestApp.FAIL_NEXT_EVENT.set(true);
        assertEquals(500, send("POST", "/webhooks/touchque", body, Map.of()).statusCode());
        assertEquals(0, TestApp.EVENTS.size());
        // Touchque retries the same delivery (same jti): it is not a duplicate, the listener runs.
        HttpResponse<String> retry = send("POST", "/webhooks/touchque", body, Map.of());
        assertEquals(Json.parse("{\"received\":true}"), Json.parse(retry.body()));
        assertEquals("r3", TestApp.EVENTS.get(0).get("requestId").asText());
        assertEquals(Json.parse("{\"received\":true,\"duplicate\":true}"), Json.parse(send("POST", "/webhooks/touchque", body, Map.of()).body()));
        assertEquals(1, TestApp.EVENTS.size());
    }

    private String mcpToken(String scope) throws Exception {
        return API.post("/__test/mcp-token", Map.of("aud", RESOURCE, "scope", scope)).get("token").asText();
    }

    @Test
    void mcpMetadataTokensAndTools() throws Exception {
        HttpResponse<String> meta = send("GET", "/.well-known/oauth-protected-resource/mcp", null, Map.of());
        assertEquals(200, meta.statusCode());
        assertEquals(RESOURCE, Json.parse(meta.body()).get("resource").asText());
        HttpResponse<String> none = send("POST", "/mcp", Map.of("tool", "search_tickets"), Map.of());
        assertEquals(401, none.statusCode());
        assertEquals("Bearer resource_metadata=\"https://mcp.acme.example/.well-known/oauth-protected-resource/mcp\"", none.headers().firstValue("WWW-Authenticate").orElse(null));
        String token = mcpToken("tickets:read");
        HttpResponse<String> ok = send("POST", "/mcp", Map.of("tool", "search_tickets"), Map.of("Authorization", "Bearer " + token));
        assertEquals(200, ok.statusCode(), ok.body());
        assertEquals("user-1", Json.parse(ok.body()).get("sub").asText());
        HttpResponse<String> denied = send("POST", "/mcp", Map.of("tool", "delete_ticket"), Map.of("Authorization", "Bearer " + token));
        assertEquals(403, denied.statusCode());
        assertTrue(denied.headers().firstValue("WWW-Authenticate").orElse("").contains("scope=\"tickets:delete\""));
    }
}
