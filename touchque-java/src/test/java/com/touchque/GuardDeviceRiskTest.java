package com.touchque;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.flow.Guard;
import com.touchque.flow.StartOptions;
import com.touchque.internal.Json;
import com.touchque.relay.RelayHandler;
import com.touchque.relay.RelayOptions;
import com.touchque.relay.RelayRequest;
import com.touchque.relay.RelayResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The adapters forward the page's Device risk identification by themselves (the body's
 * touchque_request_id first, then X-Touchque-Device), link the silent check to the push that
 * follows and say passkeyCapable; read back from the shared fake API's records. Same cases as the
 * Node, Go and PHP adapters' tests.
 */
class GuardDeviceRiskTest {
    private static final String USER = "jane@acme.com";
    private final Support.FakeApi api = Support.FakeApi.get();

    @BeforeEach
    void reset() {
        api.reset();
        api.link(USER);
    }

    /** A relay request for USER: body, then header name/value pairs. */
    private static RelayRequest<String> request(String path, ObjectNode body, String... headers) {
        Map<String, String> h = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (int i = 0; i < headers.length; i += 2) h.put(headers[i], headers[i + 1]);
        return new RelayRequest<>("POST", path, body, "203.0.113.7", "Mozilla/5.0", h::get, USER);
    }

    private static ObjectNode body(String field) {
        ObjectNode b = Json.object();
        if (field != null) b.put(Guard.DEVICE_RISK_FIELD, field);
        return b;
    }

    private RelayHandler<String> relay(Function<RelayOptions<String>, RelayOptions<String>> more) {
        return new RelayHandler<>(api.client(), more.apply(new RelayOptions<String>(r -> r).getLoginUser(r -> r).rateLimit(null)));
    }

    private List<JsonNode> bodies(String path) {
        List<JsonNode> out = new ArrayList<>();
        for (JsonNode c : api.calls()) {
            if (path.equals(c.path("path").asText())) out.add(c.get("body"));
        }
        return out;
    }

    private JsonNode lastRequest() {
        ArrayNode all = (ArrayNode) api.get("/__test/requests");
        return all.get(all.size() - 1);
    }

    @Test
    void theRelayForwardsTheHeaderAndTheBodyFieldTheBodyFirstAndPollsSendNothing() {
        RelayHandler<String> relay = relay(o -> o);
        relay.handle(request("/login", body(null), Guard.DEVICE_HEADER, "hdr-1"));
        relay.handle(request("/login", body("body-1"), Guard.DEVICE_HEADER, "hdr-2"));
        relay.handle(request("/login", body(""), Guard.DEVICE_HEADER, "hdr-3"));
        RelayResponse first = relay.handle(request("/login", body(null)));
        // A poll starts nothing and sends nothing.
        RelayResponse poll = relay.handle(request("/login", body("body-2"), Guard.TOKEN_HEADER, first.body().get("token").asText()));
        assertEquals(202, poll.status());

        List<JsonNode> pushes = bodies("/login/request");
        assertEquals(4, pushes.size());
        assertEquals("hdr-1", pushes.get(0).get("deviceRiskRequestId").asText());
        assertEquals("body-1", pushes.get(1).get("deviceRiskRequestId").asText());
        assertEquals("hdr-3", pushes.get(2).get("deviceRiskRequestId").asText());
        assertFalse(pushes.get(3).has("deviceRiskRequestId"), "a page without the tag sends nothing");
        // The relay runs the passkey step through its /passkey/login routes.
        for (JsonNode p : pushes) assertTrue(p.path("passkeyCapable").asBoolean(), p.toString());
        assertTrue(bodies("/risk/check").isEmpty(), "no silent check without silentSignIn");
    }

    @Test
    void riskUnavailableIs503UnavailableWithRetryAfterAndCaseCode() {
        api.opts(Map.of("riskUnavailable", true));
        RelayResponse res = relay(o -> o).handle(request("/login", body(null)));
        assertEquals(503, res.status());
        assertEquals("30", res.header("Retry-After"));
        JsonNode step = res.body().get("touchque");
        assertEquals("blocked", step.path("state").asText());
        assertEquals("unavailable", step.path("reason").asText());
        assertEquals(30, step.path("retryAfter").asInt());
        assertEquals("REF-USE", step.path("caseCode").asText());
    }

    @Test
    void deviceRiskRequiredYourOwnSourceAnEmptyHeaderAndTheCutTo64() {
        relay(o -> o.deviceRiskRequired(true)).handle(request("/login", body(null)));
        relay(o -> o.deviceRisk(r -> null)).handle(request("/login", body("body-1"), Guard.DEVICE_HEADER, "hdr-1"));
        relay(o -> o.deviceRisk(r -> "own-" + r)).handle(request("/login", body("body-1")));
        relay(o -> o).handle(request("/login", body("a".repeat(80))));
        relay(o -> o).handle(request("/login", body(null), Guard.DEVICE_HEADER, ""));
        relay(o -> o.deviceRisk(r -> null).deviceRiskRequired(true)).handle(request("/login", body("body-1")));

        List<JsonNode> pushes = bodies("/login/request");
        assertEquals(6, pushes.size());
        assertEquals("", pushes.get(0).get("deviceRiskRequestId").asText(), "deviceRiskRequired sends an absent identification as ''");
        assertFalse(pushes.get(1).has("deviceRiskRequestId"), "a source that returns null forwards nothing");
        assertEquals("own-" + USER, pushes.get(2).get("deviceRiskRequestId").asText(), "your own source wins");
        assertEquals("a".repeat(64), pushes.get(3).get("deviceRiskRequestId").asText(), "cut to 64");
        assertEquals("", pushes.get(4).get("deviceRiskRequestId").asText(), "an empty header is sent as it came");
        assertEquals("", pushes.get(5).get("deviceRiskRequestId").asText());
    }

    @Test
    void theSilentCheckCarriesTheIdentificationAndThePushNamesTheCheck() {
        RelayHandler<String> relay = relay(o -> o.silentSignIn(Guard.SilentSignIn.on()));
        RelayResponse res = relay.handle(request("/login", body("body-1"), Guard.BROWSER_HEADER, "proof-1"));
        assertEquals(202, res.status(), String.valueOf(res.body()));
        assertEquals("body-1", api.get("/__test/last-check").path("deviceRiskRequestId").asText());
        JsonNode push = bodies("/login/request").get(0);
        String parent = push.path("parentCorrelationId").asText();
        assertEquals("body-1", push.get("deviceRiskRequestId").asText());
        assertFalse(parent.isEmpty(), "the push names the check");
        // The fake keeps only a check it answered for this user.
        assertEquals(parent, lastRequest().path("parentCorrelationId").asText());
    }

    @Test
    void withoutASilentCheckThePushNamesNoParent() {
        relay(o -> o).handle(request("/login", body("body-1"), Guard.BROWSER_HEADER, "proof-1"));
        assertFalse(bodies("/login/request").get(0).has("parentCorrelationId"));
    }

    @Test
    void passkeySignInForwardsTheIdentificationTheAddressAndTheBrowser() throws Exception {
        List<String> seen = new ArrayList<>();
        try (Support.Stub stub = new Support.Stub(s -> {
            seen.add(s.body());
            return Support.Answer.json(200, Map.of("success", true, "externalUsername", USER, "requestId", "req_2"));
        })) {
            TouchqueClient tq = new TouchqueClient(new TouchqueOptions().apiKey("tq_k").apiSecret("s").baseUrl(stub.baseUrl));
            RelayHandler<String> relay = new RelayHandler<>(tq, new RelayOptions<String>(r -> r).rateLimit(null));
            ObjectNode b = body("body-1").put("attemptId", "att_1");
            b.set("response", Json.object().put("id", "x"));
            RelayResponse res = relay.handle(request("/passkey/authenticate/verify", b, Guard.DEVICE_HEADER, "hdr-1"));
            assertEquals(200, res.status(), String.valueOf(res.body()));
        }
        JsonNode sent = Json.parse(seen.get(0));
        assertEquals(List.of("att_1", "body-1", "203.0.113.7", "Mozilla/5.0"), List.of(sent.get("attemptId").asText(),
                sent.get("deviceRiskRequestId").asText(), sent.get("clientIp").asText(), sent.get("userAgent").asText()));
    }

    @Test
    void theOfflineRoutesForwardNoIdentification() {
        RelayHandler<String> relay = relay(o -> o);
        relay.handle(request("/offline/challenge", body("body-1"), Guard.DEVICE_HEADER, "hdr-1"));
        List<JsonNode> challenges = bodies("/offline/challenge");
        assertEquals(1, challenges.size());
        assertFalse(challenges.get(0).has("deviceRiskRequestId"), "Touchque links the push's");
    }

    @Test
    void theGuardReadsTheHeaderAndSaysPasskeyCapableOnlyWhenTold() {
        TouchqueClient tq = api.client();
        Map<String, String> headers = Map.of(Guard.DEVICE_HEADER, "hdr-1");
        Guard.Result first = Guard.run(tq, new Guard.Input(USER, "LOGIN").headers(headers::get));
        assertEquals(202, first.status());
        Guard.run(tq, new Guard.Input(USER, "LOGIN").headers(h -> null).passkeyCapable(true));
        // A poll with the first token sends nothing.
        String token = first.body().get("token").asText();
        Guard.run(tq, new Guard.Input(USER, "LOGIN").headers(h -> Guard.TOKEN_HEADER.equals(h) ? token : Guard.DEVICE_HEADER.equals(h) ? "hdr-2" : null));

        List<JsonNode> pushes = bodies("/login/request");
        assertEquals(2, pushes.size());
        assertEquals("hdr-1", pushes.get(0).get("deviceRiskRequestId").asText());
        assertFalse(pushes.get(0).has("passkeyCapable"));
        assertFalse(pushes.get(1).has("deviceRiskRequestId"));
        assertTrue(pushes.get(1).get("passkeyCapable").asBoolean());
    }

    @Test
    void startPassesTheIdentificationTheParentAndPasskeyCapableOn() {
        TouchqueClient tq = api.client();
        String parent = tq.risk().check(new com.touchque.resources.Risk.CheckOptions(USER).browserProof("proof-1")).correlationId();
        assertNotNull(parent);
        tq.start("LOGIN", new StartOptions(USER).deviceRiskRequestId("dre_" + "x".repeat(70)).parentCorrelationId(parent).passkeyCapable(true));
        JsonNode push = bodies("/login/request").get(0);
        assertEquals(("dre_" + "x".repeat(70)).substring(0, 64), push.get("deviceRiskRequestId").asText());
        assertEquals(parent, push.get("parentCorrelationId").asText());
        assertTrue(push.get("passkeyCapable").asBoolean());

        tq.start("LOGIN", new StartOptions(USER));
        JsonNode plain = bodies("/login/request").get(1);
        assertNull(plain.get("deviceRiskRequestId"));
        assertNull(plain.get("parentCorrelationId"));
        assertNull(plain.get("passkeyCapable"));
    }

    @Test
    void deviceRiskInputPicksTheFieldThenTheHeader() {
        assertEquals("f", Guard.deviceRiskInput(null, null, false, Json.MAPPER.getNodeFactory().textNode("f"), "h"));
        assertEquals("h", Guard.deviceRiskInput(null, null, false, Json.MAPPER.getNodeFactory().textNode(""), "h"));
        assertEquals("", Guard.deviceRiskInput(null, null, false, Json.MAPPER.getNodeFactory().textNode(""), null));
        assertEquals("h", Guard.deviceRiskInput(null, null, false, Json.MAPPER.getNodeFactory().numberNode(1), "h"));
        assertNull(Guard.deviceRiskInput(null, null, false, null, null));
        assertEquals("", Guard.deviceRiskInput(null, null, true, null, null));
        assertNull(Guard.deviceRiskInput("req", r -> null, false, null, "h"));
        assertEquals("own", Guard.deviceRiskInput("req", r -> "own", true, null, "h"));
    }
}
