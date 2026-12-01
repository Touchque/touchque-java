package com.touchque;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.internal.Json;
import com.touchque.resources.Login;
import com.touchque.resources.LoginRequestOptions;
import com.touchque.resources.Offline;
import com.touchque.resources.Recovery;
import com.touchque.resources.Risk;
import com.touchque.resources.WebAuthn;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The risk-fit contract against the shared fake Touchque API (a real, signed HTTP round trip): what
 * each call sends (read back from the fake's records) and what the SDK makes of the answers:
 * riskLevel, correlation ids, the page's Device risk identification ("" included, cut to 64), the
 * evidence of the offline QR and code, passkey sign-in and recovery, and the new refusals. Same
 * scenarios as the Node SDK's riskFit.contract tests.
 */
class RiskFitContractTest {
    private static final String USER = "jane@acme.com";
    private static final String LONG_ID = "dre_" + "z".repeat(90);
    private static final Pattern CORRELATION_ID = Pattern.compile("^[A-Za-z0-9._:-]{8,128}$");
    private final Support.FakeApi api = Support.FakeApi.get();
    private TouchqueClient tq;

    @BeforeEach
    void reset() {
        api.reset();
        api.link(USER);
        tq = api.client();
    }

    /** /__test/opts with JSON nulls (Map.of takes none). */
    private void opts(Object... keyValues) {
        ObjectNode o = Json.object();
        for (int i = 0; i < keyValues.length; i += 2) o.set((String) keyValues[i], Json.toNode(keyValues[i + 1]));
        api.post("/__test/opts", o);
    }

    private JsonNode lastBody(String path) {
        JsonNode body = null;
        for (JsonNode c : api.calls()) {
            if (path.equals(c.path("path").asText())) body = c.get("body");
        }
        return body;
    }

    private JsonNode lastRequest() {
        ArrayNode all = (ArrayNode) api.get("/__test/requests");
        return all.get(all.size() - 1);
    }

    private static JsonNode json(String text) {
        return Json.parse(text);
    }

    @Test
    void thePagesIdentificationGoesWhenGivenEmptyIncludedALongOneCut() {
        Login.RequestResult sent = tq.login().request(new LoginRequestOptions(USER).deviceRiskRequestId(""));
        assertEquals(json("{\"externalUsername\":\"jane@acme.com\",\"type\":\"LOGIN\",\"deviceRiskRequestId\":\"\"}"), lastBody("/login/request"));
        assertEquals(RiskLevel.LOW, sent.riskLevel());
        assertEquals("", lastRequest().get("deviceRiskRequestId").asText());

        tq.login().request(new LoginRequestOptions(USER).deviceRiskRequestId(LONG_ID));
        assertEquals(LONG_ID.substring(0, 64), lastRequest().get("deviceRiskRequestId").asText());

        // Null (a page without the tag) is left out, as before.
        tq.login().request(new LoginRequestOptions(USER));
        assertEquals(json("{\"externalUsername\":\"jane@acme.com\",\"type\":\"LOGIN\"}"), lastBody("/login/request"));

        tq.risk().check(new Risk.CheckOptions(USER).deviceRiskRequestId(""));
        assertEquals(json("{\"externalUsername\":\"jane@acme.com\",\"deviceRiskRequestId\":\"\"}"), api.get("/__test/last-check"));
    }

    @Test
    void theSilentChecksCorrelationIdLinksThePushThatFollowsAndAMadeUpOneIsIgnored() {
        Risk.CheckResult risk = tq.risk().check(new Risk.CheckOptions(USER).browserProof("p"));
        assertTrue(risk.prompt());
        assertTrue(CORRELATION_ID.matcher(risk.correlationId()).matches(), risk.correlationId());

        tq.login().request(new LoginRequestOptions(USER).parentCorrelationId(risk.correlationId()).passkeyCapable(true));
        assertEquals(Json.object().put("externalUsername", USER).put("type", "LOGIN").put("parentCorrelationId", risk.correlationId()).put("passkeyCapable", true),
                lastBody("/login/request"));
        assertEquals(risk.correlationId(), lastRequest().get("parentCorrelationId").asText());
        assertTrue(lastRequest().get("passkeyCapable").asBoolean());

        tq.login().request(new LoginRequestOptions(USER).parentCorrelationId("not-one-of-mine-0001").passkeyCapable(false));
        assertTrue(lastRequest().get("parentCorrelationId").isNull());
        assertFalse(lastRequest().get("passkeyCapable").asBoolean());
        assertFalse(lastBody("/login/request").has("passkeyCapable"));

        // Another user's check does not link this user's push.
        api.link("bob@acme.com");
        Risk.CheckResult bobs = tq.risk().check(new Risk.CheckOptions("bob@acme.com"));
        tq.login().request(new LoginRequestOptions(USER).parentCorrelationId(bobs.correlationId()));
        assertTrue(lastRequest().get("parentCorrelationId").isNull());

        // A correlation id in a shape Touchque never takes back is dropped.
        assertNull(Risk.parseCheck(json("{\"prompt\":true,\"correlationId\":\"bad id\"}")).correlationId());
    }

    @Test
    void riskLevelIsOnTheAnswerAndOnTheStatus() {
        opts("riskLevel", "high");
        Login.RequestResult sent = tq.login().request(new LoginRequestOptions(USER));
        assertEquals(RiskLevel.HIGH, sent.riskLevel());
        assertEquals(RiskLevel.HIGH, tq.login().status(sent.requestId()).riskLevel());
    }

    @Test
    void noVerdictRefusesThePushRetryablyAndTheSilentCheckAsks() {
        opts("riskUnavailable", true);
        TouchqueRiskUnavailableException e = assertThrows(TouchqueRiskUnavailableException.class, () -> tq.login().request(new LoginRequestOptions(USER)));
        assertEquals(503, e.status());
        assertEquals(TouchqueErrorCodes.RISK_UNAVAILABLE, e.code());
        assertEquals(30, e.retryAfter());
        assertEquals("REF-USE", e.caseCode());
        assertTrue(e.retryable());
        assertFalse(TouchqueFeatureException.class.isInstance((Object) e));

        Risk.CheckResult risk = tq.risk().check(new Risk.CheckOptions(USER));
        assertTrue(risk.prompt());
        assertEquals("checks_incomplete", risk.reasons().get(0).code());
        assertTrue(risk.correlationId() != null);
    }

    @Test
    void anActionsRefusalIsBlockedWithReasonAction() {
        opts("actionDeny", true);
        TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> tq.login().request(new LoginRequestOptions(USER)));
        assertFalse(e instanceof TouchqueRiskUnavailableException);
        assertFalse(e.retryable());
        assertEquals(403, e.status());
        assertEquals(TouchqueErrorCodes.BLOCKED, e.code());
        assertEquals("action", e.reason());
        assertEquals("REF-USE", e.caseCode());
    }

    @Test
    void theOfflineQrAndCodeCarryThePagesEvidenceAndAnswerTheDecision() {
        JsonNode ch = tq.offline().challenge(new Offline.ChallengeOptions(USER).type("SEND_MONEY").details(List.of(LoginDetail.of("Amount", "5")))
                .requireNumberMatch(true).deviceRiskRequestId("").clientSignals("cs1").deviceRisk("REPORT")
                .securityChanges(new SecurityChanges(Instant.parse("2026-11-20T08:00:00Z"), null, null, null, null))
                .context(Map.of("plan", "pro")).passkeyCapable(true));
        assertEquals(json("{\"externalUsername\":\"jane@acme.com\",\"type\":\"SEND_MONEY\",\"details\":[{\"label\":\"Amount\",\"value\":\"5\"}],"
                + "\"requireNumberMatch\":true,\"clientSignals\":\"cs1\",\"deviceRisk\":\"REPORT\",\"deviceRiskRequestId\":\"\","
                + "\"context\":{\"plan\":\"pro\"},\"securityChanges\":{\"password\":\"2026-11-20T08:00:00.000Z\"},\"passkeyCapable\":true}"),
                lastBody("/offline/challenge"));
        assertEquals("QRC-2QX", ch.path("caseCode").asText());
        assertEquals(RiskLevel.LOW, ch.path("riskLevel").asText());
        assertEquals("critical_action", ch.path("reasons").get(0).path("code").asText());

        JsonNode ok = tq.offline().verifyTotp(new Offline.TotpOptions(USER, "123456").userAgent("UA").deviceRiskRequestId(LONG_ID));
        assertEquals(json("{\"externalUsername\":\"jane@acme.com\",\"code\":\"123456\",\"type\":\"LOGIN\",\"userAgent\":\"UA\",\"deviceRiskRequestId\":\""
                + LONG_ID.substring(0, 64) + "\"}"), lastBody("/offline/totp/verify"));
        assertTrue(ok.path("approved").asBoolean());
        assertEquals("TTP-2QX", ok.path("caseCode").asText());
        assertEquals(RiskLevel.LOW, ok.path("riskLevel").asText());

        // The old five-argument form sends what it did before.
        tq.offline().verifyTotp(USER, "123456", null, "203.0.113.7", null);
        assertEquals(json("{\"externalUsername\":\"jane@acme.com\",\"code\":\"123456\",\"type\":\"LOGIN\",\"clientIp\":\"203.0.113.7\"}"),
                lastBody("/offline/totp/verify"));
    }

    @Test
    void theCodesRefusalsNameWhatRefusedItInBlockedByAsTheApiAnswers() throws Exception {
        opts("passkeyRequired", "risk");
        JsonNode res = tq.offline().verifyTotp(new Offline.TotpOptions(USER, "123456").passkeyCapable(true));
        assertEquals(TouchqueErrorCodes.PASSKEY_REQUIRED, res.path("reason").asText());
        assertEquals("risk", res.path("detail").asText());

        java.lang.reflect.Method m = Offline.class.getDeclaredMethod("notApprovedAsResult", java.util.function.Supplier.class);
        m.setAccessible(true);
        java.util.function.Function<String, JsonNode> refuse = body -> {
            try {
                return (JsonNode) m.invoke(null, (java.util.function.Supplier<JsonNode>) () -> {
                    throw new TouchqueApiException(403, (ObjectNode) json(body));
                });
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(e);
            }
        };
        assertEquals(json("{\"approved\":false,\"reason\":\"blocked\",\"detail\":\"geo_policy\"}"),
            refuse.apply("{\"approved\":false,\"reason\":\"blocked\",\"blockedBy\":\"geo_policy\"}"));
        // The risk engine's own refusal names nothing.
        assertEquals(json("{\"approved\":false,\"reason\":\"blocked\"}"), refuse.apply("{\"approved\":false,\"reason\":\"blocked\"}"));
    }

    @Test
    void theOfflineRefusalsNameWhatAskedAndNoVerdictIsAnException() {
        Offline.TotpOptions code = new Offline.TotpOptions(USER, "123456");
        Offline.ChallengeOptions qr = new Offline.ChallengeOptions(USER);

        opts("passkeyRequired", "action");
        assertEquals(json("{\"approved\":false,\"reason\":\"passkey_required\",\"detail\":\"action\",\"caseCode\":\"REF-USE\"}"), tq.offline().verifyTotp(code));
        TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> tq.offline().challenge(qr));
        assertEquals(403, e.status());
        assertEquals(TouchqueErrorCodes.PASSKEY_REQUIRED, e.code());
        assertEquals("action", e.reason());

        opts("passkeyRequired", null, "phoneNotAttested", true);
        JsonNode res = tq.offline().verifyTotp(code);
        assertEquals(TouchqueErrorCodes.PHONE_NOT_ATTESTED, res.path("reason").asText());
        assertFalse(res.has("detail"));
        assertEquals(TouchqueErrorCodes.PHONE_NOT_ATTESTED, assertThrows(TouchqueApiException.class, () -> tq.offline().challenge(qr)).code());

        opts("phoneNotAttested", null, "actionDeny", true);
        res = tq.offline().verifyTotp(code);
        assertEquals(TouchqueErrorCodes.BLOCKED, res.path("reason").asText());
        assertEquals("action", res.path("detail").asText());

        opts("actionDeny", null, "riskUnavailable", true);
        assertThrows(TouchqueRiskUnavailableException.class, () -> tq.offline().verifyTotp(code));
        TouchqueRiskUnavailableException u = assertThrows(TouchqueRiskUnavailableException.class, () -> tq.offline().challenge(qr));
        assertEquals(30, u.retryAfter());
        assertEquals("REF-USE", u.caseCode());
    }

    @Test
    void aPasskeySignInSendsTheEvidenceAndAStepUpNamesItsCorrelationIdForThePush() {
        String credentialId = api.post("/__test/passkey", Map.of("user", USER)).path("credentialId").asText();
        JsonNode response = Json.object().put("id", credentialId);
        String attemptId = tq.webauthn().primaryOptions(USER).path("attemptId").asText();
        JsonNode signedIn = tq.webauthn().primaryVerify(new WebAuthn.PrimaryVerifyOptions(attemptId, response).clientIp("203.0.113.7").userAgent("UA")
                .deviceRiskRequestId("dre_x").clientSignals("cs1"));
        assertEquals(Json.object().put("attemptId", attemptId).<ObjectNode>set("response", response).put("clientIp", "203.0.113.7").put("userAgent", "UA")
                .put("clientSignals", "cs1").put("deviceRiskRequestId", "dre_x"), lastBody("/webauthn/authenticate/primary/verify"));
        assertTrue(signedIn.path("success").asBoolean());
        assertEquals(RiskLevel.LOW, signedIn.path("riskLevel").asText());
        assertEquals("PKY-2QX", signedIn.path("caseCode").asText());
        assertEquals("CONFIRMED", tq.login().status(signedIn.path("requestId").asText()).status());

        opts("passkeyStepUp", true);
        String autofill = tq.webauthn().primaryOptions(null).path("attemptId").asText();
        JsonNode stepUp = tq.webauthn().primaryVerify(autofill, response);
        assertTrue(stepUp.path("requiresStepUp").asBoolean());
        assertEquals(RiskLevel.MEDIUM, stepUp.path("riskLevel").asText());
        String correlationId = stepUp.path("correlationId").asText();
        assertTrue(CORRELATION_ID.matcher(correlationId).matches(), correlationId);
        assertEquals("number_match_requested", stepUp.path("reasons").get(0).path("code").asText());
        tq.login().request(new LoginRequestOptions(stepUp.path("externalUsername").asText()).parentCorrelationId(correlationId));
        assertEquals(correlationId, lastRequest().get("parentCorrelationId").asText());
    }

    @Test
    void recoveryStartSendsTheResetPagesEvidenceAndRefusesLikeASignIn() {
        api.link("v1@acme.com");
        api.link("v2@acme.com");
        JsonNode started = tq.recovery().start(new Recovery.StartOptions(USER).fallbackVouchers(List.of("v1@acme.com", "v2@acme.com"))
                .deviceRiskRequestId("").context(Map.of("ticket", "T-1")));
        assertEquals(json("{\"externalUsername\":\"jane@acme.com\",\"fallbackVouchers\":[\"v1@acme.com\",\"v2@acme.com\"],\"deviceRiskRequestId\":\"\","
                + "\"context\":{\"ticket\":\"T-1\"}}"), lastBody("/recovery/start"));
        assertEquals("RCV-2QX", started.path("caseCode").asText());
        assertEquals(RiskLevel.LOW, started.path("riskLevel").asText());

        opts("riskUnavailable", true);
        assertThrows(TouchqueRiskUnavailableException.class, () -> tq.recovery().start(new Recovery.StartOptions(USER)));
        opts("riskUnavailable", null, "actionDeny", true);
        TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> tq.recovery().start(new Recovery.StartOptions(USER)));
        assertEquals(TouchqueErrorCodes.BLOCKED, e.code());
        assertEquals("action", e.reason());
    }
}
