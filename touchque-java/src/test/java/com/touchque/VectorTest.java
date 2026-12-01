package com.touchque;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.crypto.AgentKeys;
import com.touchque.crypto.ApprovalProof;
import com.touchque.crypto.ApprovalToken;
import com.touchque.crypto.Details;
import com.touchque.flow.Steps;
import com.touchque.internal.Crypto;
import com.touchque.internal.Json;
import com.touchque.internal.TouchqueHttp;
import com.touchque.resources.Offline;
import com.touchque.resources.Risk;
import com.touchque.resources.Webhook;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The cross-language fixtures (fixtures/): every SDK signs, canonicalizes, verifies and
 * matches exactly like the server and the other SDKs.
 */
class VectorTest {
    @Test
    void offlineDeviceCodeVectors() {
        ObjectNode fx = Support.fixture("offline-device-vectors.json");
        for (JsonNode c : fx.get("normalize")) {
            assertEquals(c.get("expected").isNull() ? null : c.get("expected").asText(), Offline.normalizeDeviceCode(c.get("input").asText()));
        }
        for (JsonNode c : fx.get("codes")) {
            assertEquals(c.get("expectedCode").asText(), Offline.normalizeDeviceCode(c.get("expectedCode").asText()));
        }
        assertEquals(fx.get("slotQr").get("expectedFormatted").asText(), Offline.formatDeviceCode(fx.get("slotQr").get("expectedCode").asText()));
        assertEquals("5KMY9-TPZAQ", Offline.formatDeviceCode(" 5kmy9 tpzaq\n"));
        assertNull(Offline.normalizeDeviceCode(null));
        assertNull(Offline.normalizeDeviceCode("5KMY9-TPZAQ1"));
        assertNull(Offline.formatDeviceCode("5KMY9-TPZA"));

        JsonNode d = fx.get("digest");
        ObjectNode kdf = (ObjectNode) d.get("kdf");
        ObjectNode slot = Json.object().put("index", d.get("index").asLong())
                .put("salt", Base64.getEncoder().encodeToString(HexFormat.of().parseHex(d.get("saltHex").asText())))
                .put("digest", Base64.getEncoder().encodeToString(HexFormat.of().parseHex(d.get("expectedDigestHex").asText())));
        String code = d.get("code").asText();
        assertTrue(Offline.verifyDeviceCode(kdf, slot, code));
        assertTrue(Offline.verifyDeviceCode(kdf, slot, fx.get("slotQr").get("expectedFormatted").asText().toLowerCase(Locale.ROOT)));
        assertFalse(Offline.verifyDeviceCode(kdf, slot, "PDG4MSATZB")); // another slot's code
        assertFalse(Offline.verifyDeviceCode(kdf, slot.deepCopy().put("index", d.get("index").asLong() + 1), code)); // the index is in the salt
        assertFalse(Offline.verifyDeviceCode(kdf.deepCopy().put("name", "scrypt"), slot, code));
        assertFalse(Offline.verifyDeviceCode(kdf.deepCopy().put("length", 32), slot, code));
        assertFalse(Offline.verifyDeviceCode(kdf, slot.deepCopy().put("salt", "not base64!"), code));
    }

    @Test
    void offlineDeviceCodeRefusesAMalformedCodeWithoutComputing() {
        // A billion iterations would take minutes: an answer in time means nothing was computed.
        ObjectNode slow = Json.object().put("name", "pbkdf2-sha256").put("iterations", 1_000_000_000).put("length", 16);
        String zero = Base64.getEncoder().encodeToString(new byte[16]);
        ObjectNode slot = Json.object().put("index", 7).put("salt", zero).put("digest", zero);
        long started = System.nanoTime();
        for (String typed : new String[] {"", "5KMY9TPZA", "5KMY9TPZAQ1", "ABCDEFGHI0", "ABCDEFGHIO", "5KMY9_TPZAQ", "5KMY9TPZAÉ"}) {
            assertFalse(Offline.verifyDeviceCode(slow, slot, typed));
        }
        assertTrue(System.nanoTime() - started < 1_000_000_000L);
    }

    @Test
    void signatureVectors() {
        ObjectNode fx = Support.fixture("signature-vectors.json");
        assertFalse(fx.get("vectors").isEmpty());
        for (JsonNode v : fx.get("vectors")) {
            String sig = TouchqueHttp.sign(fx.get("secret").asText(), v.get("method").asText(), v.get("signed_path").asText(), v.get("body").asText(),
                    v.get("timestamp").asText(), v.get("nonce").asText());
            assertEquals(v.get("expected_signature").asText(), sig);
        }
    }

    @Test
    void webhookVectors() {
        ObjectNode fx = Support.fixture("webhook-vectors.json");
        Webhook webhook = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret(fx.get("secret").asText())).webhook();
        for (JsonNode v : fx.get("vectors")) {
            String body = v.get("delivered_body").asText();
            assertEquals(v.get("expected_canonical").asText(), Webhook.canonicalize(body));
            // The fixtures carry a fixed past timestamp: no freshness check.
            ObjectNode payload = webhook.verify(body, null, 0);
            assertEquals(Json.str(v.get("payload"), "requestId"), Json.str(payload, "requestId"));
        }
    }

    /**
     * Touchque Login's requests to a user store, recorded from the backend (fixtures/user-store-vectors.json):
     * unpaired surrogates (JSON.stringify escapes them), U+2028/U+2029, &lt;&gt;&amp;, NUL and other control
     * characters, quotes and backslashes verify exactly as signed, and the payload comes back with U+FFFD for
     * each unpaired surrogate; a changed body or another secret is refused.
     */
    @Test
    void userStoreVectors() {
        ObjectNode fx = Support.fixture("user-store-vectors.json");
        assertEquals(18, fx.get("vectors").size());
        int valid = 0;
        for (JsonNode v : fx.get("vectors")) {
            String name = v.get("name").asText();
            String body = v.get("body").asText();
            String signature = v.get("x_signature").asText();
            Webhook webhook = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret(v.get("secret").asText())).webhook();
            String canonical = Webhook.canonicalize(body);
            assertEquals(v.get("canonical").asText(), canonical, name);
            assertEquals(v.get("valid").asBoolean(), Crypto.hmacHex(v.get("secret").asText(), canonical).equals(signature), name);
            // The fixtures carry a fixed past timestamp: no freshness check.
            if (!v.get("valid").asBoolean()) {
                assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(body, signature, 0), name);
                assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(body, null, 0), name);
                assertTrue(v.get("expected_payload").isNull(), name);
                continue;
            }
            valid++;
            // With the x-signature header, and with the body's own signature.
            for (String header : Arrays.asList(signature, null)) {
                ObjectNode payload = webhook.verify(body, header, 0);
                assertEquals(v.get("expected_payload"), payload, name);
                payload.fields().forEachRemaining(e -> {
                    // Every string is well-formed: UTF-8 encodes and reads back unchanged (a lone surrogate would be '?').
                    String s = e.getValue().textValue();
                    assertEquals(s, new String(s.getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8), name + " " + e.getKey());
                });
            }
            String flipped = signature.substring(0, 63) + (signature.charAt(63) == '0' ? '1' : '0');
            assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(body, flipped, 0), name);
            Webhook other = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret("another_secret")).webhook();
            assertThrows(TouchqueWebhookSignatureException.class, () -> other.verify(body, signature, 0), name);
        }
        assertEquals(16, valid);
    }

    @Test
    void webhookPayloadIsWellFormedAtEveryDepth() {
        // Unpaired surrogates in nested values, in arrays and in keys: U+FFFD in the payload, the signature over the raw text.
        String secret = "whsec_test";
        String unsigned = "{\"event\":\"X\",\"nested\":{\"k\\ud800\":[\"a\\udc00\",{\"x\":\"\\ud83d\"}],\"pair\":\"\\ud83d\\ude00\"},"
                + "\"timestamp\":\"2026-11-17T06:00:00.000Z\",\"jti\":\"j-nested\"}";
        String raw = unsigned.substring(0, unsigned.length() - 1) + ",\"signature\":\"" + Crypto.hmacHex(secret, Webhook.canonicalize(unsigned)) + "\"}";
        ObjectNode payload = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret(secret)).webhook().verify(raw, null, 0);
        JsonNode nested = payload.get("nested");
        List<String> keys = new ArrayList<>();
        nested.fieldNames().forEachRemaining(keys::add);
        assertEquals(List.of("k\uFFFD", "pair"), keys);
        assertEquals("a\uFFFD", nested.get("k\uFFFD").get(0).textValue());
        assertEquals("\uFFFD", nested.get("k\uFFFD").get(1).get("x").textValue());
        assertEquals("\uD83D\uDE00", nested.get("pair").textValue());
        assertEquals("a\uFFFDb\uFFFD\uD83D\uDE00\uFFFD", Json.wellFormed("a\uDC00b\uD800\uD83D\uDE00\uD83D"));
        String clean = "no surrogates \uD83D\uDE00";
        assertSame(clean, Json.wellFormed(clean));
    }

    private static String signed(String secret, ObjectNode payload) {
        payload.put("signature", Crypto.hmacHex(secret, Webhook.canonicalize(Json.write(payload))));
        return Json.write(payload);
    }

    @Test
    void webhookSignatureTimestampAndReplay() {
        String secret = "whsec_test";
        Webhook webhook = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret(secret)).webhook();
        String now = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC).format(Instant.now());
        String fresh = signed(secret, Json.object().put("status", "SUCCESS").put("requestId", "r1").put("timestamp", now).put("jti", "j1").put("note", "Zoë Ångström / €"));
        Webhook.MemoryReplayCache cache = new Webhook.MemoryReplayCache();
        assertEquals("r1", Json.str(webhook.verify(fresh, null, 300, cache), "requestId"));
        TouchqueWebhookReplayException replay = assertThrows(TouchqueWebhookReplayException.class, () -> webhook.verify(fresh, null, 300, cache));
        assertEquals("j1", replay.jti());

        String old = signed(secret, Json.object().put("status", "SUCCESS").put("timestamp", "2020-01-01T00:00:00.000Z"));
        assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(old, null));
        String tampered = fresh.replace("\"r1\"", "\"r2\"");
        TouchqueWebhookSignatureException e = assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(tampered, null));
        assertFalse(e.getMessage().toLowerCase().contains("expected"));
        assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify("not json", null));
        assertThrows(TouchqueWebhookSignatureException.class, () -> webhook.verify(signed(secret, Json.object().put("status", "SUCCESS")), null));
    }

    @Test
    void recoveryAndHelpDeskEventsAreTheNamesTheApiSends() {
        // The API's x-callback-event values (openapi: RecoveryEventWebhookPayload.event, the assist events).
        assertEquals(List.of("RECOVERY_STARTED", "RECOVERY_DEVICE_BOUND", "RECOVERY_COOLING", "RECOVERY_COMPLETED", "RECOVERY_VETOED", "RECOVERY_EXPIRED", "RECOVERY_FAILED"),
                List.of(Webhook.EVENT_RECOVERY_STARTED, Webhook.EVENT_RECOVERY_DEVICE_BOUND, Webhook.EVENT_RECOVERY_COOLING, Webhook.EVENT_RECOVERY_COMPLETED,
                        Webhook.EVENT_RECOVERY_VETOED, Webhook.EVENT_RECOVERY_EXPIRED, Webhook.EVENT_RECOVERY_FAILED));
        assertEquals(List.of("ASSIST_OPENED", "ASSIST_ENDED", "ASSIST_CHECK_PASSED", "ASSIST_CHECK_FAILED", "ASSIST_UNFROZEN", "ASSIST_CLAIM_CONFIRMED", "ASSIST_CLAIM_UNVERIFIED"),
                List.of(Webhook.EVENT_ASSIST_OPENED, Webhook.EVENT_ASSIST_ENDED, Webhook.EVENT_ASSIST_CHECK_PASSED, Webhook.EVENT_ASSIST_CHECK_FAILED,
                        Webhook.EVENT_ASSIST_UNFROZEN, Webhook.EVENT_ASSIST_CLAIM_CONFIRMED, Webhook.EVENT_ASSIST_CLAIM_UNVERIFIED));

        String secret = "whsec_test";
        Webhook webhook = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret(secret)).webhook();
        String now = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC).format(Instant.now());
        ObjectNode recovery = webhook.verify(signed(secret, Json.object().put("event", "RECOVERY_COMPLETED").put("externalUsername", "ada@acme.com")
                .put("integrationId", "i1").put("timestamp", now).put("jti", "j-rec").put("recoveryId", "rc1").put("status", "COMPLETED").put("method", "vouch")), null);
        assertEquals(Webhook.EVENT_RECOVERY_COMPLETED, Json.str(recovery, "event"));
        ObjectNode assist = webhook.verify(signed(secret, Json.object().put("event", "ASSIST_CLAIM_UNVERIFIED").put("externalUsername", "ada@acme.com")
                .put("integrationId", "i1").put("timestamp", now).put("jti", "j-as").put("caseCode", "K7P-2QX")), null);
        assertEquals(Webhook.EVENT_ASSIST_CLAIM_UNVERIFIED, Json.str(assist, "event"));
    }

    @Test
    void silentSignInRiskCheckVectors() throws Exception {
        ObjectNode fx = Support.fixture("silent-sign-in-vectors.json");
        for (JsonNode c : fx.get("riskCheck").get("cases")) {
            JsonNode response = c.get("response");
            JsonNode expected = c.get("expected");
            try (Support.Stub stub = new Support.Stub(seen -> Support.Answer.json(200, response))) {
                TouchqueClient tq = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
                for (Risk.CheckResult res : List.of(Risk.parseCheck(response), tq.risk().check(new Risk.CheckOptions("jane@acme.com")))) {
                    assertEquals(expected.get("prompt").asBoolean(), res.prompt());
                    List<String> codes = new ArrayList<>();
                    expected.get("reasonCodes").forEach(x -> codes.add(x.asText()));
                    assertEquals(codes, res.reasons().stream().map(RiskReason::code).toList());
                    assertEquals(expected.get("assurance").asText(), res.assurance());
                    // null: no correlationId in the result (absent, or not of the accepted shape).
                    JsonNode id = expected.get("correlationId");
                    assertEquals(id == null || id.isNull() ? null : id.asText(), res.correlationId(), c.get("name").asText());
                }
            }
        }
    }

    @Test
    void approvalProofVectors() {
        ObjectNode fx = Support.fixture("approval-proof-vectors.json");
        for (JsonNode c : fx.get("digest_cases")) {
            List<LoginDetail> details = Details.fromJson(c.get("details") != null && c.get("details").isArray() ? c.get("details") : c.get("details_object"));
            assertEquals(c.get("digest").asText(), Details.digest(details));
        }
        for (JsonNode c : fx.get("cases")) {
            JsonNode o = c.get("options");
            ApprovalProof.Options options = new ApprovalProof.Options(o.get("requestId").asText(), o.get("type").asText())
                    .challengeCode(Json.str(o, "challengeCode"))
                    .expectedPublicKey(Json.str(o, "expectedPublicKey"))
                    .allowUnpinnedKey(o.has("allowUnpinnedKey") && o.get("allowUnpinnedKey").asBoolean());
            if (o.get("details") != null && !o.get("details").isNull()) options.details(Details.fromJson(o.get("details")));
            assertEquals(c.get("expected").asBoolean(), ApprovalProof.verify(c.get("proof"), options), c.path("name").asText());
        }
        assertFalse(ApprovalProof.verify(Json.object().put("version", "v2").put("algorithm", "ECDSA-P256-SHA256").put("publicKey", "!!").put("message", "x").put("signature", "%%"),
                new ApprovalProof.Options("r", "LOGIN").allowUnpinnedKey(true)));
    }

    @Test
    void detailsAreTrimmedLikeTheApi() {
        // The API trims with JavaScript's trim: NBSP, U+FEFF, U+2028 and U+3000 go; other control characters stay.
        assertEquals(Details.digest(List.of(LoginDetail.of("Amount", "250 EUR"))),
                Details.digest(List.of(LoginDetail.of("\uFEFFAmount\u3000", "250 EUR\u00A0\u2028"))));
        assertEquals(List.of(LoginDetail.of("Amount", "250 EUR\u0001")), Details.normalize(List.of(LoginDetail.of("\tAmount ", "250 EUR\u0001 "))));
    }

    @Test
    void agentThumbprintAthApprovalTokenAndMatchingVectors() {
        ObjectNode fx = Support.fixture("agent-vectors.json");
        for (JsonNode v : fx.get("thumbprints")) assertEquals(v.get("thumbprint").asText(), AgentKeys.thumbprint(v.get("jwk")));
        for (JsonNode v : fx.get("ath")) assertEquals(v.get("ath").asText(), AgentKeys.accessTokenHash(v.get("accessToken").asText()));

        JsonNode at = fx.get("approvalToken");
        JsonNode jwks = at.get("jwks");
        Instant verifyAt = Instant.ofEpochSecond(at.get("verifyAt").asLong());
        Object details = Map.of("instructedAmount", Map.of("currency", "TRY", "amount", "500"), "creditorAccount", Map.of("iban", "TR33 0006 1005 1978 6457 8413 26"));
        ObjectNode claims = ApprovalToken.verifyWith(at.get("token").asText(), jwks, at.get("audience").asText(),
                new ApprovalToken.Expectation("ayse@example.com", "PAY_INVOICE", details), verifyAt);
        assertEquals(at.get("claims"), claims);
        String own = at.get("audience").asText();
        assertThrows(TouchqueApprovalMismatchException.class, () -> ApprovalToken.verifyWith(at.get("tampered").asText(), jwks, own, null, verifyAt));
        assertThrows(TouchqueApprovalMismatchException.class, () -> ApprovalToken.verifyWith(at.get("wrongType").asText(), jwks, own, null, verifyAt));
        assertThrows(TouchqueApprovalMismatchException.class, () -> ApprovalToken.verifyWith(at.get("token").asText(), jwks, own, null, verifyAt.plusSeconds(3600)));
        assertThrows(TouchqueApprovalMismatchException.class,
                () -> ApprovalToken.verifyWith(at.get("token").asText(), jwks, own, new ApprovalToken.Expectation("mallory@example.com", null, null), verifyAt));
        // The audience is required, and a token without aud is refused.
        assertTrue(assertThrows(TouchqueApprovalMismatchException.class,
                () -> ApprovalToken.verifyWith(at.get("token").asText(), jwks, "touchque:workspace:other", null, verifyAt)).getMessage().contains("another workspace"));
        assertTrue(assertThrows(TouchqueApprovalMismatchException.class,
                () -> ApprovalToken.verifyWith(at.get("token").asText(), jwks, null, null, verifyAt)).getMessage().contains("audience is required"));
        assertTrue(assertThrows(TouchqueApprovalMismatchException.class,
                () -> ApprovalToken.verifyWith(at.get("token").asText(), jwks, "", null, verifyAt)).getMessage().contains("audience is required"));
        JsonNode noAud = at.get("noAudience");
        assertTrue(assertThrows(TouchqueApprovalMismatchException.class,
                () -> ApprovalToken.verifyWith(noAud.get("token").asText(), noAud.get("jwks"), own, null, verifyAt)).getMessage().contains("names no workspace"));

        JsonNode authz = at.get("claims").get("authorization_details");
        for (JsonNode m : fx.get("matching")) {
            assertEquals(m.get("matches").asBoolean(), ApprovalToken.matches(authz, m.get("expect").deepCopy()), m.path("name").asText());
        }
    }

    @Test
    void guardTokensAreBoundAndExpire() {
        ObjectNode claims = Json.object().put("u", "a").put("a", "LOGIN").put("d", "").putNull("r").put("exp", System.currentTimeMillis() + 60_000);
        String token = Steps.signGuardToken("secret", claims);
        assertEquals("a", Json.str(Steps.verifyGuardToken("secret", token), "u"));
        assertNull(Steps.verifyGuardToken("other", token));
        assertNull(Steps.verifyGuardToken("secret", token.substring(0, token.length() - 2) + "xx"));
        claims.put("exp", System.currentTimeMillis() - 1);
        assertNull(Steps.verifyGuardToken("secret", Steps.signGuardToken("secret", claims)));
    }

    @Test
    void configRefusesSwappedKeysAndPlainHttp() {
        assertThrows(TouchqueConfigException.class, () -> new TouchqueClient(new TouchqueOptions().apiKey("secret").apiSecret("tq_key")));
        assertThrows(TouchqueConfigException.class, () -> new TouchqueClient(new TouchqueOptions().apiKey("tq_k").apiSecret("s").baseUrl("http://api.example.com")));
        assertNotNull(new TouchqueClient(new TouchqueOptions().apiKey("tq_k").apiSecret("s").baseUrl("http://127.0.0.1:9")));
    }

    @Test
    void errorsCarryCodeCaseCodeAndRetryAfter() throws Exception {
        try (Support.Stub stub = new Support.Stub(seen -> new Support.Answer(429,
                Map.of("code", "rate_limited", "error", "too_many_login_requests", "caseCode", "REF-USE"), Map.of("Retry-After", "60")))) {
            TouchqueClient tq = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> tq.login().request("a@b.com"));
            assertEquals(List.of(429, "rate_limited", "REF-USE", 60), List.of(e.status(), e.code(), e.caseCode(), e.retryAfter()));
        }
        TouchqueClient down = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret("s").baseUrl("http://127.0.0.1:9"));
        assertThrows(TouchqueNetworkException.class, () -> down.login().status("r1"));
        try (Support.Stub stub = new Support.Stub(seen -> new Support.Answer(302, null, Map.of("Location", "https://evil.example/")))) {
            TouchqueClient tq = new TouchqueClient(new TouchqueOptions().apiKey("tq_x").apiSecret("s").baseUrl(stub.baseUrl));
            assertEquals(302, assertThrows(TouchqueApiException.class, () -> tq.login().status("r1")).status());
        }
        assertTrue(true);
    }
}
