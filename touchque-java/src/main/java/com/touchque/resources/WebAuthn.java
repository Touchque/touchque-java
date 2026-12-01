package com.touchque.resources;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.SecurityChanges;
import com.touchque.internal.Json;
import com.touchque.internal.TouchqueHttp;
import java.util.Map;

/**
 * WebAuthn / FIDO2 (passkeys), the backend half. The ceremony runs in the browser
 * ({@code @touchque/web}); your backend relays its JSON through these methods (or the relay does
 * it for you).
 */
public final class WebAuthn {
    private final TouchqueHttp http;

    /** Internal: use {@code tq.webauthn()}. */
    public WebAuthn(TouchqueHttp http) {
        this.http = http;
    }

    /**
     * Step 1 of registration: options for {@code navigator.credentials.create()}. {@code discoverable}
     * registers a resident credential (the shape a passwordless sign-in uses). A user with a linked
     * phone needs {@code approvalRequestId}: a PASSKEY_ENROLL request they approved on the phone, at
     * most 10 minutes old, used once (403 enrollment_approval_required otherwise).
     */
    public JsonNode registerOptions(String externalUsername, boolean discoverable, String approvalRequestId) {
        ObjectNode body = Json.object().put("externalUsername", externalUsername);
        if (discoverable) body.put("discoverable", true);
        Json.put(body, "approvalRequestId", approvalRequestId);
        return http.post("/webauthn/register/options", body);
    }

    /** Step 2 of registration: verifies the browser's answer ({@code verified}, {@code credentialId}). */
    public JsonNode registerVerify(String externalUsername, JsonNode response, String label) {
        ObjectNode body = Json.object().put("externalUsername", externalUsername);
        body.set("response", response.deepCopy());
        if (label != null) body.put("label", label);
        return http.post("/webauthn/register/verify", body);
    }

    /** Second factor, step 1: options for {@code navigator.credentials.get()}, scoped to a pending request. */
    public JsonNode authenticateOptions(String requestId) {
        return http.post("/webauthn/login/options", Json.object().put("requestId", requestId));
    }

    /** Second factor, step 2: verifies the assertion and approves the request. {@code externalUsername}: trust this, never a name the browser sent. */
    public JsonNode authenticateVerify(String requestId, JsonNode response) {
        ObjectNode body = Json.object().put("requestId", requestId);
        body.set("response", response.deepCopy());
        return http.post("/webauthn/login/verify", body);
    }

    /**
     * Whether passkey sign-in (passwordlessLoginEnabled) is on for your workspace. Ask before your
     * sign-in page shows its passkey button and passkey autofill: when it is off,
     * {@link #primaryOptions} answers 403 passwordless_login_disabled. The answer has
     * {@code enabled} and {@code userVerification} ("required" or "preferred", null when off).
     */
    public JsonNode primaryAvailability() {
        JsonNode res = http.get("/webauthn/authenticate/primary/availability");
        boolean enabled = res != null && res.path("enabled").isBoolean() && res.path("enabled").asBoolean();
        String uv = res != null && res.path("userVerification").isTextual() ? res.path("userVerification").asText() : null;
        ObjectNode out = Json.object().put("enabled", enabled);
        if (enabled && ("required".equals(uv) || "preferred".equals(uv))) out.put("userVerification", uv);
        else out.putNull("userVerification");
        return out;
    }

    /**
     * Passwordless sign-in, step 1 (needs passwordlessLoginEnabled). 404 no_passkey_registered:
     * fall back to the password. Without a user (null) the options accept any passkey of your site
     * (passkey autofill). The answer has {@code attemptId} and {@code options}.
     */
    public JsonNode primaryOptions(String externalUsername) {
        return http.post("/webauthn/authenticate/primary/options", Json.put(Json.object(), "externalUsername", externalUsername));
    }

    /**
     * Passwordless sign-in, step 2. On success {@code requestId} is a CONFIRMED request; with
     * {@code requiresStepUp} start the normal push flow instead. {@link #primaryVerify(PrimaryVerifyOptions)}
     * also sends the end user and the page's evidence.
     */
    public JsonNode primaryVerify(String attemptId, JsonNode response) {
        return primaryVerify(new PrimaryVerifyOptions(attemptId, response));
    }

    /** Every field of {@code POST /webauthn/authenticate/primary/verify}. */
    public static final class PrimaryVerifyOptions {
        private final String attemptId;
        private final JsonNode response;
        private String clientIp;
        private String userAgent;
        private String deviceRiskRequestId;
        private String deviceRisk;
        private String clientSignals;
        private SecurityChanges securityChanges;
        private Map<String, Object> context;

        /**
         * @param attemptId {@link #primaryOptions}' {@code attemptId}
         * @param response  the AuthenticationResponseJSON {@code navigator.credentials.get()} returned
         */
        public PrimaryVerifyOptions(String attemptId, JsonNode response) {
            this.attemptId = attemptId;
            this.response = response;
        }

        /** The end user's IP: the risk engine and your country and access rules read it. */
        public PrimaryVerifyOptions clientIp(String v) {
            this.clientIp = v;
            return this;
        }

        /** The end user's User-Agent, for the risk engine. */
        public PrimaryVerifyOptions userAgent(String v) {
            this.userAgent = v;
            return this;
        }

        /**
         * The page's Device risk identification as it came, as {@link LoginRequestOptions#deviceRiskRequestId(String)}
         * takes it: sent whenever it is not null, {@code ""} included, cut to 64 characters.
         */
        public PrimaryVerifyOptions deviceRiskRequestId(String v) {
            this.deviceRiskRequestId = v;
            return this;
        }

        /** The page's device report from {@code @touchque/web}, passed through untouched. */
        public PrimaryVerifyOptions deviceRisk(String v) {
            this.deviceRisk = v;
            return this;
        }

        /** The end user's page check from {@code @touchque/web}, passed through untouched. */
        public PrimaryVerifyOptions clientSignals(String v) {
            this.clientSignals = v;
            return this;
        }

        /** When the user's sign-in security last changed in your system. */
        public PrimaryVerifyOptions securityChanges(SecurityChanges v) {
            this.securityChanges = v;
            return this;
        }

        /** For your Touchque Actions only ({@code event.context}); never shown on the phone. */
        public PrimaryVerifyOptions context(Map<String, Object> v) {
            this.context = v;
            return this;
        }
    }

    /**
     * Passwordless sign-in, step 2, with the end user's {@code clientIp} and {@code userAgent} and
     * what the page sent, as you would pass them to {@code login().request()}. On success
     * {@code requestId} is a CONFIRMED request. With {@code requiresStepUp}, start the normal push flow
     * with the answer's {@code correlationId} as its {@code parentCorrelationId}. The answer has
     * {@code riskLevel} next to {@code riskScore} (a capped sum of the risk flags' weights, not a
     * probability: compare riskLevel), {@code caseCode} and {@code reasons}. A 503
     * {@code risk_unavailable} throws {@link com.touchque.TouchqueRiskUnavailableException}.
     *
     * <pre>{@code
     * JsonNode r = tq.webauthn().primaryVerify(new WebAuthn.PrimaryVerifyOptions(attemptId, response).clientIp(ip).userAgent(ua));
     * if (r.path("requiresStepUp").asBoolean()) {
     *     tq.login().request(new LoginRequestOptions(r.path("externalUsername").asText())
     *             .parentCorrelationId(r.path("correlationId").asText(null)));
     * }
     * }</pre>
     */
    public JsonNode primaryVerify(PrimaryVerifyOptions o) {
        ObjectNode body = Json.object().put("attemptId", o.attemptId);
        body.set("response", o.response.deepCopy());
        Json.put(body, "clientIp", o.clientIp);
        Json.put(body, "userAgent", o.userAgent);
        RiskEvidence.addTo(body, o.deviceRiskRequestId, o.deviceRisk, o.clientSignals, o.securityChanges, o.context);
        return http.post("/webauthn/authenticate/primary/verify", body);
    }

    /** A user's passkeys (metadata only, no key material): the {@code credentials} array. */
    public JsonNode listCredentials(String externalUsername) {
        JsonNode res = http.get("/webauthn/credentials", Map.of("externalUsername", externalUsername));
        JsonNode list = res.get("credentials");
        return list != null && list.isArray() ? list : Json.array();
    }

    /**
     * Removes a passkey. Pass {@code externalUsername} to scope it to that user (recommended:
     * without it any credential your API key can reach is deletable).
     */
    public boolean deleteCredential(String credentialRecordId, String externalUsername) {
        String path = "/webauthn/credentials/" + TouchqueHttp.seg(credentialRecordId);
        if (externalUsername != null) path += "?externalUsername=" + TouchqueHttp.seg(externalUsername);
        return Json.bool(http.delete(path), "deleted");
    }
}
