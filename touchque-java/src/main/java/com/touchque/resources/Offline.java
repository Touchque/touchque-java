package com.touchque.resources;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.LoginDetail;
import com.touchque.SecurityChanges;
import com.touchque.TouchqueApiException;
import com.touchque.TouchqueErrorCodes;
import com.touchque.internal.Json;
import com.touchque.internal.TouchqueHttp;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** Offline Sign: QR challenge and typed-code approvals that work with the phone offline. */
public final class Offline {
    private static final String CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final int DEVICE_CODE_LENGTH = 10;
    /**
     * Refusals in the API's error shape ({@code {code, reason?}}): the code is the result's
     * {@code reason}, and the API's reason ({@code action}, {@code risk}) its {@code detail}.
     */
    private static final Set<String> REFUSAL_CODES = Set.of(TouchqueErrorCodes.PASSKEY_REQUIRED, TouchqueErrorCodes.PHONE_NOT_ATTESTED, TouchqueErrorCodes.BLOCKED);
    private static final DateTimeFormatter UTC_MILLIS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT).withZone(ZoneOffset.UTC);
    private final TouchqueHttp http;

    /** Internal: use {@code tq.offline()}. */
    public Offline(TouchqueHttp http) {
        this.http = http;
    }

    /** An offline QR challenge's settings. */
    public static final class ChallengeOptions {
        private final String externalUsername;
        private String type = "LOGIN";
        private List<LoginDetail> details;
        private String clientIp;
        private String userAgent;
        private Integer ttlSeconds;
        private boolean includeQrImage = true;
        private String requestId;
        private boolean requireNumberMatch;
        private String qrFormat;
        private boolean includeQrTerminal;
        private String deviceRiskRequestId;
        private String deviceRisk;
        private String clientSignals;
        private SecurityChanges securityChanges;
        private Map<String, Object> context;
        private boolean passkeyCapable;

        public ChallengeOptions(String externalUsername) {
            this.externalUsername = externalUsername;
        }

        public ChallengeOptions type(String v) {
            this.type = v;
            return this;
        }

        /** Required for critical action types. */
        public ChallengeOptions details(List<LoginDetail> v) {
            this.details = v;
            return this;
        }

        public ChallengeOptions clientIp(String v) {
            this.clientIp = v;
            return this;
        }

        public ChallengeOptions userAgent(String v) {
            this.userAgent = v;
            return this;
        }

        /** 30-300 (default 120). */
        public ChallengeOptions ttlSeconds(Integer v) {
            this.ttlSeconds = v;
            return this;
        }

        /** False: no {@code qrDataUrl} image, only the {@code qr} text. */
        public ChallengeOptions includeQrImage(boolean v) {
            this.includeQrImage = v;
            return this;
        }

        /** The push this QR is a fallback for: a phone-side rejection then kills the QR. */
        public ChallengeOptions requestId(String v) {
            this.requestId = v;
            return this;
        }

        public ChallengeOptions requireNumberMatch(boolean v) {
            this.requireNumberMatch = v;
            return this;
        }

        /**
         * "compact": a smaller QR ({@code qr} starts with {@code TQ3:}) for terminals and small
         * screens, the same challenge and the same 7-character code. It carries no location block,
         * so put what the phone should show in {@code details}. Default "standard" ({@code TQ2.}).
         */
        public ChallengeOptions qrFormat(String v) {
            this.qrFormat = v;
            return this;
        }

        /** True: the answer also has {@code qrTerminal}, the QR drawn with Unicode half blocks for a terminal. */
        public ChallengeOptions includeQrTerminal(boolean v) {
            this.includeQrTerminal = v;
            return this;
        }

        /**
         * The page's Device risk identification as it came, as {@link LoginRequestOptions#deviceRiskRequestId(String)}
         * takes it: sent whenever it is not null, {@code ""} included, cut to 64 characters.
         */
        public ChallengeOptions deviceRiskRequestId(String v) {
            this.deviceRiskRequestId = v;
            return this;
        }

        /** The page's device report from {@code @touchque/web}, passed through untouched. */
        public ChallengeOptions deviceRisk(String v) {
            this.deviceRisk = v;
            return this;
        }

        /** The end user's page check from {@code @touchque/web}, passed through untouched. */
        public ChallengeOptions clientSignals(String v) {
            this.clientSignals = v;
            return this;
        }

        /** When the user's sign-in security last changed in your system. */
        public ChallengeOptions securityChanges(SecurityChanges v) {
            this.securityChanges = v;
            return this;
        }

        /** For your Touchque Actions only ({@code event.context}); never shown on the phone. */
        public ChallengeOptions context(Map<String, Object> v) {
            this.context = v;
            return this;
        }

        /**
         * Your page can run a passkey ceremony for this sign-in: when Touchque's risk check asks for a
         * phishing-resistant approval the QR is refused with {@code passkey_required} and your page asks
         * for the passkey; without it, the QR keeps its number matching. Sent only when true.
         */
        public ChallengeOptions passkeyCapable(boolean v) {
            this.passkeyCapable = v;
            return this;
        }
    }

    /** What {@link #verifyTotp(TotpOptions)} checks: every field of {@code POST /offline/totp/verify}. */
    public static final class TotpOptions {
        private final String externalUsername;
        private final String code;
        private String type = "LOGIN";
        private String clientIp;
        private String userAgent;
        private String requestId;
        private String deviceRiskRequestId;
        private String deviceRisk;
        private String clientSignals;
        private SecurityChanges securityChanges;
        private Map<String, Object> context;
        private boolean passkeyCapable;

        /** @param code the code the user typed */
        public TotpOptions(String externalUsername, String code) {
            this.externalUsername = externalUsername;
            this.code = code;
        }

        /** The action the code is for (default {@code LOGIN}); critical actions are refused. */
        public TotpOptions type(String v) {
            this.type = v;
            return this;
        }

        /** The end user's IP. */
        public TotpOptions clientIp(String v) {
            this.clientIp = v;
            return this;
        }

        /** The end user's User-Agent, for the risk engine. */
        public TotpOptions userAgent(String v) {
            this.userAgent = v;
            return this;
        }

        /** The push this sign-in belongs to: a code is refused (request_rejected) once the phone rejected it. */
        public TotpOptions requestId(String v) {
            this.requestId = v;
            return this;
        }

        /**
         * The page's Device risk identification as it came, as {@link LoginRequestOptions#deviceRiskRequestId(String)}
         * takes it: sent whenever it is not null, {@code ""} included, cut to 64 characters.
         */
        public TotpOptions deviceRiskRequestId(String v) {
            this.deviceRiskRequestId = v;
            return this;
        }

        /** The page's device report from {@code @touchque/web}, passed through untouched. */
        public TotpOptions deviceRisk(String v) {
            this.deviceRisk = v;
            return this;
        }

        /** The end user's page check from {@code @touchque/web}, passed through untouched. */
        public TotpOptions clientSignals(String v) {
            this.clientSignals = v;
            return this;
        }

        /** When the user's sign-in security last changed in your system. */
        public TotpOptions securityChanges(SecurityChanges v) {
            this.securityChanges = v;
            return this;
        }

        /** For your Touchque Actions only ({@code event.context}); never shown on the phone. */
        public TotpOptions context(Map<String, Object> v) {
            this.context = v;
            return this;
        }

        /** Your page can run a passkey ceremony for this sign-in (see {@link ChallengeOptions#passkeyCapable(boolean)}). Sent only when true. */
        public TotpOptions passkeyCapable(boolean v) {
            this.passkeyCapable = v;
            return this;
        }
    }

    /**
     * Issues an offline QR challenge. With number matching the answer has {@code challengeCode}:
     * print it under the QR; the phone offers it among two decoys. The answer's {@code qrFormat}
     * says the format of {@code qr} ("standard" or "compact"); with
     * {@link ChallengeOptions#includeQrTerminal(boolean)} it has {@code qrTerminal}: the QR drawn
     * with Unicode half blocks (lines separated by "\n"), ready to print in a terminal (null when
     * it could not be drawn).
     *
     * <p>The QR is a sign-in like a push: pass what the page sent ({@code deviceRiskRequestId},
     * {@code clientSignals}, {@code deviceRisk}) and your {@code securityChanges} and {@code context} as
     * you would to {@code login().request()}; the answer has {@code caseCode}, {@code reasons} and
     * {@code riskLevel}. Refusals throw {@link TouchqueApiException}: 403 {@code passkey_required}
     * ({@code reason()} {@code action} or {@code risk}), {@code phone_not_attested} or {@code blocked}
     * ({@code reason()} {@code action}), and 503 {@code risk_unavailable}
     * ({@link com.touchque.TouchqueRiskUnavailableException}).
     */
    public JsonNode challenge(ChallengeOptions o) {
        ObjectNode body = Json.object().put("externalUsername", o.externalUsername).put("type", o.type == null || o.type.isEmpty() ? "LOGIN" : o.type);
        if (o.details != null) body.set("details", LoginRequestOptions.detailsJson(o.details));
        Json.put(body, "clientIp", o.clientIp);
        Json.put(body, "userAgent", o.userAgent);
        Json.put(body, "ttlSeconds", o.ttlSeconds);
        if (!o.includeQrImage) body.put("includeQrImage", false);
        Json.put(body, "requestId", o.requestId);
        if (o.requireNumberMatch) body.put("requireNumberMatch", true);
        Json.put(body, "qrFormat", o.qrFormat);
        if (o.includeQrTerminal) body.put("includeQrTerminal", true);
        RiskEvidence.addTo(body, o.deviceRiskRequestId, o.deviceRisk, o.clientSignals, o.securityChanges, o.context);
        if (o.passkeyCapable) body.put("passkeyCapable", true);
        return http.post("/offline/challenge", body);
    }

    /**
     * Verifies the 7-character code the phone shows. Never throws for a wrong, expired or used
     * code: check {@code approved}; {@code reason} is invalid_code, locked, expired, used,
     * unknown_challenge, request_rejected, too_many_failures, device_not_enrolled, passkey_required,
     * phone_not_attested or blocked. For the last three, {@code detail} says what lay behind it when the
     * API names it ({@code action}: one of your Touchque Actions, {@code risk}: the risk check) and
     * {@code caseCode} is the refusal's case code. A 503 {@code risk_unavailable} throws
     * {@link com.touchque.TouchqueRiskUnavailableException}, never a result.
     */
    public JsonNode verify(String challengeId, String code) {
        return notApprovedAsResult(() -> http.post("/offline/verify", Json.object().put("challengeId", challengeId).put("code", code)));
    }

    /**
     * Verifies the rolling time-based code (no QR scan needed). Refused for critical action types.
     * {@code requestId}: the push this sign-in belongs to; a code is refused (request_rejected) once
     * the phone rejected it.
     */
    public JsonNode verifyTotp(String externalUsername, String code, String type, String clientIp, String requestId) {
        return verifyTotp(new TotpOptions(externalUsername, code).type(type).clientIp(clientIp).requestId(requestId));
    }

    /**
     * Verifies the rolling time-based code with every option. Like {@link #challenge}, it takes the
     * end user's {@code userAgent}, the page's evidence ({@code deviceRiskRequestId},
     * {@code clientSignals}…) and {@code passkeyCapable}, and answers {@code caseCode}, {@code reasons}
     * and {@code riskLevel}. A refusal is {@code {approved: false, reason, detail?, caseCode?}}
     * ({@code passkey_required} with detail {@code action} or {@code risk}, {@code phone_not_attested},
     * {@code blocked}); a 503 {@code risk_unavailable} throws
     * {@link com.touchque.TouchqueRiskUnavailableException}.
     */
    public JsonNode verifyTotp(TotpOptions o) {
        ObjectNode body = Json.object().put("externalUsername", o.externalUsername).put("code", o.code).put("type", o.type == null ? "LOGIN" : o.type);
        Json.put(body, "clientIp", o.clientIp);
        Json.put(body, "userAgent", o.userAgent);
        Json.put(body, "requestId", o.requestId);
        RiskEvidence.addTo(body, o.deviceRiskRequestId, o.deviceRisk, o.clientSignals, o.securityChanges, o.context);
        if (o.passkeyCapable) body.put("passkeyCapable", true);
        return notApprovedAsResult(() -> http.post("/offline/totp/verify", body));
    }

    /**
     * For checking typed codes while your server cannot reach Touchque (an outage): salted, slow
     * digests of each user's next OUTAGE codes for one scope, never a key. Outage codes are not the
     * normal time-based code: each scope (an organization, or your own outage server) has its own,
     * the user's phone shows them under the normal code ("&lt;name&gt;: code for when Touchque can't
     * be reached") once a call has named the scope for the user, and {@link #verifyTotp} never
     * accepts them.
     *
     * <p>{@code scopeId} and {@code scopeName} are required: the id is 1-64 characters of a-z, 0-9,
     * ".", "_", "-" (compared in lower case), the name 1-80 characters shown on the phone. Up to
     * 1,000 users and 24,000 user-steps a call; {@code steps} 1-480 (default 480, four hours). The
     * answer carries {@code scope}, {@code digestsPerStep} (1: one digest a step) and {@code kdf}.
     * Check a code with {@link #matchTotpVerifier}. Requires the workspace policies offlineTotpEnabled
     * and outageVerifiersEnabled. Fetch again every few minutes from the step you have: removed and
     * frozen users fall out. A call without a scope is refused with 400 scope_required; quotas are
     * per scope (429 scope_quota_exceeded) and per workspace.
     */
    public JsonNode totpVerifiers(List<String> externalUsernames, String scopeId, String scopeName, Long fromStep, Integer steps) {
        ArrayNode users = Json.array();
        externalUsernames.forEach(users::add);
        ObjectNode body = Json.object();
        body.set("externalUsernames", users);
        body.set("scope", Json.object().put("id", scopeId).put("name", scopeName));
        Json.put(body, "fromStep", fromStep);
        Json.put(body, "steps", steps);
        return http.post("/offline/totp/verifiers", body);
    }

    /**
     * Checks a typed code against one user's digests without calling Touchque: the step the code
     * belongs to (the current one or one either side), or null. Accept each step once: remember the
     * step you accepted and refuse codes for it or an older one.
     *
     * @param verifiers the answer of {@link #totpVerifiers}
     * @param user      one element of its {@code users}
     * @param at        the time to check at (null: now)
     */
    public static Long matchTotpVerifier(JsonNode verifiers, JsonNode user, String code, Instant at) {
        String given = code.toUpperCase(Locale.ROOT).replace(" ", "").replace("-", "").replace("\t", "");
        Long stepSeconds = Json.lng(verifiers, "stepSeconds");
        if (given.length() != 7 || given.chars().anyMatch(c -> CODE_ALPHABET.indexOf(c) < 0) || stepSeconds == null || stepSeconds <= 0) return null;
        byte[] salt;
        byte[] digests;
        try {
            salt = Base64.getDecoder().decode(String.valueOf(Json.str(user, "salt")));
            digests = Base64.getDecoder().decode(String.valueOf(Json.str(user, "digests")));
        } catch (IllegalArgumentException e) {
            return null;
        }
        JsonNode kdf = verifiers.get("kdf");
        Integer length = Json.integer(kdf, "length");
        Integer iterations = Json.integer(kdf, "iterations");
        Long fromStep = Json.lng(user, "fromStep");
        Long notAfter = Json.lng(verifiers, "notAfterStep");
        if (length == null || length <= 0 || iterations == null || fromStep == null || notAfter == null) return null;
        Integer declared = Json.integer(verifiers, "digestsPerStep");
        int per = declared == null || declared <= 0 ? 2 : declared;
        long now = (at != null ? at : Instant.now()).getEpochSecond() / stepSeconds;
        for (long step : new long[] {now, now - 1, now + 1}) {
            if (step < fromStep || step > notAfter) continue;
            int i = (int) (step - fromStep) * per * length;
            if (i + per * length > digests.length) continue;
            byte[] stepSalt = concat(salt, (":" + step).getBytes(StandardCharsets.UTF_8));
            byte[] got = pbkdf2(given, stepSalt, iterations, length);
            for (int k = 0; k < per; k++) {
                if (MessageDigest.isEqual(Arrays.copyOfRange(digests, i + k * length, i + (k + 1) * length), got)) {
                    return step;
                }
            }
        }
        return null;
    }

    /**
     * The next offline sign-ins of a person on one device (a laptop, a kiosk, a field tablet) that
     * must sign them in with no network. Ask only right after a sign-in the person approved on the
     * phone at that device itself, never for a remote session.
     *
     * <p>{@code scopeId} is the device: 1-64 characters of a-z, 0-9, ".", "_", "-" starting with a
     * letter or a digit (compared in lower case; one id per device install); {@code scopeName}
     * (1-80 characters) and {@code account} (the account the person signs in to there, 1-255
     * characters) are shown on the phone. {@code count} 1-20 slots (null: 10), valid
     * {@code validDays} 1-30 days (null: 14). The answer is
     * {@code { scope: { id, name, epoch }, account, validUntil, codeLength, kdf: { name, iterations, length }, slots: [{ index, salt, digest, qr, qrTerminal }] }}:
     * per slot the slow digest of a 10-character code and a QR ({@code TQ4:}) only the person's
     * phone opens; nothing in it can produce a code. Offline, the device shows the lowest unused
     * slot's QR, the person scans it with the Touchque app, approves and types the code
     * (XXXXX-XXXXX); check it with {@link #verifyDeviceCode}. Indexes continue from the device's
     * last pack and are never issued twice.
     *
     * <p>Requires the workspace policies offlineSignEnabled and offlineDevicePacksEnabled (403
     * offline_device_packs_disabled); refused under a passkey-only policy (403
     * phishing_resistant_required), for a phone not enrolled for offline sign (409
     * device_not_enrolled_for_offline), for a revoked device (409 scope_revoked) and after 12 packs
     * an hour per person and device (429 too_many_packs).
     */
    public JsonNode issueDevicePack(String externalUsername, String scopeId, String scopeName, String account, Integer count, Integer validDays) {
        ObjectNode body = Json.object().put("externalUsername", externalUsername);
        body.set("scope", Json.object().put("id", scopeId).put("name", scopeName));
        body.put("account", account);
        Json.put(body, "count", count);
        Json.put(body, "validDays", validDays);
        return http.post("/offline/device-packs", body);
    }

    /**
     * A device's offline sign-ins stop (lost, stolen, reinstalled): it gets no more packs, and the
     * person's phone refuses its codes once it has the list. With {@code externalUsername} null,
     * every person's packs on that device. {@code reason}: up to 64 characters (null: "revoked").
     * The answer is {@code { revoked }}, how many packs were revoked. A reinstalled device needs a
     * new scope id.
     */
    public JsonNode revokeDeviceScope(String scopeId, String externalUsername, String reason) {
        ObjectNode body = Json.object().put("scopeId", scopeId);
        Json.put(body, "externalUsername", externalUsername);
        Json.put(body, "reason", reason);
        return http.post("/offline/device-packs/revoke", body);
    }

    /** A slot the device accepted while it had no network, and when (sent in UTC). */
    public record DeviceUse(long index, Instant at) {
    }

    /**
     * The slots a device accepted while it had no network (1-100, each within the last 60 days),
     * sent once it is back online: Touchque writes one log row per slot with the time it happened.
     * The answer is {@code { recorded, ignored }} (an index never issued or repeated, or a time out
     * of range, is ignored); 404 unknown_scope when the device has no pack for that person.
     */
    public JsonNode reportDevicePackUse(String scopeId, String externalUsername, List<DeviceUse> used) {
        ArrayNode entries = Json.array();
        for (DeviceUse u : used) entries.add(Json.object().put("index", u.index()).put("at", UTC_MILLIS.format(u.at())));
        ObjectNode body = Json.object().put("scopeId", scopeId).put("externalUsername", externalUsername);
        body.set("used", entries);
        return http.post("/offline/device-packs/report", body);
    }

    /**
     * A typed offline sign-in code in its canonical form: upper case, without spaces or dashes. Null
     * unless it is exactly 10 characters of the codes' alphabet (A-Z and 2-9 without I and O).
     */
    public static String normalizeDeviceCode(String code) {
        if (code == null) return null;
        StringBuilder given = new StringBuilder(DEVICE_CODE_LENGTH);
        for (int i = 0; i < code.length(); i++) {
            char c = code.charAt(i);
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == 0x0B || c == '-') continue;
            if (c >= 'a' && c <= 'z') c = (char) (c - 'a' + 'A');
            if (given.length() == DEVICE_CODE_LENGTH || CODE_ALPHABET.indexOf(c) < 0) return null;
            given.append(c);
        }
        return given.length() == DEVICE_CODE_LENGTH ? given.toString() : null;
    }

    /** An offline sign-in code the way the phone shows it, {@code XXXXX-XXXXX}; null unless {@link #normalizeDeviceCode} accepts it. */
    public static String formatDeviceCode(String code) {
        String given = normalizeDeviceCode(code);
        return given == null ? null : given.substring(0, 5) + "-" + given.substring(5);
    }

    /**
     * Checks the code a person typed against one slot of an offline sign-in pack, on the device and
     * with no network: PBKDF2-SHA256(code, salt || ":" || index, kdf iterations, kdf length) compared
     * in constant time with the slot's digest. Case, spaces and dashes are ignored; anything that is
     * not 10 characters of the codes' alphabet is false without computing the digest, and so is a KDF
     * other than pbkdf2-sha256. Check the lowest unused slot only. The digest takes a moment by
     * design (600,000 iterations).
     *
     * @param kdf  the pack's {@code kdf}
     * @param slot one element of the pack's {@code slots}
     */
    public static boolean verifyDeviceCode(JsonNode kdf, JsonNode slot, String code) {
        String given = normalizeDeviceCode(code);
        if (given == null || kdf == null || slot == null) return false;
        String name = Json.str(kdf, "name");
        if (name != null && !name.isEmpty() && !name.equals("pbkdf2-sha256")) return false;
        Long iterations = Json.lng(kdf, "iterations");
        Long length = Json.lng(kdf, "length");
        Long index = Json.lng(slot, "index");
        String saltText = Json.str(slot, "salt");
        String digestText = Json.str(slot, "digest");
        if (iterations == null || length == null || index == null || saltText == null || digestText == null) return false;
        if (iterations < 1 || iterations > Integer.MAX_VALUE || length < 1 || index < 1) return false;
        byte[] salt;
        byte[] digest;
        try {
            salt = Base64.getDecoder().decode(saltText);
            digest = Base64.getDecoder().decode(digestText);
        } catch (IllegalArgumentException e) {
            return false;
        }
        if (digest.length != length) return false;
        byte[] got = pbkdf2(given, concat(salt, (":" + index).getBytes(StandardCharsets.US_ASCII)), (int) (long) iterations, digest.length);
        return MessageDigest.isEqual(got, digest);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static byte[] pbkdf2(String password, byte[] salt, int iterations, int length) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, length * 8);
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static JsonNode notApprovedAsResult(Supplier<JsonNode> call) {
        try {
            return call.get();
        } catch (TouchqueApiException e) {
            if (e.status() >= 500) throw e;
            ObjectNode out = Json.object().put("approved", false);
            if (e.code() != null && REFUSAL_CODES.contains(e.code())) {
                // A refusal in the API's {code, reason} shape: the code is the reason, and the API's
                // reason ("action", "risk") says what lay behind it.
                out.put("reason", e.code());
                if (e.reason() != null && !e.reason().equals(e.code())) Json.put(out, "detail", e.reason());
            } else {
                String reason = e.reason() != null ? e.reason() : e.code() != null ? e.code() : e.error();
                Json.put(out, "reason", reason);
            }
            // POST /offline/totp/verify names what refused the code in blockedBy.
            String blockedBy = Json.str(e.body(), "blockedBy");
            if (blockedBy != null && !blockedBy.isEmpty()) out.put("detail", blockedBy);
            Json.put(out, "attemptsLeft", e.attemptsLeft());
            Json.put(out, "caseCode", e.caseCode());
            return out;
        }
    }
}
