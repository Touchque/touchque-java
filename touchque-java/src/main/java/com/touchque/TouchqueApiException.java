package com.touchque;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.internal.Json;

/**
 * The API answered with an error (status 400 or more). {@link #status()} is the HTTP
 * status, {@link #code()} the machine-readable code ({@code device_not_linked},
 * {@code unknown_action}, {@code already_used}…) and {@link #body()} the decoded JSON body.
 */
public class TouchqueApiException extends TouchqueException {
    private final int status;
    private final ObjectNode body;
    private String requestId;

    public TouchqueApiException(int status, ObjectNode body) {
        this(status, body, null);
    }

    public TouchqueApiException(int status, ObjectNode body, String message) {
        super(message != null ? message : firstNonNull(Json.str(body, "message"), Json.str(body, "error"), "Touchque API error: HTTP " + status));
        this.status = status;
        this.body = body != null ? body : Json.object();
    }

    private static String firstNonNull(String... values) {
        for (String v : values) {
            if (v != null) return v;
        }
        return null;
    }

    /** HTTP status code (404, 409, 423, 429…). */
    public int status() {
        return status;
    }

    /** The decoded JSON body of the error. */
    public ObjectNode body() {
        return body;
    }

    /** Machine-readable error code, e.g. {@code device_not_linked}; see {@link TouchqueErrorCodes}. */
    public String code() {
        return Json.str(body, "code");
    }

    /** The API's {@code error} field. */
    public String error() {
        return Json.str(body, "error");
    }

    /**
     * Why a request was refused (offline codes, blocked requests). With the code
     * {@code passkey_required} or {@code blocked}: what lies behind it ({@code action}: one of your
     * Touchque Actions, {@code risk}…).
     */
    public String reason() {
        return Json.str(body, "reason");
    }

    /** Offline sign: wrong codes left before the challenge locks. */
    public Integer attemptsLeft() {
        return Json.integer(body, "attemptsLeft");
    }

    /** Seconds to wait before retrying (429 / 423, 503 {@code risk_unavailable}), from the body or the Retry-After header. */
    public Integer retryAfter() {
        return Json.integer(body, "retryAfter");
    }

    /**
     * Whether the same call can succeed when tried again later: true only for
     * {@link TouchqueRiskUnavailableException} (503 {@code risk_unavailable}).
     */
    public boolean retryable() {
        return false;
    }

    /**
     * The code to show the user ("Tell support: OR-7K2P-9QXM"): a refusal's "Why?" case code
     * ({@code K7P-2QX}), or a 5xx error's case code ({@code TQ-…}, {@code OR-…}); your team opens
     * it in the dashboard. Null when the answer has none.
     */
    public String caseCode() {
        return Json.str(body, "caseCode");
    }

    /**
     * The call's {@code X-Request-Id} (Touchque's answer header, else the body's, else the one
     * sent): log it; your team can search it in the dashboard.
     */
    public String requestId() {
        return requestId;
    }

    /** Internal: sets the call's {@code X-Request-Id}; returns this exception. */
    public TouchqueApiException withRequestId(String requestId) {
        this.requestId = requestId;
        return this;
    }

    /** Where to send the person instead (help desk: {@code never_locked_out}). */
    public String route() {
        return Json.str(body, "route");
    }
}
