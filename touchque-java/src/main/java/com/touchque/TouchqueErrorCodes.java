package com.touchque;

/**
 * {@code code} values of refusals a risk-aware integration branches on
 * ({@link TouchqueApiException#code()}, and the {@code reason} of an offline code that was not
 * approved). Others exist: treat a code you do not know as a refusal. New codes are added in minor
 * versions.
 */
public final class TouchqueErrorCodes {
    /**
     * 503: Touchque's risk check could not answer and your workspace's setting for that
     * ({@code riskCheckUnavailable}) refuses this sign-in. Retryable: {@link TouchqueRiskUnavailableException}.
     */
    public static final String RISK_UNAVAILABLE = "risk_unavailable";
    /** 403: your workspace accepts only a phone that proved it runs the genuine app (attestation) here. */
    public static final String PHONE_NOT_ATTESTED = "phone_not_attested";
    /** 403: only a passkey may approve this; {@code reason} {@code action} (one of your Touchque Actions) or {@code risk} (the risk check). */
    public static final String PASSKEY_REQUIRED = "passkey_required";
    /** 403: refused; {@code reason} says by what: {@code action} (one of your Touchque Actions), {@code risk}, {@code geo_policy}, {@code access_policy}, {@code provisional}… */
    public static final String BLOCKED = "blocked";
    /** 400: {@code requestedBy} is for Touchque's own platform only; this SDK never sends it. */
    public static final String REQUESTED_BY_NOT_ALLOWED = "requested_by_not_allowed";

    private TouchqueErrorCodes() {
    }
}
