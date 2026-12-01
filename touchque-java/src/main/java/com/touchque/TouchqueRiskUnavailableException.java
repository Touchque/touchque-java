package com.touchque;

import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Touchque's risk check could not answer and your workspace's "When the risk check cannot answer"
 * setting ({@code riskCheckUnavailable}: refuse, or refuse for critical actions) refuses this sign-in
 * (HTTP 503 {@code risk_unavailable}). Nothing was sent to the phone. Retryable: try again after
 * {@link #retryAfter()} seconds; show {@link #caseCode()} if it keeps happening. A
 * {@link TouchqueApiException}, so existing {@code catch} blocks still see it.
 */
public class TouchqueRiskUnavailableException extends TouchqueApiException {
    /** The wait when the API names none, in seconds. */
    public static final int DEFAULT_RETRY_AFTER_SECONDS = 30;

    public TouchqueRiskUnavailableException(int status, ObjectNode body, String message) {
        super(status, body, message);
    }

    /** Seconds to wait before trying again: the API's {@code retryAfter} (or Retry-After header), else 30. */
    @Override
    public Integer retryAfter() {
        Integer wait = super.retryAfter();
        return wait != null && wait > 0 ? wait : DEFAULT_RETRY_AFTER_SECONDS;
    }

    /** Always true: the same call can succeed once the risk check answers again. */
    @Override
    public boolean retryable() {
        return true;
    }
}
