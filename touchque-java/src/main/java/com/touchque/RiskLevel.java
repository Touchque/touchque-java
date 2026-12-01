package com.touchque;

/**
 * How risky Touchque's risk engine found a request, in one word instead of a score: the
 * {@code riskLevel} of the login answer and status, the passkey sign-in, the offline answers,
 * {@code recovery.start} and the login-result webhooks. Null from older servers. New values may be
 * added in minor versions. {@code riskScore}, where an answer still has it, is a capped sum of flag
 * weights, not a probability: compare {@code riskLevel} instead.
 */
public final class RiskLevel {
    /** Allowed without number matching. */
    public static final String LOW = "low";
    /** Number matching for a signal that is not a blind spot. */
    public static final String MEDIUM = "medium";
    /** A hard signal. */
    public static final String HIGH = "high";
    /** The risk engine refused it (BLOCK). */
    public static final String CRITICAL = "critical";
    /** The only friction is a blind spot (no usable address, counters unavailable). */
    public static final String UNKNOWN = "unknown";
    /** The risk engine gave no verdict. */
    public static final String UNAVAILABLE = "unavailable";

    private RiskLevel() {
    }
}
