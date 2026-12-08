package com.touchque;

/** The request never reached Touchque (DNS, connection refused, timeout). Generally safe to retry. */
public class TouchqueNetworkException extends TouchqueException {
    private final String requestId;

    public TouchqueNetworkException(String message) {
        super("Touchque: network request failed: " + message);
        this.requestId = null;
    }

    public TouchqueNetworkException(String message, Throwable cause) {
        this(message, cause, null);
    }

    public TouchqueNetworkException(String message, Throwable cause, String requestId) {
        super("Touchque: network request failed: " + message, cause);
        this.requestId = requestId;
    }

    /** The {@code X-Request-Id} the SDK sent, when the request got that far: log it. */
    public String requestId() {
        return requestId;
    }
}
