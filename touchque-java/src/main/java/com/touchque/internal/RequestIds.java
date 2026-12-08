package com.touchque.internal;

import java.net.http.HttpHeaders;
import java.security.SecureRandom;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/** The {@code X-Request-Id} every API call carries: the caller's own, or a generated {@code rq_} id. Internal API. */
public final class RequestIds {
    /** The header Touchque reads and answers with. */
    public static final String HEADER = "X-Request-Id";

    private static final Pattern VALID = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final char[] ALPHABET = "abcdefghijklmnopqrstuvwxyz234567".toCharArray();
    private static final SecureRandom RANDOM = new SecureRandom();

    private RequestIds() {
    }

    /** True when Touchque keeps {@code id} as sent: 1-64 of {@code A-Z a-z 0-9 . _ -}. */
    public static boolean isValid(String id) {
        return id != null && VALID.matcher(id).matches();
    }

    /** A new id: {@code rq_} and 16 random lowercase base32 characters. */
    public static String generate() {
        byte[] bytes = new byte[16];
        RANDOM.nextBytes(bytes);
        StringBuilder sb = new StringBuilder("rq_");
        for (byte b : bytes) sb.append(ALPHABET[b & 31]);
        return sb.toString();
    }

    /** The id to send: the supplier's when it gives a valid one, else a new one. A supplier that throws is ignored. */
    public static String outgoing(Supplier<String> supplier) {
        if (supplier != null) {
            try {
                String own = supplier.get();
                if (isValid(own)) return own;
            } catch (RuntimeException ignored) {
                // a supplier must never break a request
            }
        }
        return generate();
    }

    /**
     * The id Touchque answered with: the response header, else (on a 5xx only) the body's
     * {@code requestId}, else the one sent. A 4xx body's {@code requestId} is an approval request's id.
     */
    public static String answered(HttpHeaders headers, String bodyRequestId, String sent, int status) {
        if (headers != null) {
            String h = headers.firstValue(HEADER).orElse(null);
            if (h != null && !h.isEmpty()) return h;
        }
        if (status >= 500 && bodyRequestId != null && !bodyRequestId.isEmpty()) return bodyRequestId;
        return sent;
    }
}
