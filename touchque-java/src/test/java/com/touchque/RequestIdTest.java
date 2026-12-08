package com.touchque;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/** X-Request-Id out and back, and the case code of a 5xx. */
class RequestIdTest {
    private static TouchqueClient client(String baseUrl, Supplier<String> requestId) {
        return new TouchqueClient(new TouchqueOptions().apiKey("tq_test_key").apiSecret("test_secret").baseUrl(baseUrl).requestId(requestId));
    }

    @Test
    void everyRequestSendsAGeneratedIdOrTheCallersOwn() throws Exception {
        List<String> seen = new CopyOnWriteArrayList<>();
        try (Support.Stub stub = new Support.Stub(s -> {
            seen.add(s.header("X-Request-Id"));
            return Support.Answer.json(200, Map.of("requestId", "r1", "status", "PENDING"));
        })) {
            client(stub.baseUrl, null).login().request("jane@acme.com");
            client(stub.baseUrl, null).login().request("jane@acme.com");
            client(stub.baseUrl, () -> "req-abc.123_X").login().request("jane@acme.com");
            client(stub.baseUrl, () -> "has space").login().request("jane@acme.com");
            client(stub.baseUrl, () -> { throw new IllegalStateException("no request in scope"); }).login().request("jane@acme.com");
        }
        assertTrue(seen.get(0).matches("rq_[a-z2-7]{16}"), seen.get(0));
        assertTrue(seen.get(1).matches("rq_[a-z2-7]{16}"), seen.get(1));
        assertNotEquals(seen.get(0), seen.get(1));
        assertEquals("req-abc.123_X", seen.get(2));
        assertTrue(seen.get(3).startsWith("rq_"));
        assertTrue(seen.get(4).startsWith("rq_"));
    }

    @Test
    void a5xxCarriesTheCaseCodeAndTheAnsweredRequestId() throws Exception {
        try (Support.Stub stub = new Support.Stub(s -> new Support.Answer(500,
                Map.of("error", "internal_error", "caseCode", "OR-7K2P-9QXM", "requestId", "body-id"), Map.of("X-Request-Id", "header-id")))) {
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> client(stub.baseUrl, null).login().request("jane@acme.com"));
            assertEquals(500, e.status());
            assertEquals("OR-7K2P-9QXM", e.caseCode());
            assertEquals("header-id", e.requestId());
        }
    }

    @Test
    void theRequestIdFallsBackToTheBodyThenToTheIdSent() throws Exception {
        try (Support.Stub stub = new Support.Stub(s -> Support.Answer.json(502, Map.of("caseCode", "TQ-AAAA-BBBB", "requestId", "body-id")))) {
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> client(stub.baseUrl, () -> "mine-1").login().request("jane@acme.com"));
            assertEquals("body-id", e.requestId());
            assertEquals("TQ-AAAA-BBBB", e.caseCode());
        }
        // A 4xx body's requestId is an approval request's id, never the X-Request-Id.
        try (Support.Stub stub = new Support.Stub(s -> Support.Answer.json(403, Map.of("code", "blocked", "requestId", "login-1")))) {
            TouchqueApiException e = assertThrows(TouchqueApiException.class, () -> client(stub.baseUrl, () -> "mine-1").login().request("jane@acme.com"));
            assertEquals("mine-1", e.requestId());
            assertNull(e.caseCode());
        }
    }

    @Test
    void aNetworkErrorCarriesTheIdSent() {
        TouchqueNetworkException e = assertThrows(TouchqueNetworkException.class, () -> client("http://127.0.0.1:1", () -> "mine-2").login().request("jane@acme.com"));
        assertEquals("mine-2", e.requestId());
    }
}
