package com.touchque.flow;

import com.touchque.LoginDetail;
import java.util.List;
import java.util.Map;

/** What to start an approval for. */
public final class StartOptions {
    final String user;
    List<LoginDetail> details;
    String referenceId;
    String ip;
    String userAgent;
    String browserProof;
    Map<String, Object> context;
    boolean enroll = true;
    String deviceRiskRequestId;
    String parentCorrelationId;
    boolean passkeyCapable;

    /** @param user the user in YOUR system */
    public StartOptions(String user) {
        this.user = user;
    }

    public StartOptions details(List<LoginDetail> v) {
        this.details = v;
        return this;
    }

    public StartOptions referenceId(String v) {
        this.referenceId = v;
        return this;
    }

    /** The end user's IP: sent with the push and, for a user with no phone, with the first-time QR (the phone shows where it was asked for). */
    public StartOptions ip(String v) {
        this.ip = v;
        return this;
    }

    /** The end user's User-Agent, sent like {@link #ip(String)}. */
    public StartOptions userAgent(String v) {
        this.userAgent = v;
        return this;
    }

    /** Silent sign-ins: the {@code X-Touchque-Browser} header, passed through untouched. */
    public StartOptions browserProof(String v) {
        this.browserProof = v;
        return this;
    }

    /** For your Touchque Actions only ({@code event.context}). */
    public StartOptions context(Map<String, Object> v) {
        this.context = v;
        return this;
    }

    /**
     * The page's Device risk identification, as it came ({@code touchque_request_id} or
     * {@code X-Touchque-Device}): sent whenever it is not null, {@code ""} included (the page should
     * have carried one and did not), cut to 64 characters.
     */
    public StartOptions deviceRiskRequestId(String v) {
        this.deviceRiskRequestId = v;
        return this;
    }

    /** The silent check (or passkey step-up) this push follows: its {@code correlationId}. */
    public StartOptions parentCorrelationId(String v) {
        this.parentCorrelationId = v;
        return this;
    }

    /** Your page can run the passkey step ({@code passkey_required}) for this request; sent only when true. */
    public StartOptions passkeyCapable(boolean v) {
        this.passkeyCapable = v;
        return this;
    }

    /**
     * False: never show the first-time linking QR (a typed username proves nothing). A user with no
     * phone then gets {@code enroll} with reason {@code enrollment_off}.
     */
    public StartOptions enroll(boolean v) {
        this.enroll = v;
        return this;
    }
}
