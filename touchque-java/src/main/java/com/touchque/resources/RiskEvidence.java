package com.touchque.resources;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.SecurityChanges;
import com.touchque.internal.Json;
import java.util.Map;

/**
 * The end user's evidence that every assessing call sends the same way: {@code login.request},
 * {@code risk.check}, the offline QR and code, passkey sign-in and {@code recovery.start}.
 */
final class RiskEvidence {
    /** The longest Device risk identification Touchque reads (a dre_ id is 26 characters). */
    static final int DEVICE_RISK_REQUEST_ID_MAX = 64;

    private RiskEvidence() {
    }

    /**
     * The page's Device risk identification as it goes to the API: null stays out; any string goes,
     * {@code ""} included (the page runs the tag and carried none: device_identification_missing,
     * measured only), cut to 64 characters (never inside a surrogate pair).
     */
    static String deviceRiskRequestId(String id) {
        if (id == null || id.codePointCount(0, id.length()) <= DEVICE_RISK_REQUEST_ID_MAX) return id;
        return id.substring(0, id.offsetByCodePoints(0, DEVICE_RISK_REQUEST_ID_MAX));
    }

    /** Adds the page's identification under the rule above. */
    static void putDeviceRiskRequestId(ObjectNode body, String id) {
        String value = deviceRiskRequestId(id);
        if (value != null) body.put("deviceRiskRequestId", value);
    }

    /** Adds each evidence field that is given. */
    static void addTo(ObjectNode body, String deviceRiskRequestId, String deviceRisk, String clientSignals,
                      SecurityChanges securityChanges, Map<String, Object> context) {
        Json.put(body, "clientSignals", clientSignals);
        Json.put(body, "deviceRisk", deviceRisk);
        putDeviceRiskRequestId(body, deviceRiskRequestId);
        if (context != null && !context.isEmpty()) body.set("context", Json.toNode(context));
        if (securityChanges != null) Json.putNode(body, "securityChanges", securityChanges.toJson());
    }
}
