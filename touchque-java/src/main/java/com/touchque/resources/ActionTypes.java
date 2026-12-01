package com.touchque.resources;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.touchque.internal.Json;
import com.touchque.internal.TouchqueHttp;
import java.util.ArrayList;
import java.util.List;

/**
 * Action types (LOGIN, SEND_MONEY…): what a user is asked to approve. Define them from code at
 * start-up instead of clicking them into the dashboard.
 */
public final class ActionTypes {
    /** The Second Thought questions an action type can ask (at most two). */
    public static final List<String> SECOND_THOUGHT_QUESTIONS = List.of(
            "someone_guiding", "safe_account", "remote_access", "asked_for_code", "support_call",
            "met_online", "promised_return", "know_recipient", "sim_in_hand");

    /**
     * The categories an action type can have: a fixed list, so the action type statistics
     * (dashboard: Action types, Statistics) group the same way for every workspace. Touchque matches
     * them case-insensitively and stores them lower-case.
     */
    public static final List<String> CATEGORIES = List.of(
            "sign_in", "payment", "transfer", "account", "security", "data_access", "admin", "other");

    private final TouchqueHttp http;

    /** Internal: use {@code tq.actionTypes()}. */
    public ActionTypes(TouchqueHttp http) {
        this.http = http;
    }

    /** Second Thought questions of an action type; {@code locale} tr or en. */
    public record SecondThought(List<String> questions, String locale) {
    }

    /**
     * An action type as {@link #define} and {@link #list} return it. {@code category}: one of
     * {@link #CATEGORIES}, or null when it has none (or the server is older); {@code secondThought}
     * the stored questions ({@code {questions, locale}}) or null; {@code raw} the whole JSON object.
     */
    public record ActionType(String id, String type, String name, String description, boolean critical, boolean active,
                             String category, JsonNode secondThought, JsonNode raw) {
        /**
         * Reads one action type from the JSON of {@link #define} or an element of {@link #list}.
         * Null when it is null or not an object. Lenient: a field that is missing or of the wrong
         * type is null (false for {@code critical} and {@code active}); it never throws.
         */
        public static ActionType of(JsonNode json) {
            if (json == null || !json.isObject()) return null;
            JsonNode st = json.get("secondThought");
            return new ActionType(Json.str(json, "id"), Json.str(json, "type"), Json.str(json, "name"), Json.str(json, "description"),
                    Json.bool(json, "critical"), Json.bool(json, "active"), Json.str(json, "category"),
                    st != null && st.isObject() ? st : null, json);
        }

        /** Every action type of a {@link #list} answer; empty when it is not an array. */
        public static List<ActionType> listOf(JsonNode array) {
            List<ActionType> out = new ArrayList<>();
            if (array != null && array.isArray()) {
                for (JsonNode x : array) {
                    ActionType t = of(x);
                    if (t != null) out.add(t);
                }
            }
            return out;
        }
    }

    /**
     * Creates the action type, or updates its name, description, critical flag and Second Thought
     * questions. Safe on every start-up: it never re-enables a type an admin disabled.
     * {@code secondThought}: at most two of {@link #SECOND_THOUGHT_QUESTIONS}, asked on the phone
     * before Approve (a risky answer makes the approval provisional); an empty list turns them off,
     * null keeps what the dashboard has. Null name: the type.
     */
    public JsonNode define(String type, String name, String description, Boolean critical, SecondThought secondThought) {
        return define(type, name, description, critical, secondThought, null);
    }

    /**
     * {@link #define(String, String, String, Boolean, SecondThought)} with a category.
     * {@code category}: one of {@link #CATEGORIES} (case does not matter), sent as given; an empty
     * string clears it (sent as {@code null}); null keeps what the dashboard has. Touchque refuses
     * any other value with a {@link com.touchque.TouchqueApiException} (400 {@code invalid_request},
     * {@code body().get("field")} {@code category}). Read it back with {@link ActionType#of}.
     */
    public JsonNode define(String type, String name, String description, Boolean critical, SecondThought secondThought, String category) {
        ObjectNode body = Json.object().put("type", type).put("name", name != null ? name : type);
        if (description != null) body.put("description", description);
        Json.put(body, "critical", critical);
        if (secondThought != null) {
            ObjectNode st = Json.object();
            ArrayNode q = Json.array();
            if (secondThought.questions() != null) secondThought.questions().forEach(q::add);
            st.set("questions", q);
            Json.put(st, "locale", secondThought.locale());
            body.set("secondThought", st);
        }
        if (category != null) {
            if (category.isEmpty()) body.putNull("category");
            else body.put("category", category);
        }
        return http.post("/action-types", body);
    }

    /** Creates or updates the action type with its name. */
    public JsonNode define(String type, String name, boolean critical) {
        return define(type, name, null, critical, null);
    }

    /** Every action type: a JSON array. */
    public JsonNode list() {
        return http.get("/action-types");
    }
}
