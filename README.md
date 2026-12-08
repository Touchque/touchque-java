# Touchque for Java

The official Java server SDK for [Touchque](https://touchque.com). It covers push approvals with number
matching, passkeys, silent sign-ins, offline codes, verified webhooks, Touchque Actions, AI agent
approvals, Touchque Login (hosted sign-in and the Management API) and the server side of the
Mobile SDK.

| Artifact | What it is |
| --- | --- |
| `com.touchque:touchque-java` | The client. Java 17+, `java.net.http`, Jackson, unchecked exceptions, silent unless you pass a logger. |
| `com.touchque:touchque-spring-boot-starter` | Spring Boot 3 auto-configuration: the client bean, `@RequireTouchque` on controller methods, the relay routes `@touchque/web` needs, verified webhooks, Touchque Login through Spring Security, MCP server protection. |

📘 Full docs: **[support.touchque.com](https://support.touchque.com)**

## Install

Maven:

```xml
<dependency>
  <groupId>com.touchque</groupId>
  <artifactId>touchque-spring-boot-starter</artifactId>   <!-- Spring Boot (brings touchque-java) -->
  <version>6.2.0</version>
</dependency>
```

Gradle:

```kotlin
implementation("com.touchque:touchque-spring-boot-starter:6.2.0")   // Spring Boot
implementation("com.touchque:touchque-java:6.2.0")                  // anything else
```

## Setup

Get an API key and secret from your [Touchque dashboard](https://dashboard.touchque.com):

```bash
export TQ_API_KEY=tq_auth_your_key
export TQ_API_SECRET=your_api_secret
```

The secret signs every request. Keep it on your server: never put it in a browser or an app.

```java
var tq = new TouchqueClient();                                                           // TQ_API_KEY / TQ_API_SECRET
var tq = new TouchqueClient(new TouchqueOptions().apiKey("tq_…").apiSecret("…"));         // or your own configuration
```

`TouchqueClient` is thread-safe: create one and reuse it. In Spring Boot it is a bean, configured
with `touchque.api-key`, `touchque.api-secret` and `touchque.base-url`; anything you leave out
comes from the environment.

## Quick start (Spring Boot)

Put one annotation on each protected controller method:

```java
@PostMapping("/transfer")
@RequireTouchque("SEND_MONEY")
Receipt transfer(@RequestBody Transfer t, Approval approval) {   // only reached once the user approved
    return payments.send(t);
}

@Bean
TouchqueGuardOptions sendMoney() {   // what the phone shows for this action
    return TouchqueGuardOptions.forAction("SEND_MONEY")
        .details(c -> List.of(LoginDetail.of("Amount", c.argument(Transfer.class).amount()),
                              LoginDetail.of("To", c.argument(Transfer.class).to())));
}
```

Until the user approves on their phone, the request gets `202 {"touchque": step, "token": "..."}`.
Your page shows the step in its own design. It then sends the same request again with the header
`X-Touchque-Token` (`@touchque/web` does this for you). Once approved, the method runs once.
By default, the approver is the signed-in user: their email, else sub, else name.
`TouchqueGuardOptions` can name someone else (`user`), a `referenceId`, a `context` for your
Touchque Actions, `silentSignIn(Guard.SilentSignIn.on())`, `enroll(false)` (no first-time QR: a
user with no phone gets 202 with reason `enrollment_off`) and `errorBody`. Refusals answer 403
(rejected, blocked), 408 (expired), 423 (frozen) or 429 (rate limited), with `Retry-After` on
the last two and `Cache-Control: no-store` on every answer. Every refusal also
carries `X-Touchque-State: <state>`, and `X-Touchque-Reason: <reason>` when the step has one. A
page on another origin must expose them (`Access-Control-Expose-Headers`).

### Refusals in your app's error shape (`errorBody`)

By default, 403, 408, 423 and 429 refusals answer `{"touchque": step, "token": "..."}`, and 401,
500 and 503 answer `{"touchque": step, "error": {"code": ..., "message": ...}}`. To keep your
app's own error shape, declare a `TouchqueErrorBody` bean (every guarded method) or set
`errorBody` on one action's `TouchqueGuardOptions`:

```java
@Bean
TouchqueErrorBody touchqueErrors() {
    return r -> Map.of("message", r.message(), "code", r.code());
}
// 403 {"message":"The approval was rejected.","code":"rejected","touchque":{"state":"rejected",...}}
```

- It is called for every answer with status 400 or more (401, 403, 408, 423, 429, 500, 503),
  never for a 202 step or on approval.
- `r.status()`; `r.code()`: the guard's `error.code`, else the step's `reason`, else its
  `state`; `r.message()`: the guard's message, else a sentence for the state ("The approval was
  rejected.", "The approval expired. Try again.", "Too many rejected approvals. Try again later.",
  "Too many attempts. Try again later.", "The approval was refused."); `r.touchque()`: the step.
- What it returns is written with your app's `ObjectMapper`. When that gives a JSON object (a
  Map, a record, a bean, an `ObjectNode`), it is sent with `touchque` set to the step (the SDK's
  key wins, so `@touchque/web` still sees the state). No `token` is added. Anything else (a
  String, a number, a List, null) is sent as it is.
- The status and headers stay the same: JSON, `Cache-Control: no-store`, `Retry-After`,
  `X-Touchque-State`, `X-Touchque-Reason`. The callback gets a copy of the step.
- If it throws (a checked exception too), or returns what the `ObjectMapper` cannot write (a
  cycle, more than 1,000 levels of nesting), the default body is sent and `[Touchque] errorBody failed: <message>` is logged.
- Declare one such bean, or mark one `@Primary`: with two, refusals keep the default body.

### Without an API key

The client bean is looked up on each guarded request (the starter's is built on the first one and
kept; a prototype or per-tenant bean of yours is used as it is), so the app starts without
`TQ_API_KEY` / `TQ_API_SECRET`. Until they are set, a `@RequireTouchque` method never runs. It
answers 401 `unauthenticated` without a signed-in user, otherwise 500 with `Cache-Control: no-store`:

```json
{"touchque":{"state":"blocked","reason":"misconfigured"},"error":{"code":"misconfigured","message":"Two-factor approval is not configured correctly."}}
```

It is a 500 and not a 503 because it is a setup mistake to fix, not an outage to retry.
`@touchque/web` shows "Approvals are not set up correctly on this site." With `touchque.debug=true`
the SDK logs it once: `[Touchque] TQ_API_KEY and TQ_API_SECRET are not set: routes guarded by Touchque answer 500 misconfigured.`
The relay routes and the webhook endpoint still need the keys when the app starts. A guard inside
your own handler answers the same with `Guard.withoutClient(input)` (see below).

## Action types

`"SEND_MONEY"` above is an action type: one kind of approval, with the title the phone shows and
whether it is critical. Define each one once, in the dashboard (**Developers → Action types**)
or from code:

```java
tq.actionTypes().define("SEND_MONEY", "Send money", true);   // type, name, critical
```

A category groups the action type statistics (dashboard → **Action types → Statistics**); a
request still names only its type:

```java
JsonNode t = tq.actionTypes().define("SEND_MONEY", "Send money", null, true, null, "payment");
ActionTypes.ActionType.of(t).category();   // "payment"
```

`category` is one of `ActionTypes.CATEGORIES` (`sign_in`, `payment`, `transfer`, `account`,
`security`, `data_access`, `admin`, `other`; case does not matter, stored lower-case). Null
keeps what the dashboard has, `""` clears it, and any other value is a `TouchqueApiException`
(400 `invalid_request`, `body().get("field")` `"category"`). `ActionTypes.ActionType.of(json)` and
`ActionType.listOf(tq.actionTypes().list())` read the answers; `category()` is null when it has none.

The guard refuses what is not ready. A name that is not defined is a setup error
(`TouchqueConfigException`, "Unknown action …"): the guard answers 500 with `reason: "misconfigured"`. A type
turned off in the dashboard answers 403 with `reason: "action_disabled"`, which stops that kind of
approval at once, without a deploy.

## The three primitives (any framework)

```java
Step step = tq.start("SEND_MONEY", new StartOptions("jane@acme.com").details(List.of(LoginDetail.of("Amount", "250 EUR"))));
// step.state(): waiting (show step.number()) | enroll (show step.enroll().qrCodeDataUrl()) | passkey_required | blocked | frozen | rate_limited
Step now = tq.check(step.requestId());
Approval approval = tq.complete(step.requestId(),
    new CompleteExpectations("jane@acme.com", "SEND_MONEY", List.of(LoginDetail.of("Amount", "250 EUR")), null));
// uses the approval once, and only for this user, action and amount
```

### First-time QR: setup context

Touchque records where a first-time QR was asked for (IP, city and country, browser and OS, time)
with the secret, never in the QR, and the phone shows it before it links: someone tricked into
scanning another person's QR sees that person's city and device. `generateSecret` and
`resetSecret` both record it from the IP and User-Agent they are given; a reset given neither
drops the old QR's context, so the new QR has none. `@RequireTouchque` and the starter's relay routes
send the browser's IP and User-Agent for you; `Guard.run`, `tq.start` and `RelayHandler` send the
ones you give them for the push. When you call `generateSecret` or `resetSecret` yourself, pass
them from the request as you do for a login request.

`validateSecret` is the phone's call: the Touchque app makes it after it scans, and the
`farFromPhone` of its `setupContext` compares where the QR was asked for with the address that
calls validate. Called from your server (a test, a support tool), it compares with your server,
not the phone. `Auth.SetupContext.of(answer)` reads `setupContext` from the answer, and
`Auth.SetupContext.parse(raw)` reads the raw value. Both give null when nothing was recorded (no
usable IP or User-Agent was sent, or an older QR), and any field may be null:

```java
JsonNode qr = tq.auth().generateSecret(user, TouchqueSpring.clientIp(request), request.getHeader("User-Agent"));   // resetSecret takes them too
JsonNode answer = tq.auth().validateSecret(qr.get("secret").asText());   // as the phone would; farFromPhone: against this server
Auth.SetupContext where = Auth.SetupContext.of(answer);   // = Auth.SetupContext.parse(answer.get("setupContext")); null: none
if (where != null) {
    String city = where.location() != null ? where.location().city() : null;      // "Berlin"
    String browser = where.device() != null ? where.device().browser() : null;   // "Safari"
    // where.ip(), where.requestedAt() and where.farFromPhone() may be null too
}
```

## Guard inside your handler

`Guard.run` is the whole two-phase contract of `@RequireTouchque` as one call, for any framework
(Spring, Jakarta servlets, Micronaut, Quarkus, Javalin). Use it when your own checks must come
first. `Guard.response` turns its answer into the status, headers and JSON body that
`@RequireTouchque` and the relay send (they use it too):

```java
@RestController
class Transfers {
    private static final System.Logger LOG = System.getLogger("transfers");
    // The starter's client bean, looked up per request: it is built on the first one, not at startup.
    private final ObjectProvider<TouchqueClient> touchque;
    // Your app's ObjectMapper: an errorBody's result is written with it, as @RequireTouchque does.
    private final ObjectMapper objectMapper;

    Transfers(ObjectProvider<TouchqueClient> touchque, ObjectMapper objectMapper) {
        this.touchque = touchque;
        this.objectMapper = objectMapper;
    }

    @PostMapping("/transfer")
    ResponseEntity<?> transfer(@RequestBody Transfer t, HttpServletRequest request) {
        String user = TouchqueSpring.user(request);
        // 1. Your own checks first (ownership, balance): a request you refuse anyway never reaches the phone.
        if (!accounts.canSend(user, t.amount())) return ResponseEntity.status(409).body(Map.of("error", "insufficient_funds"));

        Guard.Input input = new Guard.Input(user, "SEND_MONEY")
            .details(List.of(LoginDetail.of("Amount", t.amount()), LoginDetail.of("To", t.to())))
            .headers(request::getHeader)
            .ip(TouchqueSpring.clientIp(request))
            .userAgent(request.getHeader("User-Agent"));
        Guard.Result r;
        try {
            r = Guard.run(touchque.getObject(), input);
        } catch (BeansException noKeys) {   // no TQ_API_KEY / TQ_API_SECRET yet: 500 misconfigured (401 without a user)
            r = Guard.withoutClient(input);
        }
        if (r.approved() == null) {
            // 2. A step (202) or a refusal: its status, headers (Cache-Control, Retry-After, X-Touchque-*) and JSON body,
            //    refusals in your error shape, exactly as @RequireTouchque sends them.
            Guard.Response res = Guard.response(r, refusal -> Map.of("message", refusal.message(), "code", refusal.code()), objectMapper, LOG);
            return ResponseEntity.status(res.status()).headers(h -> res.headers().forEach(h::set)).body(res.body());
        }
        // 3. Approved: run the action once. The approval is used up.
        return ResponseEntity.ok(payments.send(t));
    }
}
```

- The client: with the starter, take `ObjectProvider<TouchqueClient>` and call `getObject()` per
  request, falling back to `Guard.withoutClient(input)` while it cannot be built. That client
  reads `touchque.*` (application.yml), then the environment. A plain `TouchqueClient` field or
  constructor parameter builds it at startup, so the app does not start without keys, and
  `@Lazy TouchqueClient` fails, because `TouchqueClient` is final and cannot be proxied.
- Without the starter, pass `null`: `Guard.run(null, input)` uses `Guard.defaultClient()`, built
  from `TQ_API_KEY`, `TQ_API_SECRET` and `TQ_API_URL` on the first request and kept (a failed
  build is tried again on the next one). It never reads `touchque.*`. While it cannot be built,
  the answer is 401 `unauthenticated` without a user, else 500 `misconfigured`, and
  `Guard.isStatusPoll(null, input)` is false.
- That null-client path logs nothing: the SDK's logger belongs to a client, and it is silent by
  default. To fail fast, call `Guard.defaultClient()` at startup: it throws
  `TouchqueConfigException`, naming the problem. To give the path a logger, set a client built with
  one: `Guard.setDefaultClient(new TouchqueClient(new TouchqueOptions().logger(logger)))`.
  `Guard.setDefaultClient(null)` forgets it, and the next call builds one from the environment again.
  The starter never uses this default client: `@RequireTouchque`, the relay routes and the webhook
  endpoint use the `TouchqueClient` bean. In Spring tests, point that bean at your fake API
  (`touchque.base-url`, `touchque.api-key`, `touchque.api-secret` through `@DynamicPropertySource`
  or test properties) or `@Import` a `@TestConfiguration` with your own `TouchqueClient` bean,
  which replaces the starter's.
- Run it after your own checks (ownership, balance), with the details the phone shows, built on
  your server.
- Not approved: send `Guard.response(r, errorBody, objectMapper, logger)` as it is. Its headers
  are `Cache-Control: no-store`, `Retry-After` on 423 and 429, and on a refusal `X-Touchque-State`
  and `X-Touchque-Reason`. `errorBody` (null: the guard's body) is your shape for refusals, as in
  [Refusals in your app's error shape](#refusals-in-your-apps-error-shape-errorbody), and a
  `TouchqueErrorBody` bean works as it is. Its result is written with your `ObjectMapper`, and a
  failure is logged to your `System.Logger` as `[Touchque] errorBody failed: <message>`, so the
  answer is the one `@RequireTouchque` sends. The short form `Guard.response(r, errorBody)` writes
  with the SDK's own `ObjectMapper` and logs nothing; without an errorBody both are the same.
- Approved (`r.approved()` is set): run the action once. A replay of the same token is refused.
- 202 `{"touchque": step, "token": "..."}`: the page shows the step and sends the same request
  again with `X-Touchque-Token: <token>`, every ~1.5 s (`touchqueFetch` from `@touchque/web` does
  this). The token is bound to the user, action, details and `referenceId`.
- Waiting polls (`waiting`, `passkey_required`) carry the request's `expiresAt` on every answer,
  not only the first, so a page can stop by time on the latest one. It is the live expiry from
  Touchque's status answer: a Vishing Shield escalation to a passkey extends it to 180 s.
- While the first-time QR is up, polls answer `{state: "enroll", expiresAt}` without `enroll`:
  keep showing the QR you have. About 15 s before it expires, a new QR comes with
  `enroll.qrCodeDataUrl`, together with new recovery codes; the old QR and the old codes stop
  working. Pages on @touchque/web need 2.1.0.
- `enroll(false)` never shows a first-time QR: a user with no phone gets 202
  `{"state": "enroll", "reason": "enrollment_off"}`. `@touchque/web` 2.2.0 stops polling there and
  says no phone is linked yet.
- A 202 state other than `waiting` or `enroll` (`passkey_required`, `offline`, an `enroll` with a
  reason) needs `@touchque/web`, or your own UI following this contract.
- `Guard.isStatusPoll(tq, input)` is true for a poll that only reads a state (a push on its way,
  or a first-time QR with more than 15 s left), so your own rate limit can let it through. If it
  does, charge what such a poll may still start in `beforeStart(() -> ...)`: the guard calls it
  once, right before a first-time QR poll starts a push (the phone got linked) or a new QR, and
  answers your result instead when you return one. The relay routes do this, so every start is
  counted.
- `Guard.Refusal.of(r)` gives a refusal's status, code and message for your own error body.

## Waiting in one call

```java
Login.VerifyResult result = tq.login().verify(new LoginRequestOptions("jane@acme.com")
    .type("LOGIN").clientIp(ip).userAgent(userAgent)
    // Number matching: show the number now; the phone asks for it.
    .onChallenge(c -> { if (c.challengeCode() != null) notify("Pick " + c.challengeCode() + " on your phone"); }));
```

`verify` throws `TouchqueRejectedException`, `TouchqueTimeoutException` or
`TouchquePasskeyRequiredException`. On the last one, `reason()` is `policy` (approve with a
passkey) or `step_up` (the user tapped Approve during a call, and the request now waits for a
passkey). `tq.protect(request, () -> transfer())` runs your code only after an approval.

## Relay routes for `@touchque/web`

Declare the options as a bean. The starter mounts the routes at `touchque.relay.path`
(default `/touchque`):

```java
@Bean
RelayOptions<HttpServletRequest> touchqueRelay() {
    return new RelayOptions<HttpServletRequest>(TouchqueSpring::user)
        // The user who already passed your password step. Binds /login and the offline routes to them.
        .getLoginUser(req -> (String) req.getSession().getAttribute("password_verified_user"))
        .onAuthenticated((req, response, info) -> signIn(req, info.externalUsername()))
        .silentSignIn(Guard.SilentSignIn.on());   // a known browser with nothing new skips the push
}
```

Routes: `POST /login`, `/enroll/start`, `GET /enroll/status`, `/offline/challenge|verify|totp`,
`/passkey/authenticate/options|verify`, `/passkey/login/options|verify`,
`/passkey/register/options|verify`, `GET /passkey/credentials`, `DELETE /passkey/credentials/{id}`.
Pre-auth routes are rate limited: 20 per IP and 5 per username a minute. To share the limits
across instances, pass `rateLimit(…)` with a Redis store. The offline routes stay off until
`getLoginUser` is set, and so does the first-time QR on `/login`: without `getLoginUser`, a user
with no phone gets 202 `{"state": "enroll", "reason": "enrollment_off"}`. Adding a passkey for a
user with a linked phone waits for the phone first.
The relay runs after Spring Security, so your callbacks see the signed-in user. Its POSTs are
JSON, so exempt it from CSRF: `http.csrf(c -> c.ignoringRequestMatchers("/touchque/**"))`.
Outside Spring, call `new RelayHandler<>(tq, options).handle(new RelayRequest<>(…))` from your
own route.

## Webhooks

```java
@Bean
TouchqueWebhookListener webhooks() {
    return (event, request) -> {
        if (Webhook.EVENT_APPROVAL_REVOKED.equals(event.path("event").asText())) sessions.end(event.path("requestId").asText());
    };
}
```

The endpoint is `POST touchque.webhook.path` (default `/webhooks/touchque`). Each delivery is
checked first:

- the signature: your API secret over the canonical JSON;
- the signed timestamp: 5 minutes by default;
- the `jti`: a replay is answered 200 and your listener is not called again.

When your listener throws, the answer is 500 and the `jti` is released, so Touchque's retry of
that delivery runs your listener again instead of being answered as a duplicate.

The endpoint runs before Spring Security, because the signature is its authentication. The
starter registers an in-process replay cache. With several instances, declare your own
`Webhook.ReplayCache` bean, for example with Redis `SET NX EX` in `checkAndSet` and `DEL` in
`release`. Anywhere else, call `tq.webhook().verify(rawBody, signatureHeader, 300, cache)`, and
`cache.release(jti)` when your handler fails.

## Silent sign-ins

```java
Risk.CheckResult risk = tq.risk().check(new Risk.CheckOptions(user).browserProof(request.getHeader("X-Touchque-Browser")).clientIp(ip));
if (!risk.prompt()) signIn(user);   // a known browser, nothing new: no push
```

Silent sign-ins fail closed: only an answer of exactly `prompt: false` skips the phone.
`tq.risk().browsers(user)` lists a user's known browsers. `forgetBrowsers(user, null)` forgets
them, for example after a password reset. Pass the check's `correlationId()` as
`parentCorrelationId` on the push that follows (see below).

## Risk level, Device risk and one sign-in across calls

**`riskLevel` instead of a score.** Approvals and decisions say how risky Touchque's risk engine
found them in one word (the `RiskLevel` constants): `low` (allowed without number matching),
`medium` (number matching for a signal that is not a blind spot), `high` (a hard signal), `critical`
(the engine refused it), `unknown` (the only friction is a blind spot, such as no usable address) or
`unavailable` (no verdict). It is on `Login.RequestResult` and `Login.Status`, in the answers of the
passkey sign-in, the offline QR and code and `recovery().start()`, and in the login-result webhooks
(`riskLevel`). `riskScore`, where an answer still has it, is a capped sum of the risk flags' weights,
not a probability: compare `riskLevel`. Older servers leave it null.

**The page's Device risk identification.** With the Device risk tag on the page, the form carries
`touchque_request_id`, or the request the `X-Touchque-Device` header. Pass it as it came to
`deviceRiskRequestId` of `LoginRequestOptions`, `Risk.CheckOptions`, `Offline.ChallengeOptions`,
`Offline.TotpOptions`, `WebAuthn.PrimaryVerifyOptions` and `Recovery.StartOptions`: it is sent
whenever it is not null, `""` included (the page should have carried one and did not:
`device_identification_missing`, measured only), and cut to 64 characters. Leave it null on pages
without the tag. The offline QR and code, passkey sign-in and recovery also take `clientSignals`,
`deviceRisk`, `securityChanges` and `context`, as `LoginRequestOptions` does, so your workspace's
access rules and Actions see the same evidence on every channel; `WebAuthn.PrimaryVerifyOptions` and
`Offline.TotpOptions` also send the end user's `clientIp` and `userAgent`.

**One sign-in across calls.** `Risk.CheckResult.correlationId()` is the check's id, and the passkey
sign-in answers `correlationId` when it asks for a step-up. Pass it as `parentCorrelationId` on the
`login().request()` that follows for the same user, within 10 minutes: Touchque's risk engine then
reads them as one sign-in (any other value is ignored). Set `passkeyCapable(true)` when your page can
run a passkey ceremony for the request: when the risk check asks for a phishing-resistant approval and
the user has a passkey, the request then waits for the passkey (`requiresPasskey`) instead of a push.
`Offline.ChallengeOptions` and `Offline.TotpOptions` take it too: with it, such a QR or code is
refused with `passkey_required` so your page asks for the passkey.

```java
String device = request.getParameter("touchque_request_id");
if (device == null) device = request.getHeader("X-Touchque-Device");
JsonNode passed = tq.webauthn().primaryVerify(new WebAuthn.PrimaryVerifyOptions(attemptId, response)
        .clientIp(ip).userAgent(request.getHeader("User-Agent")).deviceRiskRequestId(device));
if (passed.path("requiresStepUp").asBoolean()) {
    Login.RequestResult sent = tq.login().request(new LoginRequestOptions(passed.path("externalUsername").asText())
            .clientIp(ip).deviceRiskRequestId(device)
            .parentCorrelationId(passed.path("correlationId").asText(null)).passkeyCapable(true));
    // sent.riskLevel(), sent.caseCode(): "medium", "K7P-2QX"
}
```

**The adapters do it for you.** The relay (`RelayHandler`, and the starter's relay routes) forwards
the page's identification by itself: the JSON body's `touchque_request_id` (`Guard.DEVICE_RISK_FIELD`)
first, then the `X-Touchque-Device` header (`Guard.DEVICE_HEADER`, sent by `@touchque/web`).
`@RequireTouchque` reads the header only, so your controller still gets the body. A new attempt sends
it on the push and on the silent check (polls send nothing), and the push after a silent check is
linked to it. The relay says it can run the passkey step (`passkeyCapable`); set `passkeyCapable(true)`
on `TouchqueGuardOptions` when your page runs it (`@touchque/web` with the relay mounted). Passkey
sign-in forwards the identification, the address and the browser; the offline routes need none
(Touchque links the push the QR follows). `RelayOptions` and `TouchqueGuardOptions` take
`deviceRisk(Function)` (your own source; one that returns null forwards nothing) and
`deviceRiskRequired(boolean)` (your pages always carry the tag: a request without the identification
is sent as `""`, measured only). Calling `Guard.run` yourself: `Guard.Input.headers()` reads the
header, and `deviceRisk(String)` and `passkeyCapable(boolean)` set them; `StartOptions` takes
`deviceRiskRequestId`, `parentCorrelationId` and `passkeyCapable`.

```java
@Bean
TouchqueGuardOptions sendMoney() {
    return TouchqueGuardOptions.forAction("SEND_MONEY")
        .deviceRisk(c -> c.argument(Transfer.class).touchqueRequestId()) // your own source: the form's field
        .deviceRiskRequired(true) // these pages always carry the tag: a missing identification is sent as ""
        .passkeyCapable(true);    // the page runs @touchque/web's passkey step (relay mounted)
}
```

**When the risk check cannot answer.** Your workspace decides (App user policy, "When the risk check
cannot answer"): ask with number matching (the default), refuse critical actions, or refuse. A
refusal throws `TouchqueRiskUnavailableException` (a `TouchqueApiException`, 503
`risk_unavailable`): `retryable()` is true, try again after its `retryAfter()` seconds (30 when the
API names none), and show its `caseCode()` if it keeps happening. The silent check never refuses: it
asks.

## Passkeys, offline codes, recovery, help desk

- `tq.webauthn()`: options and verify for registration, second-factor and passwordless sign-in; list and delete passkeys.
- `tq.offline()`: QR challenges and typed codes while the phone is offline. While Touchque itself
  is unreachable, `totpVerifiers(usernames, scopeId, scopeName, fromStep, steps)` and
  `Offline.matchTotpVerifier` check the scope's outage codes: digests for one scope (an organization
  or your own outage server) that the user's phone shows under the normal code, never the normal
  time-based code itself. For a terminal or a small screen,
  `challenge(new Offline.ChallengeOptions(user).qrFormat("compact").includeQrTerminal(true))` returns a
  smaller QR (`qr` starts with `TQ3:`, same challenge and same 7-character code) and `qrTerminal`, the QR
  drawn with Unicode half blocks, ready to print; the answer's `qrFormat` says which format `qr` is. The
  compact QR carries no location block, so put what the phone should show in `details`.
- `tq.recovery()` (Never Locked Out): vouchers, `start` (show `bindUri` as a QR), `status`, `veto`.
- `tq.assist()` (help desk): `open`, `verify` (a 2-digit code the agent reads to the person), `spend`, `unfreeze`, `end`.
- `ApprovalProof.verify(proof, options)`: checks the phone's own signature over what it showed ("what you see is what you sign").

## Offline sign-in packs (a device with no network)

For your own device that must sign a person in for days without reaching Touchque (a laptop, a kiosk, a
field tablet): your server asks for "the next N offline sign-ins" of that person on that device, and the
device keeps them. Per slot it gets only a salt, a slow digest (PBKDF2-SHA256) and a QR sealed for the
person's phone: nothing on the device can produce a code. Requires the workspace policies
`offlineSignEnabled` and `offlineDevicePacksEnabled`.

```java
// Your server, right after a sign-in the person approved on the phone at that device itself:
JsonNode pack = tq.offline().issueDevicePack("jane@acme.com",
        "pc-0f1e2d3c4b5a6978", "LAPTOP-JANE", // the device: one id per install, and its name
        "ACME\\jane",                         // the account, shown on the phone
        10, 14);                              // count and validDays (null: 10 and 14)
// Send the pack to the device. Offline, it shows the lowest unused slot's QR (slot "qr", or
// "qrTerminal" in a terminal); the person scans it with the Touchque app, approves and types
// the 10-character code (XXXXX-XXXXX):
if (Offline.verifyDeviceCode(pack.get("kdf"), slot, typed)) {
    // signed in: drop this slot and every lower one, keep new Offline.DeviceUse(index, Instant.now()) to report
}

// Back online:
tq.offline().reportDevicePackUse(scopeId, "jane@acme.com", used);
// A lost, stolen or reinstalled device:
tq.offline().revokeDeviceScope(scopeId, null, "lost");
```

- Issue a pack only after a sign-in the person approved on the phone **at that device itself**, never for a
  remote session.
- Show the QR of the **lowest unused slot** and accept a code only for that slot; then drop it and every
  lower one.
- Lock after **5 wrong codes in 15 minutes**, refuse when the device's **clock went back** (keep the latest
  time you have seen), and drop a pack's slots at its own `validUntil` (their QRs carry it: a newer pack does not
  extend older slots).
- Report the slots used when the device is back online, and **revoke a lost device**; a reinstalled device
  gets a new scope id. `Offline.normalizeDeviceCode` and `Offline.formatDeviceCode` ignore case, spaces and
  dashes.

## Touchque Actions

```java
tq.actions().deploy("night-alert", new Actions.DeployOptions().trigger("approval.decided")
    .template(Actions.TemplateRef.of("alert", Map.of("channel", "slack", "when", Map.of("countries", List.of("TR"))))));
JsonNode replay = tq.actions().dryRun(new Actions.Draft().trigger("login.request").code(code).limit(500));
```

The resource also has `test`, `rollback`, `logs`, `metrics`, `templates` and `secrets()`.
Action code is JavaScript that Touchque runs in a sandbox, whatever language your server uses.
Action types: `tq.actionTypes().define("SEND_MONEY", "Send money", true)`.

## AI agents

Your server registers agents (public key only) and checks their approvals. Each agent signs in
with its own key:

```java
AgentKeys.Pair keys = AgentKeys.generate();             // where the agent runs; ES256 or "EdDSA"
tq.agents().create(new Agents.CreateOptions("Invoice bot", List.of("PAY_INVOICE")).publicKey(keys.publicJwk()));

// The agent (TQ_AGENT_ID, TQ_AGENT_KEY): private_key_jwt + DPoP, never your API key.
var bot = new TouchqueAgent();
var approved = bot.requireApproval("ayse@acme.com", "PAY_INVOICE", List.of(payment), null,
    s -> say("Type " + s.challengeCode() + " on your phone"), null);

// Your server, right before it pays:
JsonNode used = tq.agents().redeemApproval(approved.approvalToken(), new ApprovalToken.Expectation("ayse@acme.com", null, payment));
```

The SDK also covers:

- mandates (`requestMandate`);
- the token vault (`tq.agents().vault()`, `bot.getConnectionToken`);
- policies, blocks and the kill switch;
- offline token checks (`verifyApprovalToken`).

`TouchqueOrgAgent` is an organization's agent on Touchque SSO. It gets DPoP tokens for one app
and supports token exchange, CIBA, the token vault and shared accounts. It can use GitHub Actions
or Kubernetes tokens instead of a stored key.

`McpAuth` protects an MCP server whose authorization server is Touchque SSO. In Spring Boot, set
`touchque.mcp.issuer`, `touchque.mcp.resource` and `touchque.mcp.tools.<tool>=<scope>`. The
starter then serves the RFC 9728 metadata and checks every request to the resource's path. Those
requests carry a Touchque token and DPoP proof, not a session: answers are 401/403 with
`WWW-Authenticate`. In your handler, `mcpAuth.requireTool(TouchqueSpring.mcpClaims(request), tool)`
refuses a missing scope with 403. If Spring Security is on, permit the MCP path to pass through.
Behind a proxy, set `server.forward-headers-strategy`, because a DPoP proof names the URL the
client called.

### Cross App Access (ID-JAG) and A2A agent cards

Cross App Access (ID-JAG) is an open IETF draft. An organization's identity provider (Touchque
SSO) can let one of its apps reach another service for a member, with no consent screen. The app
trades the member's ID token for an ID-JAG, then trades the ID-JAG for an access token at the
other service. If you run an authorization server, the verifier checks an ID-JAG (issuer, single
audience, your client, expiry, `typ`) and uses it once.

Before your agent trusts another agent's A2A card, check its signatures (A2A 1.0 §8.4: a JWS over
the RFC 8785 canonical card). Keys named by `jku` are only fetched from the card's own host or
from hosts you trust.

```java
var jag = CrossAppAccess.requestIdJag(new CrossAppAccess.RequestOptions(clientId, secret, idToken, "https://auth.files.example")
    .issuer("https://sso.touchque.com"));
JsonNode tokens = CrossAppAccess.redeemIdJag(new CrossAppAccess.RedeemOptions("https://auth.files.example/token", "acme", jag.assertion())
    .clientSecret(filesSecret));

AgentCard.verify(cardJson, new AgentCard.VerifyOptions().cardUrl("https://agent.example/.well-known/agent-card.json"));
```

Your own authorization server (jwt-bearer grant) builds the verifier once and keeps it in a field:
its used-once jti store and key cache live in the instance.

```java
class TokenEndpoint {
    private final IdJagVerifier verifier = new IdJagVerifier(new IdJagVerifier.Options("https://sso.touchque.com", "https://auth.files.example"));

    // Each jwt-bearer token request, once the client is authenticated:
    IdJagVerifier.Claims idJag(Map<String, String> form, String authenticatedClientId) {
        return verifier.verify(form.get("assertion"), authenticatedClientId);
    }
}
```

DPoP binding (RFC 9449) is optional: give one key to both calls, and each sends a fresh proof. The
identity provider binds the ID-JAG to the key (`cnf.jkt`), so a copy is useless without it;
`jag.dpopBound()` says whether it did (null without a key).

```java
var dpopKey = CrossAppAccess.createIdJagDpopKey();   // P-256, kept in this process
var jag = CrossAppAccess.requestIdJag(new CrossAppAccess.RequestOptions(clientId, secret, idToken, "https://auth.files.example")
    .issuer("https://sso.touchque.com").dpopKey(dpopKey));   // jag.dpopBound()
JsonNode tokens = CrossAppAccess.redeemIdJag(new CrossAppAccess.RedeemOptions("https://auth.files.example/token", "acme", jag.assertion())
    .clientSecret(filesSecret).dpopKey(dpopKey));

// The access token is DPoP-bound too (token_type DPoP): each call sends it with a new proof for its
// method, URL and token.
String at = tokens.get("access_token").asText();
String url = "https://api.files.example/v1/files";
HttpRequest call = HttpRequest.newBuilder(URI.create(url)).GET()
    .header("Authorization", "DPoP " + at)
    .header("DPoP", CrossAppAccess.idJagDpopProof(dpopKey, "GET", url, at, null))   // null: no server nonce
    .build();

// Your authorization server (TokenEndpoint above), once it has verified this request's DPoP proof
// (and its nonce, if it asks for one):
IdJagVerifier.Claims claims = verifier.verify(form.get("assertion"), authenticatedClientId, dpopJkt);   // claims.cnfJkt()
```

A proof names its request. `htm` is the method, trimmed of ASCII whitespace and uppercased (null
or blank: POST; any other character outside an HTTP token, NUL and U+00A0 included, throws
`TouchqueConfigException`). `htu` is the URL with the scheme and host lowercased, the default port
dropped, "/" for an empty path, the path kept as given (raw non-ASCII characters percent-encoded,
as the JDK's HttpClient sends them), and no query or fragment.

`requestIdJag` and `redeemIdJag` retry once with a server nonce (RFC 9449 §8): on a 400 or 401
`use_dpop_nonce` with a valid `DPoP-Nonce` header (printable ASCII without spaces, `"` or `\`, and
the same value if the header comes more than once), they send the same request once more, with a
new proof carrying that nonce, and no more. A 401 may ask in its `DPoP` challenge instead
(`WWW-Authenticate: DPoP error="use_dpop_nonce"`; only that challenge's own `error` counts).
A missing, empty, invalid or conflicting `DPoP-Nonce` means no retry.
`TouchqueIdJagException.dpopNonce()` is the latest valid `DPoP-Nonce` the server sent during the
call (the retry's answer's, else the first answer's), or null. A resource server can ask the same
way (401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` and a `DPoP-Nonce` header): sign the
call again with that nonce as the last argument.

Only a 2xx answer with a JSON object is a token endpoint's answer. Any other status, a redirect
included (it is never followed), throws `TouchqueIdJagException` with that `status()` and the
answer's `error` when it is an RFC 6749 error code, else `server_error`. A 2xx without a JSON object
throws `invalid_response`. A token endpoint that cannot be reached or read (refused, reset, timed
out, headers the JDK's HttpClient refuses, a body cut off or over 10 MB) throws
`temporarily_unavailable` with no `status()` and the failure as `getCause()`; an interrupted call
keeps the thread's interrupt status. Each of them carries `dpopNonce()`.

An authorization server that accepts Touchque ID-JAGs, yours or a partner company's, must verify the
DPoP proof itself (`typ` dpop+jwt, the signature with the `jwk` it carries, `htm`, `htu`, `iat`, a
`jti` used once, and the nonce if it requires one) before it calls `verify`, because `verify` uses
up the ID-JAG's `jti`. The other way round, a proof refused for its nonce (`use_dpop_nonce`) would
leave the client's retry, which sends the same ID-JAG, refused as already used. It must also check
`cnf.jkt`: refuse a bound ID-JAG unless the proof key's thumbprint matches. This SDK's verifier
does the `cnf.jkt` part when given that thumbprint (`AgentKeys.thumbprint(jwk)`, for a P-256 or
Ed25519 key): the three-argument `verify` checks it before the jti is used up; the two-argument
`verify` refuses bound ID-JAGs.

## Touchque Login (hosted sign-in)

Spring Boot, with Spring Security's OAuth2 client on the classpath:

```properties
touchque.login.domain=acme.login.touchque.com
touchque.login.client-id=…
touchque.login.client-secret=…
touchque.login.scope=openid,profile,email,offline_access
```

With no security chain of your own, every page now signs in with Touchque Login. It uses PKCE,
also for confidential apps. The sign-in starts at `/oauth2/authorization/touchque`, and sign-out
goes through Touchque (`/logout`). In your own `SecurityFilterChain`, call
`touchqueLogin.configure(http)`.

Your API checks Touchque Login access tokens with Spring Security's resource server. Set
`touchque.login.domain` and `touchque.login.audience=https://api.acme.com` to get a `JwtDecoder`.
It checks the tenant's keys (RS256), `typ` at+jwt, the issuer, expiry and that `aud` names your
API. Scopes become `SCOPE_` authorities.

Outside Spring, use `HostedLogin`, the OpenID Connect client. It does PKCE, ID token checks
(nonce, at_hash), refresh, token exchange, CIBA, the token vault, client credentials and logout.
`LoginSession` seals the sign-in state in encrypted cookies, in the same format as the Node and
Ruby SDKs:

```java
var login = new HostedLogin(new HostedLogin.Options("acme.login.touchque.com", clientId).clientSecret(secret).redirectUri("https://app/callback"));
var req = login.authorizationUrl(null);   // keep state, nonce, codeVerifier; redirect to req.url()
var tokens = login.handleCallback(callbackUrl, new HostedLogin.CallbackChecks(req.state(), req.nonce(), req.codeVerifier()));
```

The domain is reached over https. A plaintext `http://` domain is refused except on this machine
(localhost, 127.0.0.1, ::1, `*.localhost`), for `HostedLogin`, `MyAccount` and `touchque.login.domain`.

`login.myAccount(accessToken)` is the customer's own account API: profile, sign-in methods,
sessions, apps, data export and deletion. The Management API is `tq.identity()`: users, roles,
organizations, apps, connections, imports and exports, attack protection, email and SMS
providers, custom domains, the passkey domain and the user store. Its refusals throw
`TouchqueApiException` with the API's code in `error()`.

### Custom domains

Customers can sign in on your own domain (`login.acme.com`) instead of `acme.login.touchque.com`:

```java
JsonNode d = tq.identity().customDomains().create(Map.of("domain", "login.acme.com"));   // records: the TXT and CNAME to add
tq.identity().customDomains().verify(d.get("id").asText());   // checks the TXT record and the DNS now; answers the domain
Identity.CustomDomainsOverview all = tq.identity().customDomains().overview();   // domains(), verifiedDomains(), slugPasskeys()
```

On a domain your organization verified (Organization → Domains), a custom domain is verified as
it is added and needs only the CNAME. Touchque checks a new domain by itself every 5 minutes for
72 hours (`autoCheckUntil`); `dns` is what its DNS said at the last check. `list()` returns the
domains alone, `get(id)` one of them (404 `not_found` when there is none), and
`update(id, Map.of("primary", true))` makes a verified one the issuer.
`tq.identity().getCustomDomains()` is the same as `overview()`.

### Passkey domain

A passkey works only on the relying party ID (RP ID) it was made for. By default that is the host
it was made on (`acme.login.touchque.com` or your custom domain), so moving sign-in to another host
leaves your customers' passkeys behind. A passkey domain is the RP ID passkeys are made for on that
domain and every host under it:

```java
tq.identity().setPasskeyDomain("acme.com");   // passkeys made on login.acme.com belong to acme.com; null: each host its own
```

They keep working when sign-in moves to another `acme.com` host, and your own site on `acme.com`
can use them. Only a proved domain: one of your verified custom domains, or a domain above one of
them that your organization verified (Organization → Domains), since a TXT record on
`login.acme.com` proves nothing about `acme.com`. Set it before customers make passkeys: a change
that would leave customer passkeys behind is refused with 409 `passkeys_exist` (`count` in
`body()`). The other refusals are 400 `invalid_request` with `field` passkeyDomain (not a domain),
409 `not_your_domain` and 409 `organization_unavailable` (try again). Before Touchque Login is set
up for the workspace, it is 400 `invalid_request` with `field` slug. Passkeys made on
`acme.login.touchque.com` never work on a custom domain:
`tq.identity().customDomains().overview().slugPasskeys()` counts them.

### Moving customers in from your user database

Customers who are only in your own user database move in as they sign in, with no bulk import and
no password reset. Touchque asks your endpoint about an address with no account here yet:

- `user_store.verify_password` {`email`, `password`}, at a password sign-in. Answer with the user
  when the password is right: the account is made here with that password, and Touchque never asks
  about that customer again.
- `user_store.get_user` {`email`}, at a password reset, an email code or a sign-up. The account is
  made without a password (the reset or the code proves the inbox); until it has one, a password
  sign-in still asks `verify_password`.
- `user_store.ping`, from `testUserStore`.

```java
tq.identity().setUserStore("https://api.acme.com/touchque/user-store", true);   // null keeps what is set; a new endpoint starts on
tq.identity().testUserStore(null);   // null or "": a signed ping to the endpoint set (or to a url you pass): {ok, error, ms}
tq.identity().getUserStore();        // url, enabled, active, movedIn, lastCall, paused
tq.identity().removeUserStore();     // stop asking; accounts already moved in stay
```

Each request is a POST of JSON signed like Touchque's webhooks, so `tq.webhook().verify` checks it.
It checks the signature over the raw body, so a password verifies with any character in it, and
hands each unpaired surrogate back as U+FFFD, so every string encodes as UTF-8. Give it its own
route: the webhook endpoint answers `{"received":true}`, which reads as an unknown address (and
passes the ping). Let it through Spring Security (permit the path, no CSRF token: the signature is
its authentication), and answer within 5 seconds:

```java
@PostMapping("/touchque/user-store")
Map<String, Object> userStore(@RequestBody String body, @RequestHeader("x-signature") String signature) {
    ObjectNode q = tq.webhook().verify(body, signature);   // TouchqueWebhookSignatureException: not from Touchque, or too old
    String email = q.path("email").asText();
    Customer c = switch (q.path("event").asText()) {
        case "user_store.verify_password" -> customers.withPassword(email, q.path("password").asText());   // null if unknown or wrong
        case "user_store.get_user" -> customers.byEmail(email);
        default -> null;   // user_store.ping
    };
    if (c == null) return Collections.singletonMap("user", null);   // unknown address or wrong password: the same answer
    return Map.of("user", Map.of("id", c.id(), "email", email, "emailVerified", c.emailVerified()));
}
```

`user` needs `id` (yours, a string or a number) and `email` (the address asked about), and may
carry `emailVerified`, `name`, `givenName`, `familyName`, `nickname`, `picture` (https), `locale`,
`phone`, `userMetadata` and `appMetadata`. A 404 counts as `{"user": null}`. Anything else (another
status, a redirect, no answer in 5 seconds, not JSON, a user without an id or with another address)
is never a wrong password: a password sign-in or a sign-up asks the customer to try again, a reset or
an email code goes on as for an unknown address. Five in a row pause your endpoint for a minute
(`paused`).

The endpoint is https and a public address, with no user name or password in it (plain http only to
this machine outside production: localhost, 127.0.0.1, ::1, `*.localhost`, `*.test`); anything else
is 400 `invalid_request`. It is asked only while passwords are on: turning it on with
`signInMethods.password` false is refused (409 `passwords_off`), and so is turning passwords off
while it is on (409 `user_store_on`). `removeUserStore()` answers 204 also when nothing is set; a
404 `not_enabled` means Touchque Login is not set up.

## Shared Signals (security events from Touchque SSO)

When something happens to an organization member's account after sign-in, Touchque SSO sends a
Security Event Token (SET, OpenID Shared Signals Framework 1.0) to the receivers the
organization's admin adds (Organization > Continuous access): CAEP `session-revoked`,
`credential-change`, `device-compliance-change`, RISC `account-disabled`, `credential-compromise`.
End the person's sessions or ask them to sign in again. `txn()` is the case code of Touchque's
decision.

Push delivery (RFC 8935): the SET is the request body.

```java
var verifier = new SecurityEventVerifier(new SecurityEventVerifier.Options("https://sso.touchque.com", "https://app.example.com"));

@PostMapping(value = "/ssf", consumes = "application/secevent+jwt")
ResponseEntity<?> ssf(@RequestBody String body) {
    try {
        SecurityEventVerifier.SecurityEvent event = verifier.verify(body);
        if (handled.add(event.jti()) && "session-revoked".equals(event.name())) sessions.endFor(event.subject().path("email").asText());
        return ResponseEntity.accepted().build();
    } catch (TouchqueSecurityEventException e) {
        // temporarily_unavailable: the keys could not be read; 503 and the transmitter tries again.
        int status = "temporarily_unavailable".equals(e.error()) ? 503 : 400;
        return ResponseEntity.status(status).body(Map.of("err", e.error(), "description", e.getMessage()));
    }
}
```

Poll delivery (RFC 8936), with the stream's poll endpoint and token: each poll acknowledges what
the last one returned.

```java
SecurityEventVerifier.PollResult page = SecurityEventVerifier.poll(
        new SecurityEventVerifier.PollOptions(pollUrl, streamToken).ack(handledLastTime).returnImmediately(true));
handledLastTime = new ArrayList<>();
for (Map.Entry<String, String> set : page.sets().entrySet()) {   // jti -> SET
    handle(verifier.verify(set.getValue()));
    handledLastTime.add(set.getKey());
}
// page.moreAvailable(): poll again right away. Report a SET you could not handle in setErrs(…), not in ack.
```

The verifier reads the transmitter's keys from its `/.well-known/ssf-configuration` (or
`jwksUri(…)`, or pinned `jwks(…)`) and checks the RS256 signature, `typ`, the issuer, your
audience and that the SET carries one event. A SET does not expire: it says what happened, so keep
the jtis you handled and skip a repeat.

## Mobile SDK (your own app approves)

```java
JsonNode e = tq.mobile().createEnrollment(userId, false, null);   // the app spends e.enrollmentToken
Mobile.Push push = Mobile.pushFromWebhook(webhookEvent);           // a MOBILE_PUSH webhook → APNs payload / FCM data
```

Or give Touchque your APNs key or FCM service account (`updateSettings`), and Touchque sends the
pushes for you.

## Pairing a browser by QR code

Your page shows a QR code and the person scans it with the Touchque app. The phone that scanned
is the one asked to approve, with number matching. Your page sends the thumbprint of its browser
key (`@touchque/web` `browserKey.thumbprint()`). The nonce in the QR never leaves your server:
Touchque keeps only its hash.

```java
QrPairings.Created p = tq.qrPairings().create(new QrPairings.CreateOptions(thumb).clientIp(ip).userAgent(userAgent));
// show p.uri() (touchque://pair-browser?...) as a QR code; poll:
JsonNode now = tq.qrPairings().get(p.pairingId());   // waiting -> scanned -> confirmed
if ("confirmed".equals(now.path("state").asText()))
    tq.login().request(new LoginRequestOptions(now.path("externalUsername").asText()).qrPairing(p.pairingId()));
// or: tq.qrPairings().refuse(p.pairingId(), "device_not_approved", "Ask IT to approve this computer.", null, null);
```

`get` returns these states:

- `scanned` or `confirmed`: a phone holding one of your users' accounts read the QR. The answer
  includes `proximity` (same network, same country).
- `reported`: the person said someone told them to scan it. Their 2FA freezes.

`refuse` tells the phone why your own checks said no.

## A code typed back on the phone

When a sign-in needs a code another service sent the person (a text message, WhatsApp, e-mail), ask them to type it on the phone instead. The phone encrypts it to a one-time key you made for this request: Touchque only ever holds the ciphertext. Such a request lives 5 minutes.

```java
CodeReply.Key key = CodeReply.newKey();   // keep key.privateKey() for this request
Login.RequestResult sent = tq.login().request(new LoginRequestOptions(user).reply(key.publicKey(), "sms", "+**********26"));
Login.Status status = tq.login().status(sent.requestId());   // once CONFIRMED
String code = status.reply() == null ? null : CodeReply.open(key.privateKey(), sent.requestId(), status.reply().get("ct").asText());
```

## Safe Guard (Safe transactions approved on the phone)

TouchqueSafeGuard is a transaction guard for a Safe: a transaction runs only with approvals signed by the P-256 keys on its approvers' phones. You send the raw transaction; the phone decodes it itself, shows its own rows and signs what it computed with a key only its biometrics unlock. Delegatecalls, changes to the Safe and proxy upgrades are governance: scheduled, time-locked and vetoable. A phone without that key yet gets `409 crypto_key_missing`.

```java
SafeTx tx = new SafeTx("1", safe, guard).to(to).value("0").data(data).operation(0).nonce("42")
        .config(2, 3, 172800, 259200).batchTarget(multiSendCallOnly)
        .approverIndex(0);   // this approver's index in the guard
JsonNode sent = tq.safeGuard().request(new SafeGuard.RequestOptions("treasurer@acme.com", "safe_payment", tx));   // an action type from your dashboard
JsonNode done = tq.safeGuard().waitForApproval(sent.path("requestId").asText(), null, null);   // 5 minutes at most
String approval = done.path("safeTx").path("approval").asText();

// Check it yourself: your own transaction, the approver's key from the guard on chain. Name what you
// are about to do: "approve" executes it (the default), "schedule" starts a governance change's waiting time.
String purpose = governance ? "schedule" : "approve";   // your own decision: a delegatecall, a change to the Safe, a proxy upgrade
SafeApproval.Verification check = SafeApproval.verify(tx, approval, approverKey, new SafeApproval.VerifyOptions().purpose(purpose).approverIndex(0));
if (!check.valid()) throw new IllegalStateException("approval refused: " + check.reason());
String payload = "approve".equals(purpose)
        ? SafeApproval.withApprovals(ownerSignatures, List.of(approval))                 // execTransaction(…, signatures)
        : SafeApproval.scheduleCall(safe, check.governanceHash(), List.of(approval));   // a call to the guard; runs after govDelay
```

`SafeApproval.verify` makes the guard's check off chain, so a co-signer or your own server never has to trust Touchque: it computes the Safe transaction hash (EIP-712) and the governance hash from the raw fields, rebuilds the 149-byte message the phone signed and checks the P-256 signature. It refuses a high `s`, an approval that expired or is valid for more than a day, another approver index, and, when you pass `rows` or `displayDigest` from your own decoding, rows the phone did not show. Without `purpose` it accepts only an ordinary approval (`approve`): a governance approval carries no Safe nonce and only starts the guard's waiting time, so it passes only when you name `purpose("schedule")`. `reason()` is `approval_malformed`, `public_key_invalid`, `approver_index_mismatch`, `approval_expired`, `rows_differ`, `high_s` or `signature_invalid`. `SafeApproval.safeTxHash`, `governanceHash`, `message` and `displayDigest` are public too; `SafeTx.fromJson` reads the API's `safeTx` shape.

## Errors, case codes and retries

| Exception (all unchecked) | When |
| --- | --- |
| `TouchqueApiException` | Touchque answered with an error: `status()`, `code()` (`device_not_linked`, `already_used`…), `reason()`, `caseCode()`, `retryAfter()`, `retryable()`, `body()` |
| `TouchqueRiskUnavailableException` | a `TouchqueApiException`: 503 `risk_unavailable`, the risk check could not answer and your workspace refuses then; `retryable()` true, `retryAfter()` (30 when the API names none) |
| `TouchqueNetworkException` | the request never reached Touchque (safe to retry) |
| `TouchqueRejectedException`, `TouchqueTimeoutException`, `TouchquePasskeyRequiredException` | `verify` outcomes |
| `TouchqueWebhookSignatureException`, `TouchqueWebhookReplayException` | webhooks |
| `TouchqueApprovalException`, `TouchqueApprovalMismatchException` | agent approvals |
| `TouchqueConfigException` | a missing key, an unknown action type, a wrong argument |

A feature your organization cannot use here throws a `TouchqueFeatureException` (still a `TouchqueApiException`, status 403) with `feature()` (`device_risk`, `ai_agents`…) and `featureReason()`: `TouchqueFeatureNotInPlanException`, `TouchqueFeatureReadOnlyException` or `TouchqueFeatureOffException` — not in its plan (an owner or admin adds it in the Touchque dashboard), being turned off (reads work for 14 days, changes are refused) or switched off on this Touchque deployment.

Refusals to branch on are the `TouchqueErrorCodes` constants (`code()`; `reason()` says by what):
`risk_unavailable` (503, above), `phone_not_attested` (403: your workspace accepts only an attested
phone here), `passkey_required` (403, reason `action`: one of your Touchque Actions, or `risk`: the
risk check), `blocked` (403, reason `action`, `risk`, `geo_policy`, `access_policy`…) and
`requested_by_not_allowed` (400: a platform-only field this SDK never sends). `offline().verify()` and
`offline().verifyTotp()` return the 403 ones as `{approved: false, reason, detail, caseCode}` with the
code as `reason` and what lay behind it as `detail`, except `risk_unavailable`, which throws.

**"Why?" case codes.** Refusals and pushes carry a 6-character case code (`K7P-2QX`). Show it to
the user ("Tell your support team: K7P-2QX"). Your team opens the whole decision by that code in
the dashboard.

**Retries.** Every request to the Touchque API is signed with a one-time nonce, so the SDK never
replays one. Don't wrap the client in a retry layer. Retry `TouchqueNetworkException` at the call
site, and on 429 or 423 wait `retryAfter()` seconds. Cross App Access does resend once by itself:
given a DPoP key, `CrossAppAccess.requestIdJag` and `redeemIdJag` send the same form to the token
endpoint once more, with a new proof carrying the server's nonce, when it answers 400 or 401
`use_dpop_nonce` with a valid `DPoP-Nonce` header (see
[Cross App Access](#cross-app-access-id-jag-and-a2a-agent-cards)). The client never follows
redirects and refuses plain `http://` except for localhost. If you pass your own `HttpClient`,
build it with `HttpClient.Redirect.NEVER`.

**Logging.** The SDK writes nothing to any log on its own. To see its own problems (a misconfigured
guard or missing keys behind one, an `errorBody` or `onChallenge` that threw, a relay error or a
relay without `getLoginUser`, a silent sign-in check that failed), pass a `System.Logger`: `new TouchqueOptions().logger(System.getLogger("com.acme.touchque"))`,
or `debug(true)` for System.Logger `touchque`. In Spring Boot, set `touchque.debug=true` and the
level with `logging.level.touchque`. Lines carry an error's class, code and message, never a
request or a user.

### Case codes and request ids

Every `TouchqueApiException` carries two ids, 5xx errors included:

- `caseCode()`: the code to show your end user, e.g. "Something went wrong. Tell support: OR-7K2P-9QXM". A 5xx answer
  carries an error case code (`TQ-…` or `OR-…`); a refusal carries its "Why?" code (`K7P-2QX`). It may be null.
- `requestId()`: the call's `X-Request-Id`. Log it with your own error.

Your team can search both in the Touchque dashboard (Reports → Errors). Every API request sends `X-Request-Id`:
`new TouchqueOptions().requestId(() -> MDC.get("requestId"))` reuses your own id (1-64 of `A-Z a-z 0-9 . _ -`),
otherwise the SDK sends `rq_` and 16 random characters. A `TouchqueNetworkException` carries the `requestId()` it sent.

```java
try {
    tq.login().request(username);
} catch (TouchqueApiException e) {
    log.error("Touchque call failed requestId={} caseCode={}", e.requestId(), e.caseCode());
    String message = e.caseCode() != null ? "Tell support: " + e.caseCode() : "Please try again.";
}
```

## Development

```bash
mvn verify        # needs Node.js: the tests run against testing/fake-touchque-api.mjs and fixtures
```

## License

MIT
