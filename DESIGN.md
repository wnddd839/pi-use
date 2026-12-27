# pi-codex — Architecture & Implementation Spec

> Minimalist, pure-Go (zero external dependencies) OpenAI ChatGPT Plus/Pro subscription account pool & OpenAI-compatible gateway using OpenAI's official **"Sign in with ChatGPT" (Agent / Plan Usage)** route — NOT unofficial Codex backend reverse-proxying.

## 1. Research Findings: Official Agent Route vs. Codex Reverse Proxy

| Dimension | Unofficial Codex Proxy (CPA / Sub2API) | Official Agent Route (`earendil-works/pi` SIWC) |
| :--- | :--- | :--- |
| Upstream Endpoint | `https://chatgpt.com/backend-api/codex/responses` (internal) | **`https://api.openai.com/v1/responses`** & **`/v1/models`** (official public API) |
| OAuth Client | Borrowed Codex CLI client ID | **Dynamic Client Registration**: `client_id=dynamic_agent_client` → OpenAI issues per-account `oaiapp_...` |
| OAuth Endpoints | Internal Codex flow | `https://auth.openai.com/api/accounts/authorize` & `/api/accounts/oauth/token` |
| OAuth Scope & Resource | Internal chatgpt scopes | `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct` with `resource=https://api.openai.com/v1` |
| Host Identity | None | Persistent `ext_agent_host_id=urn:uuid:<lowercase-uuidv4>` + `agent_name_hint=Pi` |
| Upstream Auth | Bearer + `ChatGPT-Account-Id` + forged Codex headers | Standard **`Authorization: Bearer <access_token>`** (no `OpenAI-Organization` / `OpenAI-Project`) |
| Quota Inspection | Coupled to Codex token | Separate optional ChatGPT Web Session Token (`chatgpt.com/api/auth/session` → `GET https://chatgpt.com/backend-api/wham/usage`, corresponding to `https://chatgpt.com/settings/usage`) |

Reference verified from installed official `@earendil-works/pi-ai`:
- `auth/oauth/openai-chatgpt.js`
- `providers/openai.js`
- `api/openai-responses.js`

---

## Phase 2 Runtime & IP Pool Architecture

### Zero-config startup and secret lifecycle
- `internal/config` loads, but does not export into the process environment, dotenv candidates in this order: `PI_CODEX_ENV_FILE`, `./.env`, `../.env`, executable-adjacent `.env`, then `~/.pi-codex/pi-codex.env`.
- `UpsertEnvFile` preserves unrelated keys/comments and atomically writes secret-bearing env files with `0600` permissions. Persistence simulates post-write resolution and returns `ErrEnvConflict` instead of writing a value that would be shadowed on restart.
- On first run `cmd/pi-codex` generates a `picx_` downstream API key, persists it, and never prints it. `config.Runtime` hot-swaps API keys/admin password under locks; the Admin UI rotates them without process restart.
- Admin-created sub keys are persisted separately in `api-keys.json`. Each key has a nonempty ordered account allow-list, enforced for requests, retries, and model discovery. Deleting an account never expands the scope of any existing key.
- Windows double-click startup binds the TCP listener first, then opens only the strictly constructed loopback/admin URL. Non-loopback listeners remain fail-closed without an admin password.

### IP pool, probing, and subscriptions
- `proxies.json` is atomically persisted with candidate entries and subscriptions. Public admin views always mask proxy userinfo and subscription query values.
- The pure-stdlib parser accepts line-oriented proxy URLs, schemeless `host:port[:user:pass]`, Base64-wrapped payloads, JSON arrays/wrappers, and Clash/Mihomo inline or block-style `proxies:` entries. Unsupported node types are tallied and skipped rather than silently converted.
- Subscription fetches are bounded to 4 MiB, use a credential-bearing-proxy-aware transport with no direct fallback, restrict redirects, strip cross-host credentials, and redact URLs/query secrets from errors.
- Exit-IP probing uses a transient transport and never falls back to direct egress when a proxy is configured. Probe results are persisted per candidate.
- `Pool.AssignProxies` validates all assignments, verifies account existence, performs the durable state write first, and only then commits in-memory proxy bindings. Admin distinct assignment prefers unused candidate IPs and never silently reuses them unless `allowReuse` is true.
- OAuth account creation and account patching accept either `proxyId` or a custom `proxy`, never both; masked display strings are rejected as live credentials.

---

## 2. Protocol Specifications

### 2.1 Official OAuth 2.0 + PKCE + Dynamic Registration (`internal/oauth`)
- **Authorize URL**: `https://auth.openai.com/api/accounts/authorize`
- **Token URL**: `https://auth.openai.com/api/accounts/oauth/token`
- **Resource**: `https://api.openai.com/v1`
- **Redirect URI**: `http://127.0.0.1:1455/auth/callback` (default; listener address configurable via `PI_CODEX_OAUTH_CALLBACK_ADDR`, default `127.0.0.1:1455`)
- **Scopes**: `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`
- **Authorize Query Parameters**:
  - `client_id=dynamic_agent_client`
  - `agent_name_hint=Pi` (configurable via `PI_CODEX_AGENT_NAME_HINT`)
  - `ext_agent_host_id=urn:uuid:<lowercase-uuidv4>` (generated once, persisted in pool state file)
  - `response_type=code`
  - `redirect_uri=http://127.0.0.1:1455/auth/callback`
  - `resource=https://api.openai.com/v1`
  - `scope=openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`
  - `state=<32 random bytes base64url raw>`
  - `code_challenge=<BASE64URL_RAW(SHA256(code_verifier))>`
  - `code_challenge_method=S256`
  - `nonce=<32 random bytes base64url raw>`
- **Callback Handling**:
  - Support BOTH automatic loopback HTTP listener on `127.0.0.1:1455/auth/callback` AND manual pasted callback URL submission via Admin API (`POST /admin/api/oauth/complete`).
  - Look up pending session by `state` (constant-time check & single-use delete) to prevent race conditions or stale keep-alive connection mismatches.
  - If port `1455` is already occupied, log a warning and continue serving gracefully (user can paste the final redirect URL manually).
  - Validate callback query has non-empty `code`, matching `state`, non-empty `client_id` (the issued `oaiapp_...`), and no `error`.
- **Authorization Code Exchange** (`POST https://auth.openai.com/api/accounts/oauth/token`, `application/x-www-form-urlencoded`):
  - `grant_type=authorization_code`
  - `client_id=<issued client_id from callback>`
  - `code=<code>`
  - `code_verifier=<verifier>`
  - `redirect_uri=http://127.0.0.1:1455/auth/callback`
  - `resource=https://api.openai.com/v1`
  - Validate JSON response: non-empty `access_token`, `refresh_token`, `id_token`, `expires_in > 0`, and space-delimited `scope` includes `chatgpt.tokens.use.direct`.
  - Decode unverified JWT payload of `id_token` (and fallback `access_token`) to extract `email`, `sub`, `name`, and `https://api.openai.com/auth` -> `chatgpt_account_id` for UI display & deduplication.
- **Token Refresh** (`POST https://auth.openai.com/api/accounts/oauth/token`, `application/x-www-form-urlencoded`):
  - `grant_type=refresh_token`
  - `client_id=<stored issued client_id>`
  - `refresh_token=<stored refresh_token>`
  - `resource=https://api.openai.com/v1`
  - Proactively refresh when `now >= tokenExpiresAt - 3*time.Minute`.
  - **CRITICAL**: Serialize refreshes per account using a per-account mutex / singleflight so concurrent requests never double-spend a rotated `refresh_token`. Immediately persist rotated credentials synchronously to disk (`fsync` + rename, `0600`).

### 2.2 Official Upstream API (`internal/upstream`)
- **Base URL**: `https://api.openai.com/v1`
- **Endpoints**:
  - `POST /v1/responses`
  - `GET /v1/models`
- **Headers**:
  - `Authorization: Bearer <access_token>`
  - `Content-Type: application/json`
  - `Accept: text/event-stream` (on `/v1/responses`)
  - `User-Agent: pi-codex/0.1.0`
  - Optional session affinity headers when session ID exists: `session-id`, `x-client-request-id`
  - **Never** send `OpenAI-Organization` or `OpenAI-Project`.
- **Mandatory SIWC Payload Sanitization** (verified from `@earendil-works/pi-ai` `openai-responses.js`):
  - Force `"stream": true` and `"store": false` on every upstream `/v1/responses` request.
  - Delete unsupported fields rejected by Sign in with ChatGPT tokens:
    - `prompt_cache_retention`
    - `prompt_cache_options`
    - `max_output_tokens`
    - `temperature`
  - Strip any `input` array elements whose `"type" == "configuration_update"`.
  - Preserve all other Responses API fields (`model`, `input`, `instructions`, `tools`, `tool_choice`, `parallel_tool_calls`, `reasoning`, `include`, `text`, `prompt_cache_key`, `service_tier`, etc.).
- **Error Classification**:
  - `401` → AuthError (force refresh once after an upstream token rejection, then fail over; a failed proactive refresh goes directly to failover).
  - Account deactivation, permission errors, per-account proxy failures (`egress:` / `proxyconnect` / SOCKS), `subscription_sharing_user_unavailable`, and blocked account egress → AccountError (cool down with backoff and fail over without refreshing or consuming `PI_CODEX_RETRY_BUDGET`).
  - `429` or an explicit quota error in HTTP or SSE, including `subscription_sharing_usage_limit_exceeded`, `subscription_sharing_workplace_individual_usage_limit_exceeded`, `usage_limit_reached`, `rate_limit_exceeded` and `insufficient_quota` → QuotaLimitError. Extract reset timing from `Retry-After`, `Retry-After-Ms`, `x-ratelimit-reset-*`, `x-codex-primary/secondary-*`, structured JSON (`reset_at`, `resets_at`, `resets_in_seconds`, `reset_after_seconds`, `retry_after`, `retry_after_ms`, prioritizing exhausted `used_percent >= 100` windows), or message duration hints. Without an explicit server hint, fall back to a cached exhausted window reset or progressive backoff (`10m → 30m → 60m → 2h` for usage limits; `1m → 3m → 10m → 30m` for generic rate limits) and trigger an asynchronous debounced web-quota refresh when web credentials are bound so the cooldown converges automatically to the real blocking window reset.
  - `502`, `503`, `504`, direct transport error, or body containing `subscription_sharing_usage_unavailable` → TransientUpstreamError (progressive cooldown `1m → 3m → 10m → 30m`, failover within transport retry budget)
  - Other `4xx` (e.g. `400`, `404`, `422`) → ClientError (return verbatim to downstream, do NOT failover)
- **Cooldown recovery**: The running gateway checks both upstream and web quota deadlines. The later deadline triggers an independent `/responses` probe, never a replay of user input. Persist the optional `cooldownModel` with the existing deadlines. The optional pool-level `recoveryModel` overrides it at probe time. In automatic mode use the triggering model, substituting `gpt-5.4` for missing models or `gpt-5.4-mini`. Disabled accounts are skipped. On startup, recheck overdue accounts. A single scheduler observes pool changes and runs at most four probes concurrently, one per account with a 30-second timeout. Only a completed response without a blocking window clears the cooldown. Failures reschedule using fresh upstream hints or backoff. Stale results cannot clear a newer deadline. After verification, resume the key's selection strategy for unpinned requests. Existing healthy session bindings stay in place. A failed models lookup without a cooldown lowers priority for one minute.
- **Generation failover**: Cool down the failing account and release its session pins. Before sending the first application event, retry on the next eligible account within the key's scope, even if keep-alive comments have already been sent. Each account gets one turn per pass, except for the token refresh above. Only transient failures consume `PI_CODEX_RETRY_BUDGET`. If every eligible account is cooling and the earliest recovery is within `MaxCooldownWait` (default 15s), wait with SSE keep-alive heartbeats and retry once before failing. On quota exhaustion return `429`, including when a subsequent account fails authentication. Return `503 no_available_account` for account/auth exhaustion or an already unavailable pool. Set `Retry-After` to the earliest recovery within scope when known. Live `x-codex-*` headers and `rate_limits.updated` SSE events update account quota state in place so exhausted accounts rotate cleanly on subsequent turns. After an SSE heartbeat has sent HTTP 200, report final failures via one `event: error` with the error code, intended status and optional `retry_after` in seconds instead of rewriting headers.

- **Non-stream error handling**: For generation requests, read at most 4 MiB of non-2xx or unexpected JSON/HTML bodies within 15s (or the shorter upstream idle timeout). A stalled 429 retains its status and retry headers. HTTP 200 JSON `response.failed` uses the nested error and HTTP retry hints just like a stream failure.
- **Live usage**: Merge partial primary and secondary updates by field, without reusing an expired window. Ignore malformed or out-of-range percentages. A known healthy window reset does not override `Retry-After`.
- **Rotation statistics**: Keep per-account `rotationDays` (seven local calendar dates) and `quotaRoundActive` in state. Both are optional for older records. Admin accounts expose a `rotation` summary with seven ordered dates. `rounds` estimates fully consumed five-hour quotas: the first generation 429 or equivalent quota failure counts as one on its originating account until recovery or explicit clearance. Partial usage and probes do not count. Count switches only when a different account is acquired for a retry, and credit generation usage to the actual responder. These daily counts do not affect selection. The separate optional `usageBuckets` hold at most 60 five-minute intervals of completed generations and tokens, exposed as `rotation.recent5h`. Equal last-used timestamps in round-robin use the in-memory pick order.

### 2.3 Web Token Quota Query (`internal/quota`)
- Corresponding ChatGPT page: `https://chatgpt.com/settings/usage`
- Session helper page: `https://chatgpt.com/api/auth/session`
- Quota API endpoint: `GET https://chatgpt.com/backend-api/wham/usage`
- Input acceptance (`ParseWebTokenInput`):
  - Accept a login cookie, a raw JWT `accessToken` or full JSON copied from `https://chatgpt.com/api/auth/session` (including `user.email` when present).
  - For a new binding with `fetchQuota`, compare supplied, renewed and usage emails with the target before saving. Never substitute the target email as evidence. Reject conflicting account IDs when the usage endpoint and target both supply one, even when emails match. For temporary credentials on an account with a known email, require a matching email or a matching account ID returned by the usage endpoint. Failed verification leaves the previous binding intact.
- Request headers:
  - `Authorization: Bearer <web_access_token>`
  - `ChatGPT-Account-Id: <web_account_id>` (if available)
  - `Accept: application/json`
  - `Referer: https://chatgpt.com/settings/usage`
  - `Origin: https://chatgpt.com`
  - Standard browser `User-Agent`
- Parse JSON response:
  - `plan_type`, `email`, `account_id`
  - `rate_limit`: `allowed`, `limit_reached`, `primary_window` (`used_percent`, `limit_window_seconds`, `reset_after_seconds`, `reset_at`), `secondary_window` (optional, same fields)
  - `additional_rate_limits` (optional slice)
  - `credits`: `has_credits`, `unlimited`, `overage_limit_reached`, `balance`
- Compute `RemainingPercent` (`0..100`):
  - If `!allowed || limit_reached`: `0`
  - Else `100 - max(primary.used_percent, secondary.used_percent)` clamped to `[0, 100]`
  - Use the latest future reset among exhausted main windows. Never borrow a healthy window's reset when an exhausted window has no usable time. If only an explicit quota gate blocks usage, use the earliest active reset. A healthy web snapshot cannot bypass the gateway's pending generation check or clear an explicit upstream cooldown.
  - Persist `upstreamCooldownCategory` and `upstreamCooldownEstimated` alongside the upstream deadline. Older state files remain readable; recognized 429/quota diagnostics retain quota protection. A successful connectivity probe does not clear quota cooldowns. A web quota refresh may refine locally estimated quota cooldowns.

---

## 3. Downstream HTTP API (`internal/server`)

- `GET /health` — liveness probe (`{"status":"ok"}`)
- `GET /readyz` — readiness probe (reports enabled/healthy account counts)
- `GET /v1/models` (and alias `GET /models`) — OpenAI model list (fetched from upstream via an active account, 60s cache + singleflight, fallback to curated OpenAI models)
  - Model discovery advertises at most 512,000 tokens. Prefer the upstream maximum, then the reported window, defaulting to 512,000 for missing metadata and fallback models. Keep `context_window`, `max_context_window`, `context_length` and `limit.context` consistent, respect smaller `max_input_tokens`, and retain other limit fields. This is a client hint, not request truncation. Forward the caller's `service_tier` unchanged on both generation endpoints, including retries.
- `POST /v1/responses` (and alias `POST /responses`) — **Primary OpenAI Responses API**:
  - `stream: true`: pass through named SSE events with immediate flush + keep-alive pings (`: keep-alive\n\n`).
  - `stream: false` (or omitted): call upstream with `stream: true`, aggregate until `response.completed` / `response.incomplete` / `response.failed`, and return standard OpenAI `response` JSON object.
- `POST /v1/chat/completions` (and alias `POST /chat/completions`) — **OpenAI Chat Completions compatibility**:
  - Translate Chat Completions request → Responses API payload (supporting system/developer/user/assistant/tool messages, multimodal `image_url`, function `tools`, `tool_choice`, `reasoning_effort`, `response_format`).
  - Translate Responses SSE stream → standard Chat Completions SSE chunks (`content`, `reasoning_content`, `tool_calls`, final usage chunk, `[DONE]`) or non-stream `chat.completion` JSON.
- `GET /admin/` (and `/admin`, `/direct-admin`, `/direct-admin/`, `/`) — Embedded single-file Admin UI (`//go:embed`).
- Generation prefers a valid per-key session pin. Main keys and new sub keys default to `least_usage`: minimize failure penalty, active requests, recent input plus output tokens, completed generations, then last use. Skip token comparison if a finalist has completions but no reported tokens. Existing sub keys keep their saved strategy, including `fill_first` (configured order) and `round_robin` (least recent use). Model lookups use rotation and do not count as generations. Explicit client `prompt_cache_key` values are preserved; otherwise a stable session ID yields a key-scoped cache routing hint.
- `/admin/api/*` — JSON management endpoints:
  - `GET /admin/api/overview` — pool summary, global stats, server config info (masked), host ID, callback status, recovery model override
  - `PUT /admin/api/recovery-model` — set the pool-wide probe model with `{"model":"model-id"}`; an empty string restores automatic selection
  - `GET /admin/api/accounts` — list accounts (NEVER expose raw `accessToken`, `refreshToken`, or `webSessionToken`; only masked hints / booleans / metadata / quota / stats)
  - `POST /admin/api/oauth/start` — start SIWC OAuth session (`label`, optional `proxy`, optional `accountId` for reconnect); returns `{sessionId, authorizeUrl, callbackListening, redirectUri}`
  - `GET /admin/api/oauth/status?id=<sessionId>` — poll session status (`pending` / `completed` / `failed`, account ID, error)
  - `POST /admin/api/oauth/complete` — manually submit pasted callback URL `{sessionId, callbackUrl}`
  - `POST /admin/api/accounts/{id}/enable` & `/disable` — toggle account
  - `PATCH /admin/api/accounts/{id}` — update label / proxy / webSessionToken (accepts raw token or `/api/auth/session` JSON)
  - `DELETE /admin/api/accounts/{id}` — remove account
  - `POST /admin/api/accounts/{id}/quota` — refresh web quota for one account
  - `POST /admin/api/accounts/quota-refresh` — batch refresh web quota for all accounts with web token
  - `POST /admin/api/accounts/{id}/test` — quick live connectivity probe (`GET /v1/models` or tiny `/v1/responses`), clearing non-quota upstream cooldowns on success
  - `POST /admin/api/accounts/{id}/clear-cooldown` — manually clear upstream and quota cooldowns and reset consecutive failure backoff
  - `POST /admin/api/accounts/import` — batch import accounts JSON (dedup by `sub`/`email`/`id`)
  - `GET /admin/api/accounts/export` — export sanitized or full backup (admin-auth gated)
  - `GET` and `POST /admin/api/accounts/tokens` — download and import versioned login-state JSON. Requires a configured admin password. Only account identity and OAuth/optional web quota credentials are portable; existing destination accounts are skipped and newly imported accounts start disabled.
  - `GET` and `POST /admin/api/sub-keys` and `PATCH` and `DELETE /admin/api/sub-keys/{id}` — manage scoped keys; only creation returns the full secret.
  - `GET /admin/api/usage` — downstream inference request and token stats, including cached input tokens divided by all input tokens, with an API key breakdown. First-token latency measures the first streamed response text, not reasoning, tool arguments, or non-streaming responses. The overview's `usageToday` uses the same journal; `stats` remains available as account-level operational counters.

---

## 4. Non-Functional & Quality Requirements (Blocking Review Criteria)

1. **Zero external Go dependencies**: `go.mod` must have NO `require` block. Go 1.26 standard library only.
2. **Thread safety & zero data races**: `go test -race ./...` MUST pass cleanly.
3. **Refresh token safety**: Per-account refresh serialization lock; rotated `refresh_token` persisted synchronously via `atomicwrite.Write` (`temp + fsync + rename`, `0600`).
4. **No secret leakage**: Tokens and API keys never returned raw in account listings or logs; constant-time comparison (`crypto/subtle`) for API key & admin password; request bodies capped (`MaxBytesReader`, default 32MB).
5. **Streaming correctness**. Propagate cancellation upstream. Allow 120 seconds for upstream Responses headers. Buffer up to 2 MiB of initial Responses metadata and empty message, reasoning or text events. Flush them in order on first output, successful termination or buffer overflow. Discard them on failover. Both streaming endpoints use one heartbeat schedule per request (default 15 seconds) across account attempts, including token refresh and waiting for headers. Heartbeats send only SSE comments, never buffered events. Once the first application event is sent, flush each event immediately and never replay the request. Signal unexpected EOF or idle timeout on a committed stream with an SSE error, not `[DONE]`. Use `bufio.Reader.ReadBytes('\n')` to support large base64 and tool events.
6. **Pure-stdlib Proxy Support**: Per-account `http`, `https`, `socks5`, `socks5h` proxy via `internal/egress` (RFC 1928/1929), never silently falling back to direct if a configured proxy fails.
7. **Clean minimalist Admin UI**: Single embedded HTML/CSS/JS file, light/dark clean engineering dashboard aesthetic inspired by `codebuddy-proxy`, zero external CDN/fonts, works offline, clear UX for OAuth sign-in + manual URL fallback + Web Token paste & quota visualization.
