# pi-codex

`pi-codex` is a minimalist, pure-Go account-pool and OpenAI-compatible gateway for ChatGPT Plus/Pro subscriptions using OpenAI's official **Sign in with ChatGPT / Agent Plan Usage** OAuth route.

It does **not** reverse-proxy the unofficial Codex backend. Upstream traffic goes to the official public API endpoints:

- `POST https://api.openai.com/v1/responses`
- `GET https://api.openai.com/v1/models`

The implementation uses only the Go 1.26 standard library. `go.mod` intentionally has no `require` block.

## Features

- Official OAuth 2.0 + PKCE dynamic-agent flow
  - automatic loopback callback on `127.0.0.1:1455`
  - manual pasted-callback fallback
  - persistent `ext_agent_host_id`
  - per-account serialized refresh-token rotation
  - synchronous durable credential persistence (`temp + fsync + rename`, mode `0600`)
- Account pool
  - enable/disable, labels, per-account proxy
  - fill-first selection for new conversations, with least-recently-used rotation as a sub-key option
  - API-key-scoped session affinity with automatic failover when the pinned account becomes unavailable
  - quota, auth, and transient-upstream cooldowns
- Official upstream sanitization
  - forces `stream:true` and `store:false`
  - strips SIWC-unsupported fields and `configuration_update` input items
  - never sends `OpenAI-Organization` or `OpenAI-Project`
- Downstream APIs
  - `POST /v1/responses` with true SSE pass-through
  - non-stream Responses aggregation from the forced upstream stream
  - `POST /v1/chat/completions` compatibility translation
  - `GET /v1/models` with cache + singleflight + curated fallback
- ChatGPT web quota inspection
  - accepts a raw web `accessToken` JWT or full `/api/auth/session` JSON
  - displays remaining quota and applies quota cooldowns
- Pure-stdlib proxy support
  - `http://`, `https://`, `socks5://`, `socks5h://`
  - SOCKS5 username/password implemented directly from RFC 1928/1929
  - configured proxy failure never silently falls back to direct egress
- Embedded single-file admin dashboard
  - no CDN, no fonts, no JavaScript dependencies
  - light/dark mode, OAuth flow, manual callback, quota, import/export
  - hot API-key and admin-password generation/rotation persisted to `.env`
  - sub API keys restricted to an ordered set of accounts
  - cache hit rate (cached input tokens divided by all input tokens), including an API key breakdown
- IP pool and proxy subscriptions
  - persisted `proxies.json` candidate pool with single/batch import
  - plain lines, `ip:port:user:pass`, Base64, JSON, and Clash/Mihomo YAML parsing
  - subscription URL add/sync/delete with redacted diagnostics
  - real exit-IP/latency probes, shared-IP warnings, and distinct-IP assignment
  - per-account pool picker (`proxyId`) or custom validated proxy URL

## Build

Requires Go 1.26 or newer.

```sh
go build -o bin/pi-codex.exe ./cmd/pi-codex
```

On Linux/macOS use any output filename you prefer:

```sh
go build -o bin/pi-codex ./cmd/pi-codex
```

## Run

For normal use, no manual environment setup is required. Double-clicking `pi-codex.exe` (or running `./bin/pi-codex`) automatically:

1. loads `PI_CODEX_ENV_FILE`, `./.env`, `../.env`, the executable-adjacent `.env`, then `~/.pi-codex/pi-codex.env` without polluting the process environment;
2. generates a random downstream API key on first run and atomically persists it to the resolved env file;
3. binds the listener before opening the admin dashboard in the default browser on Windows double-click startup.

Secrets are never printed to the console. Open the admin UI to copy the generated key:

```text
http://127.0.0.1:8787/admin/
```

The **Access & Security** card can add, rotate, show/hide, copy, and delete downstream API keys, and generate, set, or (loopback-only) disable the admin password. Changes are persisted to the env file and hot-applied without restart. Non-loopback listeners still fail closed unless an admin password is configured or `PI_CODEX_ALLOW_INSECURE_NON_LOOPBACK=true` is explicitly set.

## Configuration

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `PI_CODEX_LISTEN_ADDR` | `127.0.0.1:8787` | downstream/admin HTTP listener |
| `PI_CODEX_STATE_FILE` | `$HOME/.pi-codex/state.json` | durable account-pool state |
| `PI_CODEX_API_KEYS` | empty | comma-separated downstream API keys |
| `PI_CODEX_API_KEY` | empty | single downstream API key alternative |
| `PI_CODEX_ADMIN_PASSWORD` | empty | admin dashboard/API password |
| `PI_CODEX_OAUTH_CALLBACK_ADDR` | `127.0.0.1:1455` | OAuth loopback listener |
| `PI_CODEX_AGENT_NAME_HINT` | `Pi` | official agent name hint |
| `PI_CODEX_UPSTREAM_BASE_URL` | `https://api.openai.com/v1` | upstream base URL |
| `PI_CODEX_AUTH_AUTHORIZE_URL` | official URL | OAuth authorize endpoint |
| `PI_CODEX_AUTH_TOKEN_URL` | official URL | OAuth token endpoint |
| `PI_CODEX_OAUTH_RESOURCE` | `https://api.openai.com/v1` | OAuth resource indicator |
| `PI_CODEX_CHATGPT_USAGE_URL` | official URL | ChatGPT web quota endpoint |
| `PI_CODEX_MAX_BODY_BYTES` | `33554432` | downstream/admin request cap |
| `PI_CODEX_RETRY_BUDGET` | `3` | pre-commit upstream failover attempts |
| `PI_CODEX_MODELS_CACHE_TTL` | `60s` | `/v1/models` cache TTL |
| `PI_CODEX_SESSION_TTL` | `24h` | in-memory session affinity TTL |
| `PI_CODEX_SHUTDOWN_TIMEOUT` | `10s` | graceful shutdown deadline |

## Connecting an account

1. Open `http://127.0.0.1:8787/admin/` and unlock the dashboard.
2. Enter a label and optional per-account proxy.
3. Click **Start OAuth sign-in**.
4. Complete the OpenAI sign-in page.
5. If the browser cannot reach the local callback listener, copy the complete final redirect URL (including `code`, `state`, and `client_id`) into the manual callback box and submit it.

The admin table never displays raw access, refresh, ID, or web session tokens. Only boolean presence flags and short suffix hints are shown.

## Optional web quota token

Quota inspection corresponds to `https://chatgpt.com/settings/usage` and is separate from the official agent OAuth credential.

In the account editor, paste either:

- the raw `accessToken` JWT copied from `https://chatgpt.com/api/auth/session`, or
- the complete JSON object from that page.

pi-codex extracts `accessToken` and `account.id`, then calls:

```text
GET https://chatgpt.com/backend-api/wham/usage
```

A healthy quota clears only prior quota-originated cooldowns. It never clears an upstream-error cooldown.

## Client usage

### Responses API, streaming

```sh
curl -N http://127.0.0.1:8787/v1/responses \
  -H "Authorization: Bearer $PI_CODEX_API_KEYS" \
  -H "Content-Type: application/json" \
  -d '{
    "model":"gpt-5",
    "input":"Write a haiku about reliable infrastructure.",
    "stream":true
  }'
```

### Responses API, non-streaming

Omit `stream` or set it to `false`. pi-codex still uses upstream streaming internally, waits for `response.completed`, `response.incomplete`, or `response.failed`, and returns the final standard Responses object.

### Chat Completions compatibility

```sh
curl http://127.0.0.1:8787/v1/chat/completions \
  -H "Authorization: Bearer $PI_CODEX_API_KEYS" \
  -H "Content-Type: application/json" \
  -d '{
    "model":"gpt-5",
    "messages":[
      {"role":"system","content":"Be concise."},
      {"role":"user","content":"Explain connection pooling in one sentence."}
    ]
  }'
```

Streaming Chat Completions returns standard `chat.completion.chunk` events and ends with `data: [DONE]`.

### Session affinity

Send a stable `X-Pi-Codex-Session`, `X-Session-Id`, `X-Opencode-Session`, `X-Conversation-Id`, `Conversation-Id`, or `Session-Id` header. Without a header, the gateway tries `prompt_cache_key`, `metadata.session_id`, a fingerprint of the instructions and first user turn for requests carrying message history, then `user` as a compatibility fallback. Use a different explicit ID for unrelated conversations.

An existing healthy per-key pin takes priority. Otherwise, main keys fill older accounts first and sub keys use their configured order or rotate. When the client has not supplied a `prompt_cache_key`, the gateway derives a stable one from the API key identity and conversation ID. This helps upstream cache routing; actual cache hits depend on the upstream and matching prompt prefixes.

### Sub API keys

In **客户端接入与安全 → 子 API Keys**, choose one or more accounts in priority order and create a key. Copy the full secret when it is shown; later views only show a masked value. Send it like a main key. Responses, Chat Completions, model lookups, and retries never use accounts outside the allow-list. If every assigned account is unavailable, generation fails without falling back to the global pool. Changes apply to new requests without a restart.

The admin API lists and creates keys at `/admin/api/sub-keys` and updates or deletes them at `/admin/api/sub-keys/{id}`. Sub keys persist separately from the main keys in `api-keys.json` next to `state.json`.

## HTTP API summary

| Endpoint | Purpose |
| --- | --- |
| `GET /health` | liveness |
| `GET /readyz` | account readiness counts |
| `GET /v1/models`, `/models` | model list |
| `POST /v1/responses`, `/responses` | Responses API |
| `POST /v1/chat/completions`, `/chat/completions` | Chat Completions compatibility |
| `GET /admin/` | embedded dashboard |
| `GET /admin/api/overview` | pool/config/callback summary |
| `GET /admin/api/accounts` | sanitized account list |
| `POST /admin/api/oauth/start` | create OAuth session |
| `GET /admin/api/oauth/status?id=...` | poll OAuth state |
| `POST /admin/api/oauth/complete` | submit pasted callback URL |
| `POST /admin/api/accounts/{id}/enable` | enable account |
| `POST /admin/api/accounts/{id}/disable` | disable account |
| `PATCH /admin/api/accounts/{id}` | label/proxy/web token update |
| `DELETE /admin/api/accounts/{id}` | delete account |
| `POST /admin/api/accounts/{id}/quota` | refresh one web quota |
| `POST /admin/api/accounts/quota-refresh` | refresh all web quotas |
| `POST /admin/api/accounts/{id}/test` | live connectivity probe |
| `POST /admin/api/accounts/import` | batch import |
| `GET /admin/api/accounts/export` | sanitized or full backup (`?full=true`) |

## Security notes

- API keys and the admin password use constant-time digest comparison.
- Admin account listings never expose raw token values.
- Full backup exports contain secrets and are only available through the authenticated admin API.
- State writes are atomic and durable; the state file is written with mode `0600`.
- Request bodies are capped with `http.MaxBytesReader`.
- SSE lines are read with `bufio.Reader.ReadBytes`, not `bufio.Scanner`'s small token limit.
- Once downstream SSE headers/bytes are committed, pi-codex never switches accounts midstream.
- Proxy configuration errors and proxy dial failures are surfaced; pi-codex does not silently fall back to direct egress.

## Verification

```sh
go vet ./...
go test -race ./...
go build -o bin/pi-codex.exe ./cmd/pi-codex
```

`go.mod` should remain free of every external `require` block.
