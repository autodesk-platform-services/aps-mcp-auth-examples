# aps-mcp-server-remote-proxy

A thin MCP resource server that delegates *all* OAuth-authorization-server
responsibilities to a separate service, `simple-oauth-proxy` (see the sibling
folder in this repo). This server only:

1. Advertises that proxy as its authorization server via RFC 9728 protected
   resource metadata.
2. Verifies each request's bearer token by calling the proxy's
   `POST /internal/exchange` (server-to-server, HTTP Basic auth with the shared
   APS app credentials) — never by inspecting the token itself, and never by
   forwarding it to APS (no token passthrough).

This is the "separate service" counterpart to `aps-mcp-server-remote-internal-proxy`,
which embeds the same authorization-server role directly in the MCP server
process instead.

## Authentication flow

The full round trip the first time a user connects and asks a question:

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP Client
    participant S as MCP Server<br/>(/mcp)
    participant X as simple-oauth-proxy
    participant B as User Browser
    participant P as APS

    rect rgb(235, 244, 255)
    Note over C,X: MCP client ↔ proxy (proxy is the authorization server)
    C->>S: GET /mcp (no token)
    S-->>C: 401 + WWW-Authenticate<br/>(resource metadata URL)
    C->>S: GET /.well-known/oauth-protected-resource/mcp
    S-->>C: metadata → simple-oauth-proxy is my authorization server
    C->>X: OAuth (CIMD registration)
    end

    rect rgb(235, 255, 240)
    Note over X,P: proxy ↔ APS (upstream OAuth, first login only — refreshed transparently after)
    X->>B: redirect to APS authorize URL
    B->>P: authenticate + consent
    P-->>B: redirect /callback?code
    B->>X: GET /callback?code
    X->>P: exchange code → APS access + refresh token
    end

    X-->>C: MCP access token (proxy-issued)
    C->>S: /mcp + Bearer <proxy token>

    rect rgb(255, 245, 235)
    Note over S,X: MCP server ↔ proxy (server-to-server, every request)
    S->>X: POST /internal/exchange<br/>(Basic auth, shared APS client credentials)
    X-->>S: { active, scope, upstream_access_token, ... }
    S->>S: 3lo/pkce: use upstream_access_token directly<br/>2lo/ssa: ignore it, use own shared AppAuthProvider/ServiceAuthProvider
    end

    S->>P: call Data Management API with APS token
    P-->>S: data
    S-->>C: tool result
```

## How `APS_AUTH_MODE` interacts with the proxy

`simple-oauth-proxy` always performs the real APS 3-legged OAuth flow for its
own AS→APS bridge — that's its whole purpose, and it doesn't have an
`APS_AUTH_MODE` switch of its own. What *this* server does with the exchange's
result depends on its own `APS_AUTH_MODE`:

- **`3lo` / `pkce`** — uses the real, per-user APS access token the proxy obtained
  via `/internal/exchange`, cached briefly in memory keyed by the MCP bearer token.
  These two are indistinguishable from here: the user-facing flow happens entirely
  inside the proxy, and this server only ever sees the resulting token. If an
  exchange comes back without one, the request is rejected with a 401 rather than
  quietly falling back to an app-wide identity.
- **`2lo` / `ssa`** — still calls `/internal/exchange` on every request (it's the
  only way to confirm the bearer token is one the proxy actually issued), but
  ignores the APS token it returns and calls APS with its own shared
  `AppAuthProvider`/`ServiceAuthProvider` instead, since those credentials don't
  depend on which MCP user is calling.

The exchange cache is an `lru-cache` (15 min TTL), so entries for bearer tokens
that are never presented again are reclaimed instead of accumulating. Each cached
entry is still re-validated against its own expiry on every read.

## Running it

Start `simple-oauth-proxy` first (see its own README), then:

```sh
cp .env.example .env   # point AUTH_PROXY_ISSUER_URL at the running proxy
npm start
```

Connect an MCP client that supports OAuth + CIMD to `http://localhost:8082/mcp`
(or your configured `PUBLIC_URL`).
