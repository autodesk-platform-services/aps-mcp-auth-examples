# aps-mcp-server-remote-auth0

An MCP server reachable over HTTP, authenticated using an **external identity
provider** (Auth0 in this example — any standard OAuth 2.0 + JWKS provider works,
see below).

Two independent OAuth relationships meet here, and they never mix:

- **Layer 1** (MCP client ↔ this server): every `/mcp` request must carry an
  `Authorization: Bearer` token issued by the IdP. Clients register via a
  [Client ID Metadata Document](https://workos.com/blog/client-id-metadata-documents-cimd-oauth-client-registration-mcp)
  instead of Dynamic Client Registration. This server only *verifies* tokens —
  the IdP remains the authorization server.
- **Layer 2** (this server ↔ APS): controlled by `APS_AUTH_MODE`. For `2lo`/`ssa`
  there's a single app-/service-wide APS identity shared by every caller. For
  `3lo`/`pkce`, each IdP user gets their own `ThreeLeggedAuthProvider`,
  cached in memory keyed by the IdP subject (`sub` claim) — the first time a given
  user calls a tool without one, they get back a plain-text sign-in link instead of
  data; once they complete APS's own 3-legged consent out-of-band
  (`GET /auth/callback`), retrying the same tool call works.

  A token without a `sub` claim is rejected outright: keying on a missing subject
  would silently collapse every such caller onto one shared APS identity.

  The per-user cache is an idle-expiring `lru-cache` (12 h TTL, refreshed on every
  access), so a process that runs for weeks doesn't accumulate refresh tokens for
  users who never come back. Pending sign-ins expire after 10 minutes, comfortably
  outliving the 5-minute APS authorization code they correspond to.

The Layer-1 token is **never** forwarded to APS.

MCP transport is sessionless: a fresh server instance is built per HTTP request
(no `Mcp-Session-Id`) from the validated Layer-1 subject. APS providers and
pending sign-ins remain process-local state for this example.

## Authentication flow

The full round trip the first time a user connects and asks a question:

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP Client
    participant S as MCP Server<br/>(/mcp)
    participant A as Auth0
    participant B as User Browser
    participant P as APS

    rect rgb(235, 244, 255)
    Note over C,A: Layer 1 — MCP client ↔ MCP server
    C->>S: GET /mcp (no token)
    S-->>C: 401 + WWW-Authenticate<br/>(resource metadata URL)
    C->>S: GET /.well-known/oauth-protected-resource/mcp
    S-->>C: metadata → Auth0 is my authorization server
    C->>A: OAuth (CIMD registration, RFC 8707 resource)
    A-->>C: access token (JWT)
    C->>S: /mcp + Bearer <Auth0 JWT>
    S->>S: verify JWT via JWKS → userId = sub
    end

    rect rgb(235, 255, 240)
    Note over S,P: Layer 2 — MCP server ↔ APS (per user, out-of-band)
    S->>S: no APS credentials for this user yet
    S-->>C: tool result: "Sign in" link
    B->>P: open link, authenticate + consent
    P-->>B: redirect /auth/callback?code&state
    B->>S: GET /auth/callback?code&state
    S->>P: exchange code → APS credentials
    S->>S: cache APS credentials for this Auth0 user
    end

    Note over C,P: Subsequent calls reuse cached tokens
    C->>S: retry /mcp tool call
    S->>P: call Data Management API with APS token
    P-->>S: data
    S-->>C: tool result
```

## Swapping in a different IdP

Auth0 is just one option. Everything IdP-specific lives in the "Layer 1" block at
the top of `src/index.ts` (`auth0TokenVerifier`, `fetchAuth0OAuthMetadata`) — swap
in any provider that exposes an OIDC discovery document and JWKS endpoint (WorkOS,
Okta, Entra ID, Keycloak, ...).

## Setting up Auth0 (Layer 1)

1. Create an **API** in your Auth0 tenant (Applications > APIs > Create API) with
   Identifier `<PUBLIC_URL>/mcp` — it must match exactly.
2. Settings > Advanced: enable **Client ID Metadata Document Registration** and
   the **Resource Parameter Compatibility Profile**.
3. Grant the MCP client(s) you intend to use access to this API.

## Setting up APS 3-legged OAuth (Layer 2, `APS_AUTH_MODE=3lo` or `pkce`)

1. Reuse or create a **Traditional Web App** at https://aps.autodesk.com/myapps.
2. Add `<PUBLIC_URL>/auth/callback` to its allowed callback URLs.
3. Set `APS_CLIENT_ID`, `APS_CLIENT_SECRET`, `APS_CALLBACK_URL` in `.env`.

For `pkce`, omit `APS_CLIENT_SECRET` — each sign-in is proved with a per-login
`code_verifier`/`code_challenge` pair instead. Both modes are driven through the
same relay and the same `/auth/callback`; they differ only in how this server
proves its identity to APS when redeeming the code.

The per-user APS token cache is kept in memory for this example — swap it for
Redis (or similar) in production, and note this server cannot be horizontally
scaled without doing so.

## Running it

`PUBLIC_URL` is a full base URL, including scheme — `https://your-server.example.com`
for a real deployment, or `http://localhost:8081` (matching `PORT`) for local
development. It must match the Auth0 API Identifier and APS callback URL set up
above exactly.

```sh
cp .env.example .env   # fill in PUBLIC_URL, AUTH0_DOMAIN, and your chosen APS_AUTH_MODE
npm start
```

Connect an MCP client that supports OAuth + CIMD to `<PUBLIC_URL>/mcp`.
