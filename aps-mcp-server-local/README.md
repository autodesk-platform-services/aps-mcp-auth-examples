# aps-mcp-server-local

The simplest example in this repo: an MCP server that talks to its client over
**STDIO**, with no MCP-layer authentication whatsoever. That's fine here — STDIO
means the client spawned this process directly (e.g. a desktop AI assistant), so
the "connection" is inherently as trusted as running any other local command.

The only authentication happening is between this server and **APS** itself,
controlled entirely by `APS_AUTH_MODE`:

- `2lo` — 2-legged OAuth (`AppAuthProvider`). One app-wide APS identity, ready
  immediately, no user interaction.
- `3lo` — 3-legged OAuth (`ThreeLeggedAuthProvider`, with a client secret). On the first tool call, since
  there's no user signed in yet, the server opens a short-lived local HTTP
  server on `APS_CALLBACK_URL` to catch the redirect and returns a sign-in link
  as that tool's result instead of the actual result — shown right in the
  conversation, unlike a startup `console.error`, which is easy to miss. Once
  the user follows the link and the server exchanges the resulting code, a
  retry of the tool call succeeds; after that, the access token is refreshed
  automatically as needed.
- `pkce` — 3-legged OAuth with PKCE, for when there's no client secret to hold.
  The same `ThreeLeggedAuthProvider` constructed *without* a secret: same lazy,
  first-tool-call sign-in as `3lo`, but the exchange proves itself with a
  per-login `code_verifier` instead.
- `ssa` — Secure Service Account (`ServiceAuthProvider`). A non-human APS
  identity authenticated via a signed JWT assertion; also ready immediately, no
  user interaction, no refresh token to manage.

Exposes the two standard tools from `@aps-mcp-auth-examples/shared`: `list-projects`
and `list-contents`.

## Authentication flow

For `3lo`/`pkce`, the first tool call while unsigned-in triggers a one-time
interactive sign-in and returns a sign-in link as that call's result instead of
the actual result; the user follows it, then retries the tool call, which now
succeeds. `2lo`/`ssa` skip straight to the tool call every time, since their
app-wide identity is ready immediately:

```mermaid
sequenceDiagram
    autonumber
    participant C as MCP Client
    participant S as MCP Server<br/>(STDIO)
    participant B as User Browser
    participant P as APS

    Note over C,S: STDIO transport, no MCP-layer auth — the client spawned this process directly

    rect rgb(235, 255, 240)
    Note over C,P: First tool call, not signed in yet (3lo / pkce only)
    C->>S: call tool (list-projects / list-contents)
    S->>S: start loopback callback server, build APS sign-in URL
    S-->>C: tool result: "please sign in: <url>"
    B->>P: open URL, authenticate + consent
    P-->>B: redirect APS_CALLBACK_URL?code
    B->>S: GET APS_CALLBACK_URL?code (loopback)
    S->>P: exchange code → APS access + refresh token
    end

    Note over C,P: Every tool call once signed in (all modes)
    C->>S: call tool (list-projects / list-contents)
    S->>S: 2lo/ssa: reuse app-wide token<br/>3lo/pkce: refresh cached token if needed
    S->>P: call Data Management API with APS token
    P-->>S: data
    S-->>C: tool result
```

## Running it

```sh
cp .env.example .env   # then fill in the values for your chosen APS_AUTH_MODE
npm start
```

To try it with the MCP Inspector instead of a real client:

```sh
npx @modelcontextprotocol/inspector npm start
```
