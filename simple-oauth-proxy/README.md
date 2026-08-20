# simple-oauth-proxy

A simple, standalone OAuth 2.1 authorization-server proxy, built on
[FastMCP](https://gofastmcp.com/)'s `OIDCProxy`, that sits in front of an MCP
server (or any resource server that speaks the same `/internal/exchange`
contract). It works with any OIDC-discoverable upstream provider - point
`OIDC_DISCOVERY_URL` at one and it becomes that provider's OAuth proxy.

> Note: this repo's `aps-mcp-server-remote-proxy` example configures it for
[APS](https://aps.autodesk.com/), but nothing here is APS-specific.

## What it does

- MCP clients authenticate here via standard OAuth 2.1, identified by a
  **Client ID Metadata Document** (CIMD) — supported natively by FastMCP's
  `OIDCProxy`. Dynamic Client Registration is explicitly disabled.
- This proxy is a confidential OAuth client of the upstream provider
  configured via `OIDC_DISCOVERY_URL`: on first login it runs the standard
  authorization-code flow, and thereafter transparently refreshes the cached
  upstream token as needed — this always happens, regardless of what auth
  mode the consuming MCP server is configured with (that switch lives on the
  MCP server side, not here — see `aps-mcp-server-remote-proxy/README.md`
  for the APS example).
- `POST /internal/exchange`: given a proxy-issued MCP access token (via HTTP
  Basic auth with the shared OAuth client credentials), returns the
  corresponding upstream access token. **Not advertised in any discovery
  document** — it's a private, server-to-server endpoint.

## Known gaps vs. a fully hardened implementation

- `MCP_RESOURCE_URL` (the resource server's bare base URL, no `/mcp` suffix -
  `OIDCProxy` appends its own mount path automatically) is passed as `resource_base_url`,
  which enforces RFC 8707 `resource` validation on the authorize request (client-requested
  `resource` must match `resource_base_url + "/mcp"`) and sets it as the JWT audience.
  `forward_resource=False` still applies to the *upstream* leg, since APS has no
  resource-indicator support.
- No RFC 9207 `iss` parameter on the callback redirect.
- DCR is disabled via an internal-attribute override (`client_registration_options`),
  not a public constructor flag — could break on a FastMCP upgrade.
- FastMCP shows its own interactive consent screen before redirecting to the
  upstream provider.

## Running it

```sh
python -m venv .venv && source .venv/bin/activate
pip install -e .
cp .env.example .env   # fill in OAUTH_CLIENT_ID/OAUTH_CLIENT_SECRET/OIDC_DISCOVERY_URL/OAUTH_SCOPES
python -m simple_oauth_proxy
```

Register `<PROXY_ISSUER_URL>/callback` as a callback URL with your upstream
provider (e.g. an APS app at https://aps.autodesk.com/myapps).

Verify the private exchange endpoint is locked down:

```sh
curl -i -X POST http://localhost:8083/internal/exchange -d "token=x"                # expect 401
curl -i -X POST http://localhost:8083/internal/exchange -u wrong:creds -d "token=x" # expect 401
```

Then start `aps-mcp-server-remote-proxy` (see its own README) pointed at this
service via `AUTH_PROXY_ISSUER_URL`/`AUTH_PROXY_INTERNAL_URL`.
