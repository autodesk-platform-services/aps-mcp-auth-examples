"""A FastMCP-based OAuth 2.1 authorization-server proxy in front of an MCP
server. The MCP server itself is *not* implemented here - this proxy's only
job is minting/validating the MCP-facing tokens and bridging them to upstream
OIDC-provider tokens via `POST /internal/exchange`, which a separate
resource-server MCP process (see `aps-mcp-server-remote-proxy/` in this repo
for an APS-flavored example) calls with the shared OAuth client credentials
over HTTP Basic auth. See the README for the full picture, including known
gaps vs. a fully hardened implementation.
"""

import base64
import hmac
import time

from fastmcp import FastMCP
from fastmcp.server.auth.oidc_proxy import OIDCProxy
from key_value.aio.stores.memory import MemoryStore
from starlette.requests import Request
from starlette.responses import JSONResponse

from .config import config


def build_oidc_proxy() -> OIDCProxy:
    proxy = OIDCProxy(
        config_url=config.oidc_discovery_url,
        client_id=config.client_id,
        client_secret=config.client_secret,
        base_url=config.issuer_url,
        issuer_url=config.issuer_url,
        # The resource server's URL (aps-mcp-server-remote-proxy), not this proxy's own
        # base_url. Without this, OIDCProxy's client-resource check (authorize()) falls
        # back to comparing against base_url and rejects every request with
        # "Resource mismatch" since the resource server runs on a different origin/port.
        resource_base_url=config.mcp_resource_url,
        # Many OIDC providers (e.g. APS) have no RFC 8707 resource-indicator support to forward.
        forward_resource=False,
        required_scopes=config.oauth_scopes,
        redirect_path="/callback",
        # Auth method for THIS proxy's own code exchange with the upstream IdP (APS) -
        # not related to how MCP clients authenticate to this proxy (which is always via
        # CIMD, handled separately). APS requires credentials from private/confidential
        # clients via Basic auth or body params, never "none" - omit to let authlib use
        # its default (client_secret_basic).
        # Single-instance, in-memory only - swap for a shared store in production.
        client_storage=MemoryStore(),
    )

    # No constructor flag disables Dynamic Client Registration; override the
    # library's internal options object instead. CIMD support is unaffected -
    # it's a separate, always-on code path in OIDCProxy.
    assert proxy.client_registration_options is not None
    proxy.client_registration_options = proxy.client_registration_options.model_copy(update={"enabled": False})
    return proxy


def build_app() -> FastMCP:
    oidc_proxy = build_oidc_proxy()
    mcp = FastMCP(name="simple-oauth-proxy", auth=oidc_proxy)

    @mcp.custom_route("/internal/exchange", methods=["POST"])
    async def internal_exchange(request: Request) -> JSONResponse:
        if not _is_authorized(request):
            return JSONResponse(
                {"error": "invalid_client"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="simple-oauth-proxy"'},
            )

        form = await request.form()
        mcp_token = form.get("token")
        if not isinstance(mcp_token, str):
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        # Delegates to FastMCP's own token store: verifies the proxy-issued JWT,
        # transparently refreshes the cached upstream token if it's close to
        # expiry (persisting the rotated refresh token), and returns the current one.
        access_token = await oidc_proxy.load_access_token(mcp_token)
        if access_token is None:
            return JSONResponse({"active": False})

        expires_in = max(0, access_token.expires_at - int(time.time())) if access_token.expires_at is not None else None
        return JSONResponse(
            {
                "active": True,
                "client_id": access_token.client_id,
                "scope": " ".join(access_token.scopes),
                "expires_at": access_token.expires_at,
                "upstream_access_token": access_token.token,
                "upstream_expires_in": expires_in,
            }
        )

    return mcp


def _is_authorized(request: Request) -> bool:
    """Checks the HTTP Basic credentials on an /internal/exchange call.

    Malformed input must return False, never raise: this endpoint is reachable by anyone
    who can route to the proxy, so an exception would turn garbage into a 500 not a 401.
    """
    header = request.headers.get("authorization", "")
    # RFC 7235 makes the auth scheme case-insensitive.
    scheme, _, encoded = header.partition(" ")
    if scheme.lower() != "basic":
        return False
    try:
        # binascii.Error and UnicodeDecodeError are both ValueError subclasses.
        decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
    except ValueError:
        return False
    expected = f"{config.client_id}:{config.client_secret}"
    # Compare as bytes: compare_digest rejects str operands that aren't ASCII-only.
    return hmac.compare_digest(decoded.encode("utf-8"), expected.encode("utf-8"))
