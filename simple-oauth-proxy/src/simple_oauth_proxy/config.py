"""Environment-variable configuration, loaded eagerly so misconfiguration is
caught at startup rather than on the first request."""

import os

from dotenv import load_dotenv

load_dotenv()


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def _split(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


class Config:
    def __init__(self) -> None:
        self.client_id = _required("OAUTH_CLIENT_ID")
        self.client_secret = _required("OAUTH_CLIENT_SECRET")
        # The upstream OIDC provider this proxy is a confidential client of - e.g.
        # https://developer.api.autodesk.com/.well-known/openid-configuration for APS.
        self.oidc_discovery_url = _required("OIDC_DISCOVERY_URL")
        # Scopes requested from the upstream provider on every login.
        self.oauth_scopes = _split(_required("OAUTH_SCOPES"))
        self.issuer_url = _required("PROXY_ISSUER_URL").rstrip("/")
        # Passed to OIDCProxy as `resource_base_url` (see server.py) so it can validate
        # that a client's requested `resource` matches the actual resource server, rather
        # than defaulting to this proxy's own base_url.
        self.mcp_resource_url = _required("MCP_RESOURCE_URL").rstrip("/")
        self.port = int(os.environ.get("PORT", "8083"))
        self.allowed_hosts = _split(os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1"))
        self.allowed_origins = _split(os.environ.get("ALLOWED_ORIGINS", "localhost,127.0.0.1"))


config = Config()
