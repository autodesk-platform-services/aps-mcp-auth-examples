import type { OAuthTokenVerifier } from "@modelcontextprotocol/express";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import {
    createApsAuthProvider,
    isDelegatedMode,
    readApsAuthConfigFromEnv,
    readApsAuthMode,
    requireEnv,
    requireNumber,
    requireUrl,
    StaticAuthProvider,
    type ApsAuthMode,
} from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

export interface ProxyConfig {
    /** Public-facing URL of the simple-oauth-proxy service, as used in discovery metadata a client will resolve. */
    authProxyIssuerUrl: URL;
    /** Internal URL for the private `/internal/exchange` call; may differ from the issuer URL. */
    authProxyInternalUrl: URL;
    /** This server's own public base URL. */
    publicUrl: URL;
    port: number;
    apsAuthMode: ApsAuthMode;
    /** Shared with the proxy (same APS app); doubles as the Basic auth credentials on /internal/exchange. */
    exchangeClientId: string;
    exchangeClientSecret: string;
    /** One shared APS identity for 2LO/SSA; undefined for 3LO/PKCE, which use the exchange's token. */
    sharedApsProvider?: IAuthenticationProvider;
}

export function readProxyConfig(env: NodeJS.ProcessEnv = process.env): ProxyConfig {
    const authProxyIssuerUrl = requireUrl(env, "AUTH_PROXY_ISSUER_URL");
    const apsAuthMode = readApsAuthMode(env);
    return {
        authProxyIssuerUrl,
        authProxyInternalUrl: env.AUTH_PROXY_INTERNAL_URL ? requireUrl(env, "AUTH_PROXY_INTERNAL_URL") : authProxyIssuerUrl,
        publicUrl: requireUrl(env, "PUBLIC_URL"),
        port: requireNumber(env, "PORT", 8082),
        apsAuthMode,
        exchangeClientId: requireEnv(env, "APS_CLIENT_ID"),
        exchangeClientSecret: requireEnv(env, "APS_CLIENT_SECRET"),
        // 3LO/PKCE get their token from the exchange, so no provider is built here. 2LO/SSA
        // reuse the same env reader as every other example. See this folder's README.
        sharedApsProvider: isDelegatedMode(apsAuthMode) ? undefined : createApsAuthProvider(readApsAuthConfigFromEnv(env)),
    };
}

/** The subset of the proxy's `/internal/exchange` response this server cares about. */
interface ExchangeResponse {
    active: boolean;
    client_id?: string;
    scope?: string;
    /** When the *MCP* token expires, in seconds since the epoch. */
    expires_at?: number;
    /** The upstream APS token the proxy obtained for this user; absent in 2LO/SSA. */
    upstream_access_token?: string;
}

/**
 * Builds a verifier that confirms a bearer token was actually issued by
 * simple-oauth-proxy, by handing it to the proxy's `/internal/exchange` endpoint and
 * getting back the upstream APS token the proxy holds for that user.
 *
 * This runs on every request. A production server would cache the result per MCP token
 * until the APS token nears expiry, rather than adding a round trip to each tool call.
 */
export function createTokenExchangeVerifier(config: ProxyConfig): OAuthTokenVerifier {
    const exchangeUrl = new URL("/internal/exchange", config.authProxyInternalUrl);
    const basicAuth = Buffer.from(`${config.exchangeClientId}:${config.exchangeClientSecret}`).toString("base64");

    return {
        async verifyAccessToken(token) {
            const response = await fetch(exchangeUrl, {
                method: "POST",
                headers: { authorization: `Basic ${basicAuth}`, "content-type": "application/x-www-form-urlencoded" },
                body: new URLSearchParams({ token }).toString(),
            });
            if (!response.ok) {
                // Must throw an OAuthError (not a plain Error) - that's what tells
                // requireBearerAuth to answer 401 rather than a generic 500.
                throw new OAuthError(OAuthErrorCode.InvalidToken, `Token exchange failed with HTTP ${response.status}`);
            }
            const exchanged = (await response.json()) as ExchangeResponse;
            if (!exchanged.active || exchanged.expires_at === undefined) {
                throw new OAuthError(OAuthErrorCode.InvalidToken, "Token is not active");
            }

            // 3LO and PKCE look identical here: the user-facing flow happened inside the proxy,
            // so this server never runs a sign-in - it just wraps the token it was handed.
            if (config.sharedApsProvider === undefined && !exchanged.upstream_access_token) {
                throw new OAuthError(
                    OAuthErrorCode.InvalidToken,
                    `APS_AUTH_MODE=${config.apsAuthMode} expects a per-user APS token, but the exchange returned none.`,
                );
            }

            return {
                token,
                clientId: exchanged.client_id ?? "",
                scopes: exchanged.scope?.split(" ").filter(Boolean) ?? [],
                expiresAt: exchanged.expires_at,
                extra: { authProvider: config.sharedApsProvider ?? new StaticAuthProvider(exchanged.upstream_access_token!) },
            };
        },
    };
}
