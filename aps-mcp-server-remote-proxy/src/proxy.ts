import { LRUCache } from "lru-cache";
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

// Result of a successful /internal/exchange call, as cached per MCP token below.
interface ExchangeResult {
    clientId: string;
    scope: string;
    apsAccessToken: string;
    apsExpiresAt: number;
    mcpExpiresAt: number;
}

// Re-exchange this long before the upstream APS token actually expires, to avoid using a stale one.
const EXCHANGE_GRACE_MS = 60_000;

/** Retention bound only - validity is still re-checked per read against the token's own expiry. */
const EXCHANGE_CACHE_TTL_MS = 15 * 60_000;

/**
 * Builds a verifier that confirms a bearer token was actually issued by
 * simple-oauth-proxy, by exchanging it via the proxy's `/internal/exchange`
 * endpoint (with a short local cache, so this doesn't happen on every request).
 */
export function createTokenExchangeVerifier(config: ProxyConfig): OAuthTokenVerifier {
    const exchangeCache = new LRUCache<string, ExchangeResult>({ max: 10_000, ttl: EXCHANGE_CACHE_TTL_MS, ttlAutopurge: true });
    const exchangeUrl = new URL("/internal/exchange", config.authProxyInternalUrl);
    const basicAuth = Buffer.from(`${config.exchangeClientId}:${config.exchangeClientSecret}`).toString("base64");

    async function exchangeToken(mcpToken: string): Promise<ExchangeResult> {
        // Reuse a cached exchange only if both the MCP token and the upstream APS token are still comfortably valid.
        const cached = exchangeCache.get(mcpToken);
        if (cached && cached.apsExpiresAt - Date.now() > EXCHANGE_GRACE_MS && cached.mcpExpiresAt > Date.now()) {
            return cached;
        }

        const response = await fetch(exchangeUrl, {
            method: "POST",
            headers: { authorization: `Basic ${basicAuth}`, "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ token: mcpToken }).toString(),
        });
        if (!response.ok) {
            // Must throw an OAuthError (not a plain Error) - that's what tells
            // requireBearerAuth to answer 401 rather than a generic 500.
            throw new OAuthError(OAuthErrorCode.InvalidToken, `Token exchange failed with HTTP ${response.status}`);
        }
        const data = (await response.json()) as {
            active: boolean;
            client_id?: string;
            scope?: string;
            expires_at?: number;
            upstream_access_token?: string;
            upstream_expires_in?: number;
        };
        if (!data.active || data.expires_at === undefined) {
            throw new OAuthError(OAuthErrorCode.InvalidToken, "Token is not active");
        }

        const result: ExchangeResult = {
            clientId: data.client_id ?? "",
            scope: data.scope ?? "",
            apsAccessToken: data.upstream_access_token ?? "",
            apsExpiresAt: Date.now() + (data.upstream_expires_in ?? 0) * 1000,
            mcpExpiresAt: data.expires_at * 1000,
        };
        exchangeCache.set(mcpToken, result);
        return result;
    }

    return {
        async verifyAccessToken(token) {
            // Always exchange: it's the only proof the proxy issued this token, even in
            // 2LO/SSA where the returned APS token goes unused.
            const exchanged = await exchangeToken(token);

            // 3LO and PKCE look identical here: the user-facing flow happened inside the proxy.
            if (config.sharedApsProvider === undefined && !exchanged.apsAccessToken) {
                throw new OAuthError(
                    OAuthErrorCode.InvalidToken,
                    `APS_AUTH_MODE=${config.apsAuthMode} expects a per-user APS token, but the exchange returned none.`,
                );
            }
            const authProvider = config.sharedApsProvider ?? new StaticAuthProvider(exchanged.apsAccessToken);

            return {
                token,
                clientId: exchanged.clientId,
                scopes: exchanged.scope.split(" ").filter(Boolean),
                expiresAt: Math.floor(exchanged.mcpExpiresAt / 1000),
                extra: { authProvider },
            };
        },
    };
}
