import type { OAuthTokenVerifier } from "@modelcontextprotocol/express";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import {
    createApsAuthProvider,
    StaticAuthProvider,
    required,
    requireUrl,
    validateUrl,
    validateNumber,
    type ApsAuthMode,
} from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

// Public-facing URL of the simple-oauth-proxy service (used in discovery metadata a
// client will resolve) vs. its internal URL (used only for the private
// server-to-server /internal/exchange call) - these can differ, e.g. behind a
// container network where this server reaches the proxy by service name.
export const AUTH_PROXY_ISSUER_URL = requireUrl(process.env, "AUTH_PROXY_ISSUER_URL").origin;
export const AUTH_PROXY_INTERNAL_URL = process.env.AUTH_PROXY_INTERNAL_URL
    ? validateUrl(process.env.AUTH_PROXY_INTERNAL_URL, "AUTH_PROXY_INTERNAL_URL").origin
    : AUTH_PROXY_ISSUER_URL;
export const PUBLIC_URL = requireUrl(process.env, "PUBLIC_URL").origin;
export const PORT = process.env.PORT ? validateNumber(process.env.PORT, "PORT") : 8082;

export const APS_AUTH_MODE = (process.env.APS_AUTH_MODE ?? "2lo") as ApsAuthMode;
export const APS_CLIENT_ID = required(process.env, "APS_CLIENT_ID");
export const APS_CLIENT_SECRET = required(process.env, "APS_CLIENT_SECRET"); // shared with the proxy; used for Basic auth on /internal/exchange

// One shared APS identity for 2LO/SSA - never used in 3LO/PKCE mode, where each
// request's APS identity instead comes from the proxy's exchange response.
export const sharedApsProvider =
    APS_AUTH_MODE === "3lo"
        ? undefined
        : createApsAuthProvider(
              APS_AUTH_MODE === "ssa"
                  ? {
                        mode: "ssa",
                        clientId: APS_CLIENT_ID,
                        serviceAccountId: required(process.env, "APS_SA_ID"),
                        keyId: required(process.env, "APS_SA_KEY_ID"),
                        privateKey: required(process.env, "APS_SA_PRIVATE_KEY").replace(/\\n/g, "\n"),
                    }
                  : { mode: "2lo", clientId: APS_CLIENT_ID, clientSecret: APS_CLIENT_SECRET },
          );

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

/**
 * Builds a verifier that confirms a bearer token was actually issued by
 * simple-oauth-proxy, by exchanging it via the proxy's `/internal/exchange`
 * endpoint (with a short local cache, so this doesn't happen on every request).
 */
export function createTokenExchangeVerifier(opts: {
    authProxyInternalUrl: string;
    apsAuthMode: ApsAuthMode;
    apsClientId: string;
    apsClientSecret: string;
    sharedApsProvider?: IAuthenticationProvider;
}): OAuthTokenVerifier {
    const exchangeCache = new Map<string, ExchangeResult>();

    async function exchangeToken(mcpToken: string): Promise<ExchangeResult> {
        // Reuse a cached exchange only if both the MCP token and the upstream APS token are still comfortably valid.
        const cached = exchangeCache.get(mcpToken);
        if (cached && cached.apsExpiresAt - Date.now() > EXCHANGE_GRACE_MS && cached.mcpExpiresAt > Date.now()) {
            return cached;
        }

        const basicAuth = Buffer.from(`${opts.apsClientId}:${opts.apsClientSecret}`).toString("base64");
        const response = await fetch(`${opts.authProxyInternalUrl}/internal/exchange`, {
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
            // Always exchange - it's the only way this server can confirm the proxy
            // actually issued this bearer token, even in 2LO/SSA mode where the
            // returned aps_access_token itself goes unused below.
            const exchanged = await exchangeToken(token);
            const authProvider: IAuthenticationProvider =
                opts.apsAuthMode === "3lo" ? new StaticAuthProvider(exchanged.apsAccessToken) : opts.sharedApsProvider!;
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
