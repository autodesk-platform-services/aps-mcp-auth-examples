import { randomUUID } from "node:crypto";
import { Router } from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import { LRUCache } from "lru-cache";
import type { OAuthTokenVerifier } from "@modelcontextprotocol/express";
import { OAuthError, OAuthErrorCode, type CallToolResult } from "@modelcontextprotocol/server";
import {
    createApsAuthProvider,
    isDelegatedMode,
    ThreeLeggedAuthProvider,
    NotSignedInError,
    type ApsAuthConfig,
    type WithApsAuth,
} from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

/** Idle timeout for a per-user APS session; sliding, so an active user is never cut off. */
const IDLE_SESSION_TTL_MS = 12 * 60 * 60_000;

/** APS authorization codes last 5 minutes, so a pending login needn't outlive that by much. */
const PENDING_LOGIN_TTL_MS = 10 * 60_000;

/** Builds a verifier that checks bearer tokens against Auth0's JWKS. */
export function createTokenVerifier(issuer: string, audience: string): OAuthTokenVerifier {
    const jwks = createRemoteJWKSet(new URL(`${issuer}.well-known/jwks.json`));
    return {
        async verifyAccessToken(token) {
            let payload;
            try {
                payload = (await jwtVerify(token, jwks, { issuer, audience })).payload;
            } catch (error) {
                throw new OAuthError(OAuthErrorCode.InvalidToken, (error as Error).message);
            }
            // Every APS identity below is keyed on `sub`; without it, distinct callers would
            // collapse onto one cache entry and share an APS identity.
            const sub = payload.sub;
            if (typeof sub !== "string" || sub.length === 0) {
                throw new OAuthError(OAuthErrorCode.InvalidToken, "Access token has no 'sub' claim identifying the caller.");
            }
            return {
                token,
                clientId: typeof payload.azp === "string" ? payload.azp : "unknown",
                scopes: typeof payload.scope === "string" ? payload.scope.split(" ") : [],
                expiresAt: payload.exp,
                extra: { sub },
            };
        },
    };
}

/**
 * Drives Layer 2 (this server -> APS) auth: resolves/caches one APS identity per
 * Layer-1 user, and, in 3LO/PKCE mode, the out-of-band sign-in flow that establishes it.
 */
export function createApsSignInRelay(apsConfig: ApsAuthConfig) {
    // 2LO/SSA share one app-wide identity; 3LO/PKCE get a provider per caller.
    const sharedApsProvider = isDelegatedMode(apsConfig.mode) ? undefined : createApsAuthProvider(apsConfig);
    // Idle timeout (updateAgeOnGet) so an active user is never cut off; `max` is just a
    // safety net against unbounded growth, not an expected ceiling on concurrent users.
    // Per-instance: scaling out means moving this to a shared store.
    const userApsProviders = new LRUCache<string, IAuthenticationProvider>({
        max: 10_000,
        ttl: IDLE_SESSION_TTL_MS,
        ttlAutopurge: true,
        updateAgeOnGet: true,
        memoMethod: () => createApsAuthProvider(apsConfig),
    });

    // Correlates an APS OAuth `state` back to the Layer-1 user who initiated sign-in.
    const pendingApsLogins = new LRUCache<string, string>({ max: 10_000, ttl: PENDING_LOGIN_TTL_MS, ttlAutopurge: true });

    function providerFor(sub: string): IAuthenticationProvider {
        return sharedApsProvider ?? userApsProviders.memo(sub);
    }

    /** The APS-identity resolution for one Layer-1 user, in the shape `registerApsTools` wants. */
    const withApsFor =
        (sub: string): WithApsAuth =>
        async (handler): Promise<CallToolResult> => {
            const authProvider = providerFor(sub);
            // 3LO and PKCE are identical here; they differ only in how the provider proves itself.
            if (authProvider instanceof ThreeLeggedAuthProvider) {
                try {
                    await authProvider.getAccessToken();
                } catch (error) {
                    // Only a missing/dead APS session warrants a sign-in prompt.
                    if (!(error instanceof NotSignedInError)) {
                        throw error;
                    }
                    const state = randomUUID();
                    pendingApsLogins.set(state, sub);
                    const authUrl = await authProvider.generateAuthUrl(undefined, state);
                    return { content: [{ type: "text", text: `Please sign in with your Autodesk account to continue:\n${authUrl}` }] };
                }
            }
            return handler(authProvider);
        };

    // Out-of-band callback for the APS OAuth flow started by withApsFor() above.
    const callbackRouter = Router();
    callbackRouter.get("/auth/callback", async (req, res) => {
        try {
            const state = String(req.query.state ?? "");
            const code = String(req.query.code ?? "");
            const sub = pendingApsLogins.get(state);
            if (!sub) {
                throw new Error(`No pending login for state ${state}`);
            }
            pendingApsLogins.delete(state);
            const authProvider = providerFor(sub);
            if (!(authProvider instanceof ThreeLeggedAuthProvider)) {
                throw new Error(`APS_AUTH_MODE=${apsConfig.mode} does not use an interactive sign-in`);
            }
            await authProvider.exchangeCode(code);
            res.send("<h1>Signed in.</h1><p>Return to your assistant and try the request again.</p>");
        } catch (error) {
            // Detail stays in the log; the browser gets a generic message, never an upstream string.
            console.error("APS sign-in callback failed:", error);
            res.status(400).send("<h1>Sign-in failed</h1><p>Invalid or expired login. Start the sign-in again from your assistant.</p>");
        }
    });

    return { withApsFor, callbackRouter };
}
