import { randomUUID } from "node:crypto";
import { Router } from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import type { OAuthTokenVerifier } from "@modelcontextprotocol/express";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import {
    AuthProviderCache,
    createApsAuthProvider,
    UserAuthProvider,
    type ApsAuthConfig,
} from "@aps-mcp-auth-examples/shared";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";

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
            return {
                token,
                clientId: typeof payload.azp === "string" ? payload.azp : "unknown",
                scopes: typeof payload.scope === "string" ? payload.scope.split(" ") : [],
                expiresAt: payload.exp,
                extra: { sub: payload.sub },
            };
        },
    };
}

/** Fetches Auth0's OIDC discovery document, re-published below via mcpAuthMetadataRouter. */
export async function fetchOAuthMetadata(issuer: string) {
    const response = await fetch(`${issuer}.well-known/openid-configuration`);
    if (!response.ok) {
        throw new Error(`Failed to fetch Auth0 OAuth metadata: ${response.status}`);
    }
    return response.json();
}

/**
 * Drives Layer 2 (this server -> APS) auth: resolves/caches one APS identity per
 * Layer-1 user, and, in 3LO/PKCE mode, the out-of-band sign-in flow that establishes it.
 */
export function createApsSignInRelay(apsConfig: ApsAuthConfig) {
    // 2LO/SSA: one shared identity for every caller. 3LO: a fresh UserAuthProvider per
    // caller, which starts out unauthenticated until they complete the sign-in below.
    const sharedApsProvider = apsConfig.mode === "3lo" ? undefined : createApsAuthProvider(apsConfig);
    const apsProviders = new AuthProviderCache<string>(() => sharedApsProvider ?? createApsAuthProvider(apsConfig));

    // Correlates an APS OAuth `state` back to the Layer-1 user who initiated sign-in.
    const pendingApsLogins = new Map<string, string>();

    async function withAps<T>(sub: string, handler: (authProvider: IAuthenticationProvider) => Promise<T>) {
        const authProvider = apsProviders.get(sub);
        if (apsConfig.mode === "3lo") {
            try {
                await authProvider.getAccessToken();
            } catch {
                // Not signed in to APS yet (or refresh failed) - hand the tool caller a sign-in link instead of the result.
                const state = randomUUID();
                pendingApsLogins.set(state, sub);
                const authUrl = (authProvider as UserAuthProvider).generateAuthUrl(undefined, state);
                return { content: [{ type: "text" as const, text: `Please sign in with your Autodesk account to continue:\n${authUrl}` }] };
            }
        }
        return handler(authProvider);
    }

    // Out-of-band callback for the APS OAuth flow started by withAps() above.
    const callbackRouter = Router();
    callbackRouter.get("/auth/callback", async (req, res) => {
        try {
            const state = String(req.query.state ?? "");
            const code = String(req.query.code ?? "");
            const sub = pendingApsLogins.get(state);
            if (!sub) {
                throw new Error("Invalid or expired login.");
            }
            pendingApsLogins.delete(state);
            await (apsProviders.get(sub) as UserAuthProvider).exchangeCode(code);
            res.send("<h1>Signed in.</h1><p>Return to your assistant and try the request again.</p>");
        } catch (error) {
            res.status(400).send(`Invalid or expired login: ${(error as Error).message}`);
        }
    });

    return { withAps, callbackRouter };
}
