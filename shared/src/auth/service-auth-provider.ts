import { randomUUID } from "node:crypto";
import { importPKCS8, SignJWT } from "jose";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { EXPIRY_SAFETY_MARGIN_MS } from "./three-legged-auth-provider.js";

const TOKEN_ENDPOINT = "https://developer.api.autodesk.com/authentication/v2/token";
const JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const DEFAULT_SCOPES = ["data:read"];

interface TokenResponse {
    access_token: string;
    expires_in: number;
}

/**
 * Secure Service Account (SSA): a non-human APS identity. There is no interactive
 * login and no refresh token to manage - instead, a short-lived JWT assertion is
 * signed with the service account's private key and exchanged for an access token
 * every time the cached one is close to expiring.
 *
 * See https://aps.autodesk.com/en/docs/ssa/v1/developers_guide/overview/ for how to
 * create a service account and register its public key with APS.
 */
export class ServiceAuthProvider implements IAuthenticationProvider {
    // Caches the in-flight promise, not the token, so concurrent calls share one assertion.
    private readonly cache = new Map<string, Promise<{ accessToken: string; expiresAt: number }>>();

    constructor(
        private readonly clientId: string,
        private readonly serviceAccountId: string,
        private readonly keyId: string,
        private readonly privateKeyPem: string,
    ) {}

    async getAccessToken(scopes: string[] = DEFAULT_SCOPES): Promise<string> {
        const cacheKey = [...scopes].sort().join("+");
        const cached = this.cache.get(cacheKey);
        if (cached) {
            const entry = await cached.catch(() => undefined);
            if (entry && entry.expiresAt > Date.now() + EXPIRY_SAFETY_MARGIN_MS) {
                return entry.accessToken;
            }
        }

        const pending = this.fetchToken(scopes);
        this.cache.set(cacheKey, pending);
        // Don't cache a failure.
        pending.catch(() => {
            if (this.cache.get(cacheKey) === pending) {
                this.cache.delete(cacheKey);
            }
        });
        return (await pending).accessToken;
    }

    private async fetchToken(scopes: string[]): Promise<{ accessToken: string; expiresAt: number }> {
        const assertion = await this.createAssertion(scopes);
        const response = await fetch(TOKEN_ENDPOINT, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                grant_type: JWT_BEARER_GRANT_TYPE,
                assertion,
                scope: scopes.join(" "),
            }),
        });
        if (!response.ok) {
            throw new Error(`SSA token exchange failed with HTTP ${response.status}: ${await response.text()}`);
        }
        const token = (await response.json()) as TokenResponse;
        return { accessToken: token.access_token, expiresAt: Date.now() + token.expires_in * 1000 };
    }

    private async createAssertion(scopes: string[]): Promise<string> {
        const privateKey = await importPKCS8(this.privateKeyPem, "RS256");
        return new SignJWT({ scope: scopes.join(" ") })
            .setProtectedHeader({ alg: "RS256", kid: this.keyId })
            .setIssuer(this.clientId)
            .setSubject(this.serviceAccountId)
            .setAudience(TOKEN_ENDPOINT)
            .setJti(randomUUID())
            .setIssuedAt()
            .setExpirationTime("5m")
            .sign(privateKey);
    }
}
