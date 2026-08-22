import { randomUUID } from "node:crypto";
import { importPKCS8, SignJWT } from "jose";
import type { IAuthenticationProvider } from "@aps_sdk/autodesk-sdkmanager";
import { DEFAULT_SCOPES, EXPIRY_SAFETY_MARGIN_MS } from "./constants.js";

const TOKEN_ENDPOINT = "https://developer.api.autodesk.com/authentication/v2/token";
const JWT_BEARER_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";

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
    private cached: { accessToken: string; expiresAt: number } | undefined;

    constructor(
        private readonly clientId: string,
        private readonly serviceAccountId: string,
        private readonly keyId: string,
        private readonly privateKeyPem: string,
    ) {}

    async getAccessToken(scopes: string[] = DEFAULT_SCOPES): Promise<string> {
        // Same caching caveats as AppAuthProvider: one token, no per-scope keying.
        if (!this.cached || this.cached.expiresAt <= Date.now()) {
            const token = await this.requestToken(scopes);
            this.cached = {
                accessToken: token.access_token,
                expiresAt: Date.now() + token.expires_in * 1000 - EXPIRY_SAFETY_MARGIN_MS,
            };
        }
        return this.cached.accessToken;
    }

    private async requestToken(scopes: string[]): Promise<{ access_token: string; expires_in: number }> {
        const response = await fetch(TOKEN_ENDPOINT, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                grant_type: JWT_BEARER_GRANT_TYPE,
                assertion: await this.createAssertion(scopes),
                scope: scopes.join(" "),
            }),
        });
        if (!response.ok) {
            throw new Error(`SSA token exchange failed with HTTP ${response.status}: ${await response.text()}`);
        }
        return response.json() as Promise<{ access_token: string; expires_in: number }>;
    }

    /** The signed JWT that stands in for a client secret: proof we hold the service account's private key. */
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
